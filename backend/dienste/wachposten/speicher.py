"""
Wachposten – speicher.py
========================
Die GRAPH-SCHICHT des Moduls in einer eigenen SQLite-Datei (wachposten.db).

Aufbau wie CATs Entitätsgraph gedacht:
  * wp_entitaet = ein Indikator (Typ + Wert), jeder genau EINMAL.
  * wp_kante    = "Indikator wurde in Quelle X genannt" mit Herkunft,
                  Confidence und Zeitstempeln. Fünf Feeds, die dieselbe IP
                  nennen, ergeben EINE Entität mit FÜNF Kanten (Deduplizierung).

Warum eine eigene Datei statt direkt CATs Graph-Tabellen: Deren Namen und
Spalten sind hier nicht bekannt, und geraten wird nicht. Die Tabellen heißen
bewusst wp_..., die Typen ioc_... – beides kollidiert mit nichts Bestehendem
und lässt sich später 1:1 in den großen Graphen spiegeln.

Regel "nur dazulegen": Dieses Modul löscht keine Zeilen. Es legt an und
aktualisiert Zeitstempel.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
from pathlib import Path

from .schema import KANTE_GENANNT, TYP_IP, TYP_NETZ, Beobachtung, jetzt_iso

_TABELLEN = """
CREATE TABLE IF NOT EXISTS wp_entitaet (
    id INTEGER PRIMARY KEY,
    typ TEXT NOT NULL,              -- ioc_ip, ioc_domain, ...
    schluessel TEXT NOT NULL,       -- der normalisierte Wert
    erst_abruf TEXT NOT NULL,       -- wann CAT ihn zum ersten Mal gesehen hat
    letzt_abruf TEXT NOT NULL,
    UNIQUE (typ, schluessel)
);
CREATE TABLE IF NOT EXISTS wp_kante (
    id INTEGER PRIMARY KEY,
    entitaet_id INTEGER NOT NULL REFERENCES wp_entitaet(id),
    kantentyp TEXT NOT NULL,
    quelle TEXT NOT NULL,           -- Herkunft: welcher Feed
    confidence TEXT NOT NULL,
    erst_quelle TEXT,               -- Erstbeobachtung laut Quelle (kann fehlen)
    letzt_quelle TEXT,              -- letzter Stand laut Quelle (kann fehlen)
    erst_abruf TEXT NOT NULL,       -- wann CAT die Nennung zuerst abgerufen hat
    letzt_abruf TEXT NOT NULL,      -- wann CAT sie zuletzt bestätigt fand
    kontext TEXT NOT NULL DEFAULT '',
    merkmale TEXT NOT NULL DEFAULT '{}',
    UNIQUE (entitaet_id, kantentyp, quelle)
);
CREATE TABLE IF NOT EXISTS wp_ereignis (
    id INTEGER PRIMARY KEY,
    zeit TEXT NOT NULL,             -- wann es auf DEINEM System passiert ist
    logquelle TEXT NOT NULL,        -- ssh / firewall / web / honeypot
    art TEXT NOT NULL,              -- ssh_fehlversuch / fw_block / web_verdacht / honeypot_kontakt
    ip TEXT NOT NULL,
    ziel_port INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    roh_hash TEXT NOT NULL UNIQUE   -- verhindert Doppelzählung derselben Logzeile
);
CREATE INDEX IF NOT EXISTS wp_ereignis_ip ON wp_ereignis (ip, zeit);
CREATE TABLE IF NOT EXISTS wp_feed_status (
    quelle TEXT PRIMARY KEY,
    letzter_versuch TEXT, letzter_erfolg TEXT,
    letzter_inhalt TEXT,            -- wann zuletzt wirklich neue Daten kamen
    etag TEXT, last_modified TEXT,
    status TEXT, meldung TEXT, anzahl INTEGER
);
CREATE TABLE IF NOT EXISTS wp_cache (schluessel TEXT PRIMARY KEY, wert TEXT NOT NULL, zeit TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS wp_gemeldet (fingerabdruck TEXT PRIMARY KEY, zeit TEXT NOT NULL);
"""


# 1 verbinde – Datenbank öffnen und Tabellen sicherstellen
def verbinde(ordner: Path) -> sqlite3.Connection:
    # 1a "IF NOT EXISTS" macht das Anlegen wiederholbar: beliebig oft
    #    aufrufbar, ohne etwas zu zerstören.
    conn = sqlite3.connect(ordner / "wachposten.db", timeout=30)
    conn.row_factory = sqlite3.Row  # Zeilen wie Wörterbücher ansprechbar
    conn.executescript(_TABELLEN)
    return conn


# 2 merke_beobachtung – eine Beobachtung in den Graphen eintragen
def merke_beobachtung(conn: sqlite3.Connection, b: Beobachtung, abruf: str | None = None) -> bool:
    # 2a Rückgabe True = der Indikator war für CAT völlig neu.
    abruf = abruf or jetzt_iso()
    if not b.gueltig():
        return False
    # 2b Vorher nachsehen, ob es die Entität schon gibt – daraus ergibt sich
    #    die Rückgabe "neu". Dann anlegen; gibt es sie schon, wird nur
    #    "zuletzt gesehen" weitergeschoben – das IST die Deduplizierung.
    neu = conn.execute("SELECT 1 FROM wp_entitaet WHERE typ=? AND schluessel=?",
                       (b.typ, b.indikator)).fetchone() is None
    conn.execute(
        "INSERT INTO wp_entitaet (typ, schluessel, erst_abruf, letzt_abruf) VALUES (?,?,?,?) "
        "ON CONFLICT (typ, schluessel) DO UPDATE SET letzt_abruf = excluded.letzt_abruf",
        (b.typ, b.indikator, abruf, abruf))
    zeile = conn.execute("SELECT id FROM wp_entitaet WHERE typ=? AND schluessel=?",
                         (b.typ, b.indikator)).fetchone()
    # 2c Kante anlegen oder auffrischen. Die Erstbeobachtung wird NIE
    #    überschrieben (COALESCE behält den alten Wert), der letzte Stand schon.
    conn.execute(
        "INSERT INTO wp_kante (entitaet_id, kantentyp, quelle, confidence, erst_quelle, letzt_quelle,"
        " erst_abruf, letzt_abruf, kontext, merkmale) VALUES (?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT (entitaet_id, kantentyp, quelle) DO UPDATE SET"
        " confidence = excluded.confidence,"
        " erst_quelle = COALESCE(wp_kante.erst_quelle, excluded.erst_quelle),"
        " letzt_quelle = COALESCE(excluded.letzt_quelle, wp_kante.letzt_quelle),"
        " letzt_abruf = excluded.letzt_abruf, kontext = excluded.kontext, merkmale = excluded.merkmale",
        (zeile["id"], KANTE_GENANNT, b.quelle, b.confidence, b.erstbeobachtung,
         b.letzte_aktualisierung, abruf, abruf, b.kontext,
         json.dumps(b.merkmale, ensure_ascii=False, sort_keys=True)))
    return neu


# 3 kanten_zu – alle Feed-Nennungen eines Indikators
def kanten_zu(conn: sqlite3.Connection, typ: str, schluessel: str) -> list[dict]:
    # 3a Liefert pro Quelle eine Zeile; "merkmale" wird aus dem gespeicherten
    #    JSON-Text wieder ein Wörterbuch.
    zeilen = conn.execute(
        "SELECT e.typ, e.schluessel, k.* FROM wp_kante k JOIN wp_entitaet e ON e.id = k.entitaet_id "
        "WHERE e.typ=? AND e.schluessel=? ORDER BY k.quelle", (typ, schluessel)).fetchall()
    return [_kante(z) for z in zeilen]


# 4 _kante – Datenbankzeile in ein normales Wörterbuch wandeln
def _kante(zeile: sqlite3.Row) -> dict:
    d = dict(zeile)
    try:
        d["merkmale"] = json.loads(d.get("merkmale") or "{}")
    except json.JSONDecodeError:
        d["merkmale"] = {}
    return d


# 5 netze_mit – in welchen gelisteten Netzbereichen liegt eine IP?
def netze_mit(conn: sqlite3.Connection, ip: str) -> list[dict]:
    # 5a Spamhaus DROP listet ganze Bereiche (z. B. 1.10.16.0/20). Eine
    #    einzelne IP steht dort nie wörtlich – man muss prüfen, ob sie
    #    in einem der Bereiche liegt.
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return []
    treffer = []
    for z in conn.execute(
            "SELECT e.typ, e.schluessel, k.* FROM wp_kante k JOIN wp_entitaet e ON e.id = k.entitaet_id "
            "WHERE e.typ=?", (TYP_NETZ,)):
        try:
            if adresse in ipaddress.ip_network(z["schluessel"]):
                treffer.append(_kante(z))
        except (ValueError, TypeError):
            continue  # 5b IPv4 gegen IPv6-Netz o. Ä.: schlicht kein Treffer.
    return treffer


# 6 nachbarn_im_netz – andere bekannte IPs im selben /24-Bereich
def nachbarn_im_netz(conn: sqlite3.Connection, ip: str) -> list[str]:
    # 6a Grundlage für den Hinweis "gemeinsame Infrastruktur". Nur IPv4;
    #    /24 = die ersten drei Zahlenblöcke sind gleich.
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return []
    if adresse.version != 4:
        return []
    anfang = ip.rsplit(".", 1)[0] + "."
    gefunden = {z[0] for z in conn.execute(
        "SELECT schluessel FROM wp_entitaet WHERE typ=? AND schluessel LIKE ?", (TYP_IP, anfang + "%"))}
    gefunden |= {z[0] for z in conn.execute(
        "SELECT DISTINCT ip FROM wp_ereignis WHERE ip LIKE ?", (anfang + "%",))}
    gefunden.discard(ip)
    return sorted(gefunden)


# 7 merke_ereignis – einen Vorfall aus den EIGENEN Logs speichern
def merke_ereignis(conn, zeit: str, logquelle: str, art: str, ip: str,
                   ziel_port: int = 0, detail: str = "", roh: str = "") -> bool:
    # 7a Der roh_hash ist ein Fingerabdruck der Original-Logzeile. Wird
    #    dieselbe Zeile beim nächsten Lauf nochmal gelesen (die Zeiträume
    #    überlappen absichtlich), ignoriert die Datenbank sie.
    roh_hash = hashlib.sha256(f"{logquelle}|{roh or (zeit + art + ip + str(ziel_port) + detail)}".encode()).hexdigest()
    cur = conn.execute(
        "INSERT OR IGNORE INTO wp_ereignis (zeit, logquelle, art, ip, ziel_port, detail, roh_hash) "
        "VALUES (?,?,?,?,?,?,?)", (zeit, logquelle, art, ip, int(ziel_port or 0), detail[:300], roh_hash))
    return cur.rowcount == 1


# 8 feed_status / setze_feed_status – Buchführung pro Feed
def feed_status(conn, quelle: str) -> dict:
    # 8a Enthält u. a. den Zeitpunkt des letzten Versuchs (für die Drosselung)
    #    und das ETag (damit unveränderte Feeds nicht neu geladen werden).
    zeile = conn.execute("SELECT * FROM wp_feed_status WHERE quelle=?", (quelle,)).fetchone()
    return dict(zeile) if zeile else {}


def setze_feed_status(conn, quelle: str, **felder) -> None:
    # 8b Nur die übergebenen Felder ändern, den Rest stehen lassen.
    conn.execute("INSERT OR IGNORE INTO wp_feed_status (quelle) VALUES (?)", (quelle,))
    for name, wert in felder.items():
        if name in ("letzter_versuch", "letzter_erfolg", "letzter_inhalt", "etag", "last_modified", "status", "meldung", "anzahl"):
            conn.execute(f"UPDATE wp_feed_status SET {name}=? WHERE quelle=?", (wert, quelle))


# 9 cache_lies / cache_schreib – kleine Merkzettel (z. B. GreyNoise-Antworten)
def cache_lies(conn, schluessel: str) -> tuple[dict, str] | None:
    zeile = conn.execute("SELECT wert, zeit FROM wp_cache WHERE schluessel=?", (schluessel,)).fetchone()
    if not zeile:
        return None
    try:
        return json.loads(zeile["wert"]), zeile["zeit"]
    except json.JSONDecodeError:
        return None


def cache_schreib(conn, schluessel: str, wert: dict) -> None:
    conn.execute("INSERT OR REPLACE INTO wp_cache (schluessel, wert, zeit) VALUES (?,?,?)",
                 (schluessel, json.dumps(wert, ensure_ascii=False), jetzt_iso()))


# 10 schon_gemeldet – wurde diese Auffälligkeit bereits berichtet?
def schon_gemeldet(conn, muster: str, ip: str, merken: bool = True) -> bool:
    # 10a Der Fingerabdruck enthält NUR Muster + IP – keine Zähler, keine
    #     Zeitstempel. Sonst sähe derselbe Angreifer bei jedem Lauf "neu" aus
    #     und CAT würde ihn endlos wieder melden (Lehre aus Patch 640).
    abdruck = hashlib.sha256(f"{muster}|{ip}".encode()).hexdigest()
    bekannt = conn.execute("SELECT 1 FROM wp_gemeldet WHERE fingerabdruck=?", (abdruck,)).fetchone()
    if not bekannt and merken:
        conn.execute("INSERT INTO wp_gemeldet (fingerabdruck, zeit) VALUES (?,?)", (abdruck, jetzt_iso()))
    return bool(bekannt)


# 11 audit – jede Handlung mit Wirkung protokollieren
def audit(ordner: Path, aktion: str, **details) -> None:
    # 11a Eigene Datei audit.jsonl im Wachposten-Ordner (eine Zeile = ein
    #     Eintrag). Sie folgt der Umleitung WACHPOSTEN_DATEN, eine Probe
    #     schreibt also nie ins echte Audit-Log.
    eintrag = {"zeit": jetzt_iso(), "modul": "wachposten", "aktion": aktion, **details}
    with open(ordner / "audit.jsonl", "a", encoding="utf-8") as datei:
        datei.write(json.dumps(eintrag, ensure_ascii=False) + "\n")


# 12 cat_graph_treffer – NUR LESEND in CATs großem Graphen nachsehen
def cat_graph_treffer(cfg: dict, wert: str) -> list[dict] | None:
    # 12a Beantwortet "ist diese IP schon woanders beobachtet worden?".
    #     Rückgabe None = Brücke ist aus oder nicht nutzbar (das ist etwas
    #     anderes als "nichts gefunden" = leere Liste).
    g = cfg.get("cat_graph") or {}
    if not g.get("aktiv"):
        return None
    namen = [g.get("tabelle", ""), g.get("spalte_typ", ""), g.get("spalte_wert", "")]
    # 12b Tabellen-/Spaltennamen lassen sich in SQL nicht als Parameter
    #     übergeben. Darum hier streng prüfen: nur Buchstaben, Ziffern,
    #     Unterstrich. Alles andere wird abgelehnt.
    if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n or "") for n in namen):
        return None
    pfad = Path(str(g.get("db_pfad", ""))).expanduser()
    if not pfad.is_file():
        return None
    try:
        # 12c mode=ro: Die Datei wird schreibgeschützt geöffnet. Wachposten
        #     kann CATs Graph so gar nicht verändern, selbst bei einem Fehler.
        fremd = sqlite3.connect(f"file:{pfad}?mode=ro", uri=True, timeout=5)
        try:
            zeilen = fremd.execute(
                f"SELECT {namen[1]} AS typ, {namen[2]} AS wert FROM {namen[0]} WHERE {namen[2]} = ? LIMIT 20",
                (wert,)).fetchall()
        finally:
            fremd.close()
        return [{"typ": str(z[0]), "wert": str(z[1])} for z in zeilen]
    except sqlite3.Error:
        return None

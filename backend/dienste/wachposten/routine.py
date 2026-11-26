"""
Wachposten – routine.py
=======================
Die beiden Wege, auf denen CAT das Modul benutzt:

  routine_lauf()  AUTONOMER PFAD – vom Herzschlag/Timer aufgerufen:
                  Feeds holen, eigene Logs auswerten, Lagebild schreiben,
                  NEUE Auffälligkeiten zurückgeben (fürs Berichtswesen).
  auftrag(text)   AUFTRAGS-PFAD – "Dossier zu 1.2.3.4" / "Dossier zu Emotet".

Untere Schicht: läuft komplett OHNE Sprachmodell und ohne GPU.

RECHTLICHER RAHMEN: Beide Wege beobachten nur (eigenes System + öffentliche
Feeds) und schreiben nur Dateien im eigenen Datenordner. Nichts wird gesperrt,
gesendet oder veröffentlicht.
"""
from __future__ import annotations

import fcntl
import re
from pathlib import Path

from . import dossier, eigenschutz, feeds, karte, konfig, lage, speicher
from .schema import erkenne_typ

# Wörter, die im Auftragstext stehen dürfen, aber nicht das Ziel sind.
_FUELLWOERTER = {"dossier", "steckbrief", "zu", "zum", "zur", "über", "ueber", "für", "fuer", "bitte", "erstelle",
                 "erstell", "mach", "mir", "ein", "einen", "das", "den", "der", "die", "ip", "adresse", "domain",
                 "indikator", "akteur", "familie", "wachposten", "cat", "von", "an", "dem", "muster"}


# 1 routine_lauf – ein kompletter Beobachtungsdurchgang
def routine_lauf(cfg: dict | None = None, erzwinge: bool = False) -> dict:
    # 1a Rückgabe immer ein Wörterbuch mit "status". Die Funktion ist so
    #    gebaut, dass der Herzschlag sie blind aufrufen kann: Sie tut von
    #    selbst nichts, wenn sie aus ist, außerhalb des Zeitfensters liegt
    #    oder schon ein Lauf läuft.
    ordner = konfig.daten_ordner()
    cfg = cfg or konfig.lade()
    # 1b AUS-SCHALTER: aktiv = false (oder gar keine Config-Datei) -> nichts.
    if not cfg.get("aktiv"):
        return {"status": "aus", "meldung": "Wachposten ist ausgeschaltet (aktiv = false oder keine wachposten.toml)."}
    # 1c Zeitfenster. "erzwinge" (Handaufruf mit --jetzt) übergeht NUR das
    #    Zeitfenster und den Feed-Abstand bis zur 1-Stunden-Untergrenze.
    if not erzwinge and not konfig.im_zeitfenster(cfg):
        return {"status": "ausserhalb_zeitfenster", "meldung": f"Erlaubte Zeitfenster: {cfg['zeitfenster']}"}
    # 1d Sperrdatei: verhindert zwei gleichzeitige Läufe (z. B. Timer und
    #    Handaufruf). Der zweite gibt sofort auf, statt zu warten.
    with open(ordner / "routine.lock", "w") as sperre:
        try:
            fcntl.flock(sperre, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"status": "laeuft_bereits", "meldung": "Ein anderer Wachposten-Lauf ist noch aktiv."}
        conn = speicher.verbinde(ordner)
        try:
            return _durchgang(cfg, conn, ordner, erzwinge)
        finally:
            conn.commit()
            conn.close()


# 2 _durchgang – die eigentlichen Schritte eines Laufs
def _durchgang(cfg: dict, conn, ordner: Path, erzwinge: bool) -> dict:
    # 2a Schritt 1: Feeds (gedrosselt, nacheinander).
    feed_berichte = feeds.ziehe_alle(cfg, conn, erzwinge)
    # 2b Schritt 2: eigene Logs einlesen (falls eingeschaltet).
    log_bericht = eigenschutz.sammle(cfg, conn, ordner) if cfg["eigenschutz"].get("aktiv") else {"neu": {}, "hinweise": []}
    # 2c Schritt 3: Lagebild berechnen und als Berichtsteil ablegen.
    bild = lage.bedrohungslage(cfg, conn)
    hinweise = list(log_bericht["hinweise"])
    text = lage.lage_markdown(bild, feed_berichte, hinweise)
    berichte = ordner / "berichte"
    berichte.mkdir(exist_ok=True)
    (berichte / "wachposten_lage.md").write_text(text, encoding="utf-8")
    # 2d Schritt 4: Was ist NEU? Nur das geht als Auffälligkeit ans
    #    Berichtswesen – ein Dauer-Scanner wird einmal gemeldet, nicht stündlich.
    auffaellig = []
    for a in bild["angreifer"]:
        for b in a["befunde"]:
            if not speicher.schon_gemeldet(conn, b["muster"], a["ip"]):
                auffaellig.append({"muster": b["muster"], "ip": a["ip"], "intern": a["intern"], "detail": b["detail"],
                                   "reputation": lage.reputation_text(a["reputation"])})
    for f in feed_berichte:
        # 2e Feed-Störungen sind auch Auffälligkeiten (einmal je Feed+Status).
        if f["status"] in ("fehler", "uebersprungen_kein_key") and not speicher.schon_gemeldet(conn, f"feed_{f['status']}", f["quelle"]):
            auffaellig.append({"muster": "feed_stoerung", "ip": "", "intern": False,
                               "detail": f"{f['quelle']}: {f['meldung']}", "reputation": ""})
    schichten = karte.schreibe_schichten(cfg, conn, ordner)
    speicher.audit(ordner, "routine_lauf", feeds={f["quelle"]: f["status"] for f in feed_berichte},
                   neue_ereignisse=log_bericht["neu"], neue_auffaelligkeiten=len(auffaellig))
    return {"status": "ok", "feeds": feed_berichte, "neue_ereignisse": log_bericht["neu"], "hinweise": hinweise,
            "auffaelligkeiten": auffaellig, "bericht_markdown": text,
            "bericht_datei": str(berichte / "wachposten_lage.md"), "karten_dateien": schichten}


# 3 ziel_aus_text – aus einem frei formulierten Auftrag das Ziel herauslesen
def ziel_aus_text(text: str) -> str:
    # 3a REFLEX STATT BITTE: Indikatoren haben eine feste Form (IP, CVE,
    #    Hash ...). Die erkennt der Code selbst, Wort für Wort – kein
    #    Sprachmodell muss "verstehen", was gemeint ist.
    woerter = re.split(r"\s+", (text or "").strip())
    for wort in woerter:
        kandidat = wort.strip("?!.,;:\"'„“")
        if erkenne_typ(kandidat):
            return kandidat
    # 3b Kein Indikator gefunden: Was nach Abzug der Füllwörter übrig bleibt,
    #    gilt als Name (Akteur/Familie) oder Muster (z. B. brute_force).
    rest = [w.strip("?!.,;:\"'„“") for w in woerter if w.strip("?!.,;:\"'„“").lower() not in _FUELLWOERTER]
    return " ".join(w for w in rest if w)[:80]


# 4 auftrag – Dossier auf Zuruf erstellen
def auftrag(text: str, cfg: dict | None = None) -> dict:
    # 4a Arbeitet NUR mit bereits gespeicherten Daten: Ein Auftrag löst keine
    #    Feed-Abrufe und keine Fremdabfragen aus. Darum läuft er jederzeit,
    #    unabhängig von Hauptschalter und Zeitfenster – es ist reines Lesen
    #    plus das Ablegen zweier Dateien.
    ordner = konfig.daten_ordner()
    cfg = cfg or konfig.lade()
    ziel = ziel_aus_text(text)
    if not ziel:
        return {"status": "kein_ziel", "meldung": "Ich habe im Auftrag keinen Indikator, Namen oder kein Muster gefunden."}
    conn = speicher.verbinde(ordner)
    try:
        d = dossier.erstelle(ziel, cfg, conn)
        dateien = dossier.schreibe(d, ordner)
        conn.commit()
    finally:
        conn.close()
    belege = sum(1 for a in d["aussagen"] if a.art == "beleg")
    return {"status": "ok", "ziel": d["ziel"], "dateien": dateien, "belege": belege,
            "vermutungen": len(d["aussagen"]) - belege, "vollstaendig_belegt": d["pruefung"]["vollstaendig_belegt"],
            "warnungen": d["pruefung"]["warnungen"], "markdown": dossier.als_markdown(d)}


# 5 status – Überblick über Feeds und Datenbestand
def status(cfg: dict | None = None) -> dict:
    # 5a Reines Nachsehen, verändert nichts.
    ordner = konfig.daten_ordner()
    cfg = cfg or konfig.lade()
    conn = speicher.verbinde(ordner)
    try:
        return {"aktiv": bool(cfg.get("aktiv")), "config_gefunden": cfg["_config_gefunden"],
                "im_zeitfenster": konfig.im_zeitfenster(cfg), "daten_ordner": str(ordner),
                "feeds": [dict(z) for z in conn.execute("SELECT * FROM wp_feed_status ORDER BY quelle")],
                "indikatoren": {z[0]: z[1] for z in conn.execute("SELECT typ, COUNT(*) FROM wp_entitaet GROUP BY typ")},
                "ereignisse": {z[0]: z[1] for z in conn.execute("SELECT art, COUNT(*) FROM wp_ereignis GROUP BY art")}}
    finally:
        conn.close()

"""
Wachposten – feeds.py
=====================
FEED-AGGREGATOR: holt öffentliche Threat-Intel-Listen ab und bringt sie ins
gemeinsame Schema (schema.Beobachtung).

RECHTLICHER RAHMEN: Dieses Modul LIEST nur öffentlich angebotene Listen bei
deren Herausgebern ab (so, wie die Herausgeber es vorsehen). Es schickt nichts
an die gelisteten Adressen, prüft sie nicht und verbindet sich nie mit ihnen.

Stand der Endpunkte (gemessen am 26.11.2026):
  feodo          ohne Key   JSON
  cisa_kev       ohne Key   JSON (~1,9 MB, darum mit ETag = nur bei Änderung laden)
  cert_bund      ohne Key   RSS
  spamhaus_drop  ohne Key   JSON-Zeilen
  urlhaus        MIT Key    seit 21.10.2026 Pflicht (kostenlos: https://auth.abuse.ch/)
  threatfox      MIT Key    derselbe abuse.ch-Key
  greynoise      ohne Key möglich (gemessenes Limit: 25 Abfragen), Einzelabfrage statt Liste
urlhaus/threatfox konnten mangels Key NICHT am echten Dienst gemessen werden;
ihre Parser folgen der Herausgeber-Doku und sind entsprechend als ungemessen
zu betrachten, bis dein erster Lauf mit Key "ok" meldet.
"""
from __future__ import annotations

import csv
import io
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from xml.etree import ElementTree

from . import speicher
from .konfig import schluessel
from .schema import (MITTEL, NIEDRIG, TYP_ADVISORY, TYP_CVE, TYP_DOMAIN, TYP_HASH, TYP_IP,
                     TYP_NETZ, TYP_URL, Beobachtung, ist_oeffentliche_ip, jetzt_iso, normalisiere, zu_iso)

KENNUNG = "CAT-Wachposten/1.0 (privat; nur lesender Feed-Abruf)"
KEY_HINWEIS = ("Kein abuse.ch-Auth-Key vorhanden. Kostenlos beantragen: https://auth.abuse.ch/ "
               "und in schluessel.toml als abusech eintragen (siehe README). Feed wird übersprungen.")


# 1 _hole – eine Datei per HTTPS abrufen (klein, höflich, begrenzt)
def _hole(url: str, cfg: dict, etag: str | None = None, geaendert: str | None = None,
          kopf: dict | None = None, daten: bytes | None = None) -> dict:
    # 1a Rückgabe ist immer ein Wörterbuch mit "code" (HTTP-Status oder 0 bei
    #    Netzfehler) – diese Funktion wirft nie einen Fehler nach außen.
    kopfzeilen = {"User-Agent": KENNUNG, "Accept": "*/*", **(kopf or {})}
    # 1b ETag / If-Modified-Since: "Schick mir die Datei nur, wenn sie sich
    #    geändert hat." Spart bei großen Feeds fast den ganzen Download.
    if etag:
        kopfzeilen["If-None-Match"] = etag
    if geaendert:
        kopfzeilen["If-Modified-Since"] = geaendert
    grenze = int(cfg["feeds"]["max_megabyte"]) * 1024 * 1024
    anfrage = urllib.request.Request(url, data=daten, headers=kopfzeilen)
    try:
        with urllib.request.urlopen(anfrage, timeout=float(cfg["feeds"]["timeout_sekunden"])) as antwort:
            # 1c Höchstens "grenze" Bytes lesen. Ein kaputter oder böswilliger
            #    Server kann so nicht den Arbeitsspeicher füllen.
            roh = antwort.read(grenze + 1)
            if len(roh) > grenze:
                return {"code": 0, "fehler": f"Antwort größer als {cfg['feeds']['max_megabyte']} MB – abgebrochen"}
            return {"code": antwort.status, "text": roh.decode("utf-8", "replace"),
                    "etag": antwort.headers.get("ETag"), "geaendert": antwort.headers.get("Last-Modified")}
    except urllib.error.HTTPError as fehler:
        # 1d Auch Fehlerantworten kurz mitlesen: GreyNoise z. B. antwortet mit
        #    404 und trotzdem sinnvollem Inhalt ("nicht beobachtet").
        try:
            text = fehler.read(4096).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            text = ""
        return {"code": fehler.code, "text": text, "fehler": f"HTTP {fehler.code}",
                "warten": fehler.headers.get("x-ratelimit-reset") if fehler.headers else None}
    except Exception as fehler:  # noqa: BLE001 – Netz weg, DNS, TLS, Timeout ...
        # 1e NIE die URL in die Meldung schreiben: Bei abuse.ch steckt der
        #    Key in der URL. Nur der Rechnername und die Fehlerart.
        return {"code": 0, "fehler": f"{type(fehler).__name__} bei {urlsplit(url).hostname}"}


# 2 lese_feodo – Feodo Tracker (Botnet-Steuerserver) ins Schema bringen
def lese_feodo(text: str, confidence: str) -> list[Beobachtung]:
    # 2a Gemessene Felder: ip_address, port, status, hostname, as_number,
    #    as_name, country, first_seen, last_online, malware.
    ergebnis = []
    for e in json.loads(text):
        ergebnis.append(Beobachtung(
            indikator=str(e.get("ip_address", "")), typ=TYP_IP, quelle="feodo", confidence=confidence,
            erstbeobachtung=e.get("first_seen"), letzte_aktualisierung=e.get("last_online"),
            kontext=f"Botnet-Steuerserver (C2), Status {e.get('status')}, Port {e.get('port')}, "
                    f"AS{e.get('as_number')} {e.get('as_name')}",
            merkmale={"malware": e.get("malware"), "land": e.get("country"), "port": e.get("port"),
                      "link": f"https://feodotracker.abuse.ch/browse/host/{e.get('ip_address')}/"}))
    return ergebnis


# 3 lese_urlhaus – URLhaus (Adressen, die Schadsoftware ausliefern)
def lese_urlhaus(text: str, confidence: str) -> list[Beobachtung]:
    # 3a Format laut Doku (UNGEMESSEN, Key nötig): CSV mit Kommentarzeilen (#)
    #    und den Spalten id, dateadded, url, url_status, last_online, threat,
    #    tags, urlhaus_link, reporter.
    ergebnis = []
    zeilen = (z for z in io.StringIO(text) if z.strip() and not z.startswith("#"))
    for spalten in csv.reader(zeilen):
        if len(spalten) < 8:
            continue
        _id, datum, url, status, zuletzt, bedrohung, tags, link = [s.strip() for s in spalten[:8]]
        merkmale = {"tags": tags, "link": link, "status": status}
        kontext = f"Malware-Auslieferung ({bedrohung}), Status {status}, Tags: {tags}"
        ergebnis.append(Beobachtung(url, TYP_URL, "urlhaus", confidence, datum,
                                    zuletzt if zuletzt and zuletzt != "None" else datum, kontext, merkmale))
        # 3b Zusätzlich den Rechner hinter der Adresse als eigenen Indikator
        #    führen. Nur so fällt später auf, wenn dieselbe IP auch an DEINER
        #    Tür geklopft hat.
        host = urlsplit(url).hostname or ""
        typ = TYP_IP if normalisiere(TYP_IP, host) else TYP_DOMAIN
        ergebnis.append(Beobachtung(host, typ, "urlhaus", confidence, datum, datum,
                                    f"Host einer gelisteten Malware-Adresse ({bedrohung})", merkmale))
    return ergebnis


# 4 lese_threatfox – ThreatFox (gemischte Indikatoren aus der Community)
def lese_threatfox(text: str, confidence: str) -> list[Beobachtung]:
    # 4a Format laut API-Doku (UNGEMESSEN, Key nötig): {"query_status": "ok",
    #    "data": [{ioc, ioc_type, threat_type_desc, malware_printable,
    #    confidence_level, first_seen, last_seen, ...}]}
    daten = json.loads(text)
    if daten.get("query_status") != "ok" or not isinstance(daten.get("data"), list):
        return []
    arten = {"domain": TYP_DOMAIN, "url": TYP_URL, "md5_hash": TYP_HASH,
             "sha1_hash": TYP_HASH, "sha256_hash": TYP_HASH}
    ergebnis = []
    for e in daten["data"]:
        art, wert = e.get("ioc_type", ""), str(e.get("ioc", ""))
        if art == "ip:port":
            # 4b "1.2.3.4:443" -> IP und Port trennen (Port wandert in die Merkmale).
            wert, _, port = wert.rpartition(":")
            typ = TYP_IP
        else:
            typ, port = arten.get(art), None
        if not typ:
            continue
        # 4c ThreatFox liefert pro Eintrag eine eigene Sicherheit (0-100).
        #    Unter 50 stufen wir auf "niedrig" herab – das ist dann ungeprüfte
        #    Community-Meldung, keine seriöse Sekundärquelle.
        try:
            stufe = NIEDRIG if int(e.get("confidence_level", 50)) < 50 else confidence
        except (TypeError, ValueError):
            stufe = confidence
        ergebnis.append(Beobachtung(
            wert, typ, "threatfox", stufe, e.get("first_seen"), e.get("last_seen") or e.get("first_seen"),
            f"{e.get('threat_type_desc') or e.get('threat_type')} ({e.get('malware_printable')})",
            {"malware": e.get("malware_printable"), "port": port, "tags": e.get("tags"),
             "quell_confidence": e.get("confidence_level"),
             "link": f"https://threatfox.abuse.ch/ioc/{e.get('id')}/"}))
    return ergebnis


# 5 lese_kev – CISA "Known Exploited Vulnerabilities" (aktiv ausgenutzte Lücken)
def lese_kev(text: str, confidence: str) -> list[Beobachtung]:
    # 5a Gemessene Felder: cveID, vendorProject, product, vulnerabilityName,
    #    dateAdded, shortDescription, knownRansomwareCampaignUse (+ weitere).
    daten = json.loads(text)
    stand = daten.get("dateReleased")
    ergebnis = []
    for e in daten.get("vulnerabilities", []):
        ergebnis.append(Beobachtung(
            str(e.get("cveID", "")), TYP_CVE, "cisa_kev", confidence, e.get("dateAdded"), stand,
            f"{e.get('vendorProject')} {e.get('product')}: {e.get('vulnerabilityName')}",
            {"ransomware": e.get("knownRansomwareCampaignUse"), "frist": e.get("dueDate"),
             "link": f"https://nvd.nist.gov/vuln/detail/{e.get('cveID')}"}))
    return ergebnis


# 6 lese_certbund – Warnmeldungen des CERT-Bund (BSI) aus dem RSS-Feed
def lese_certbund(text: str, confidence: str) -> list[Beobachtung]:
    # 6a Sicherheitsriegel: XML mit DOCTYPE/ENTITY wird abgelehnt. Solche
    #    Einträge braucht ein RSS-Feed nicht, sie sind aber der Hebel für
    #    bekannte Angriffe auf XML-Leser ("Entity-Bomben").
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("RSS enthält DOCTYPE/ENTITY – aus Sicherheitsgründen nicht gelesen")
    ergebnis = []
    # 6b Gemessene Felder je <item>: title, link, description, category, pubDate.
    #    Die Meldungsnummer (WID-SEC-...) steht im Link hinter "name=".
    for item in ElementTree.fromstring(text).iter("item"):
        link = (item.findtext("link") or "").strip()
        nummer = re.search(r"name=(WID-SEC-\d{4}-\d+)", link)
        if not nummer:
            continue
        try:
            datum = parsedate_to_datetime(item.findtext("pubDate") or "")
        except (TypeError, ValueError):
            datum = None
        ergebnis.append(Beobachtung(
            nummer.group(1), TYP_ADVISORY, "cert_bund", confidence, None, datum,
            (item.findtext("title") or "").strip(),
            {"risiko": (item.findtext("category") or "").strip(), "link": link}))
    return ergebnis


# 7 lese_spamhaus – Spamhaus DROP (gekaperte / kriminell genutzte Netzbereiche)
def lese_spamhaus(text: str, confidence: str) -> list[Beobachtung]:
    # 7a Gemessen: eine JSON-Zeile pro Netz {"cidr","sblid","rir"}; die
    #    letzte Zeile ist {"type":"metadata","timestamp":...}. Einzelne Netze
    #    haben KEIN eigenes Datum – als "letzter Stand" dient der Listen-Stempel.
    eintraege, stand = [], None
    for zeile in text.splitlines():
        zeile = zeile.strip()
        if not zeile:
            continue
        e = json.loads(zeile)
        if e.get("type") == "metadata":
            stand = e.get("timestamp")
        elif e.get("cidr"):
            eintraege.append(e)
    return [Beobachtung(e["cidr"], TYP_NETZ, "spamhaus_drop", confidence, None, stand,
                        f"Netzbereich auf der DROP-Liste (Eintrag {e.get('sblid')}, Vergabestelle {e.get('rir')})",
                        {"sbl": e.get("sblid"), "link": f"https://check.spamhaus.org/sbl/query/{e.get('sblid')}"})
            for e in eintraege]


# 8 _anfrage_fuer – Adresse, Kopfzeilen und Leser für einen Feed bestimmen
def _anfrage_fuer(name: str, cfg: dict) -> dict:
    # 8a Rückgabe {"fehlt_key": True}, wenn der Feed einen Key braucht und
    #    keiner da ist -> der Aufrufer überspringt sauber.
    frei = {
        "feodo": ("https://feodotracker.abuse.ch/downloads/ipblocklist.json", lese_feodo),
        "cisa_kev": ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", lese_kev),
        "cert_bund": ("https://wid.cert-bund.de/content/public/securityAdvisory/rss", lese_certbund),
        "spamhaus_drop": ("https://www.spamhaus.org/drop/drop_v4.json", lese_spamhaus),
    }
    if name in frei:
        return {"url": frei[name][0], "leser": frei[name][1]}
    key = schluessel(cfg, "abusech")
    # 8b Der Key darf nur aus harmlosen Zeichen bestehen, weil er bei URLhaus
    #    Teil der Adresse wird.
    if not key or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", key):
        return {"fehlt_key": True}
    if name == "urlhaus":
        return {"url": f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", "leser": lese_urlhaus}
    if name == "threatfox":
        tage = min(7, max(1, int(cfg["feeds"]["threatfox"].get("tage", 1))))
        return {"url": "https://threatfox-api.abuse.ch/api/v1/", "leser": lese_threatfox,
                "kopf": {"Auth-Key": key, "Content-Type": "application/json"},
                "daten": json.dumps({"query": "get_iocs", "days": tage}).encode()}
    return {}


FEED_NAMEN = ("feodo", "urlhaus", "threatfox", "cisa_kev", "cert_bund", "spamhaus_drop")


# 9 ziehe_feed – EINEN Feed abholen, einlesen, speichern
def ziehe_feed(name: str, cfg: dict, conn, erzwinge: bool = False) -> dict:
    # 9a Diese Funktion stürzt nie ab. Jeder Ausgang hat einen Status:
    #    ok / unveraendert / gedrosselt / aus / uebersprungen_kein_key / fehler
    bericht = {"quelle": name, "status": "aus", "anzahl": 0, "neu": 0, "meldung": ""}
    einstellung = cfg["feeds"].get(name) or {}
    if not cfg["feeds"].get("aktiv") or not einstellung.get("aktiv"):
        return bericht
    stand = speicher.feed_status(conn, name)
    jetzt = jetzt_iso()
    # 9b Drosselung: Liegt der letzte Versuch noch nicht "abstand_stunden"
    #    zurück, passiert nichts. "erzwinge" (Handaufruf) umgeht das, aber nie
    #    die harte 1-Stunden-Untergrenze aus konfig.py.
    if stand.get("letzter_versuch"):
        seit = datetime.now(timezone.utc) - datetime.strptime(
            stand["letzter_versuch"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        abstand = 1.0 if erzwinge else float(einstellung.get("abstand_stunden", 6))
        if seit < timedelta(hours=abstand):
            return {**bericht, "status": "gedrosselt",
                    "meldung": f"letzter Versuch vor {int(seit.total_seconds() // 60)} min"}
    anfrage = _anfrage_fuer(name, cfg)
    if anfrage.get("fehlt_key"):
        speicher.setze_feed_status(conn, name, status="uebersprungen_kein_key", meldung=KEY_HINWEIS)
        conn.commit()
        return {**bericht, "status": "uebersprungen_kein_key", "meldung": KEY_HINWEIS}
    if not anfrage:
        return {**bericht, "status": "fehler", "meldung": "unbekannter Feed"}
    speicher.setze_feed_status(conn, name, letzter_versuch=jetzt)
    conn.commit()
    antwort = _hole(anfrage["url"], cfg, stand.get("etag"), stand.get("last_modified"),
                    anfrage.get("kopf"), anfrage.get("daten"))
    # 9c 304 = "hat sich nicht geändert": nichts zu tun, aber ein Erfolg.
    if antwort["code"] == 304:
        speicher.setze_feed_status(conn, name, letzter_erfolg=jetzt, status="unveraendert", meldung="")
        conn.commit()
        return {**bericht, "status": "unveraendert"}
    if antwort["code"] != 200:
        meldung = antwort.get("fehler", "unbekannter Fehler")
        if antwort["code"] in (401, 403, 410):
            meldung += " – Zugang verweigert/abgeschaltet (Key prüfen, siehe README)"
        speicher.setze_feed_status(conn, name, status="fehler", meldung=meldung)
        conn.commit()
        return {**bericht, "status": "fehler", "meldung": meldung}
    try:
        beobachtungen = anfrage["leser"](antwort["text"], cfg["confidence"].get(name, MITTEL))
    except Exception as fehler:  # noqa: BLE001 – Format geändert, kaputte Daten ...
        meldung = f"Format nicht lesbar ({type(fehler).__name__}) – Herausgeber hat evtl. das Format geändert"
        speicher.setze_feed_status(conn, name, status="fehler", meldung=meldung)
        conn.commit()
        return {**bericht, "status": "fehler", "meldung": meldung}
    # 9d Speichern. Ungültige Einträge werden gezählt, nicht verschwiegen.
    grenze = int(cfg["feeds"]["max_eintraege_pro_feed"])
    gueltig = neu = 0
    for b in beobachtungen[:grenze]:
        if b.gueltig():
            gueltig += 1
            neu += speicher.merke_beobachtung(conn, b, jetzt)
    # 9e Eine Antwort ohne einen einzigen brauchbaren Eintrag ist KEIN Erfolg:
    #    "es kam etwas" heißt nicht "es bedeutet etwas".
    if gueltig == 0:
        meldung = "Antwort kam, enthielt aber keinen lesbaren Eintrag"
        speicher.setze_feed_status(conn, name, status="fehler", meldung=meldung, anzahl=0)
        conn.commit()
        return {**bericht, "status": "fehler", "meldung": meldung}
    speicher.setze_feed_status(conn, name, letzter_erfolg=jetzt, letzter_inhalt=jetzt, status="ok", meldung="",
                               anzahl=gueltig, etag=antwort.get("etag"), last_modified=antwort.get("geaendert"))
    conn.commit()
    verworfen = len(beobachtungen) - gueltig
    return {**bericht, "status": "ok", "anzahl": gueltig, "neu": neu,
            "meldung": f"{verworfen} Einträge verworfen/über Grenze" if verworfen else ""}


# 10 ziehe_alle – alle Feeds nacheinander, mit Pause dazwischen
def ziehe_alle(cfg: dict, conn, erzwinge: bool = False) -> list[dict]:
    # 10a Nacheinander statt gleichzeitig und mit Pause: hält Netz- und
    #     CPU-Last klein, während die GPU dem Sprachmodell gehört.
    berichte = []
    for name in FEED_NAMEN:
        bericht = ziehe_feed(name, cfg, conn, erzwinge)
        berichte.append(bericht)
        if bericht["status"] in ("ok", "unveraendert", "fehler"):
            time.sleep(float(cfg["feeds"]["pause_sekunden"]))
    return berichte


# 11 greynoise – Einzelabfrage "ist diese IP als Internet-Scanner bekannt?"
def greynoise(ip: str, cfg: dict, conn, nur_cache: bool = False) -> dict | None:
    # 11a ACHTUNG DATENFLUSS: Hier verlässt eine Angreifer-IP dein System und
    #     geht an GreyNoise (USA). Darum eigener Schalter [greynoise] aktiv,
    #     Standard AUS, und private/eigene Adressen werden nie gesendet.
    # 11b Rückgabe None = nicht abgefragt (aus, Limit, Fehler). Das ist etwas
    #     anderes als "abgefragt und nicht bekannt" (noise = False).
    if not ist_oeffentliche_ip(ip):
        return None
    gemerkt = speicher.cache_lies(conn, f"greynoise:{ip}")
    if gemerkt:
        alter = datetime.now(timezone.utc) - datetime.strptime(
            gemerkt[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if alter < timedelta(days=float(cfg["greynoise"]["cache_tage"])) or nur_cache:
            return {**gemerkt[0], "abgefragt": gemerkt[1]}
    if nur_cache or not cfg["greynoise"].get("aktiv"):
        return None
    # 11c Hat GreyNoise zuletzt "Limit erreicht" gemeldet, bis dahin Ruhe geben.
    sperre = speicher.cache_lies(conn, "greynoise:sperre")
    if sperre and time.time() < float(sperre[0].get("bis", 0)):
        return None
    key = schluessel(cfg, "greynoise")
    antwort = _hole(f"https://api.greynoise.io/v3/community/{ip}", cfg, kopf={"key": key} if key else None)
    if antwort["code"] == 429:
        try:
            bis = float(antwort.get("warten") or 0)
        except ValueError:
            bis = 0
        speicher.cache_schreib(conn, "greynoise:sperre", {"bis": bis or time.time() + 86400})
        conn.commit()
        return None
    # 11d Gemessen: 200 = bekannt, 404 = "nicht beobachtet" (beides sind
    #     gültige Antworten mit JSON-Inhalt). Alles andere = keine Aussage.
    if antwort["code"] not in (200, 404):
        return None
    try:
        d = json.loads(antwort.get("text") or "")
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict) or "noise" not in d:
        return None
    ergebnis = {"noise": bool(d.get("noise")), "riot": bool(d.get("riot")),
                "einstufung": str(d.get("classification") or ""), "name": str(d.get("name") or "")[:100],
                "zuletzt": zu_iso(d.get("last_seen")), "link": str(d.get("link") or "")[:200]}
    speicher.cache_schreib(conn, f"greynoise:{ip}", ergebnis)
    speicher.audit(_ordner(conn), "greynoise_abfrage", ip=ip)
    conn.commit()
    return {**ergebnis, "abgefragt": jetzt_iso()}


# 12 _ordner – den Ordner der geöffneten Datenbank herausfinden
def _ordner(conn):
    # 12a Damit das Audit-Log immer neben der Datenbank landet, die gerade
    #     benutzt wird (wichtig für Proben mit Wegwerf-Ordner).
    from pathlib import Path
    return Path(conn.execute("PRAGMA database_list").fetchone()[2]).parent

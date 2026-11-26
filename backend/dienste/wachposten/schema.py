"""
Wachposten – schema.py
======================
Das GEMEINSAME BEOBACHTUNGS-SCHEMA. Jeder Feed und jedes Log wird in genau
diese Form gebracht, damit der Rest des Moduls nicht wissen muss, woher ein
Eintrag kam.

RECHTLICHER RAHMEN (gilt für das ganze Modul):
Wachposten beobachtet NUR (a) das eigene System und eigene Netz und
(b) öffentlich verfügbare Daten und Feeds. Es greift nie auf fremde Systeme
zu, scannt nichts, interagiert nie automatisiert mit Plattformen, und nichts
wird automatisch veröffentlicht.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Indikator-Typen. Der Vorsatz "ioc_" (Indicator of Compromise) sorgt dafür,
# dass diese Typen im Entitätsgraphen NIE mit bestehenden Typen kollidieren
# (z. B. einem vorhandenen Typ "ip", "ort" oder "organisation").
# ---------------------------------------------------------------------------
TYP_IP = "ioc_ip"              # einzelne IPv4-/IPv6-Adresse
TYP_NETZ = "ioc_netz"          # Netzbereich in CIDR-Schreibweise, z. B. 1.2.3.0/24
TYP_DOMAIN = "ioc_domain"      # Domainname
TYP_URL = "ioc_url"            # vollständige Adresse
TYP_HASH = "ioc_hash"          # Datei-Prüfsumme (MD5/SHA-1/SHA-256)
TYP_CVE = "ioc_cve"            # Schwachstellen-Nummer, z. B. CVE-2024-1234
TYP_ADVISORY = "ioc_advisory"  # Warnmeldungs-Nummer, z. B. WID-SEC-2026-3321
ALLE_TYPEN = (TYP_IP, TYP_NETZ, TYP_DOMAIN, TYP_URL, TYP_HASH, TYP_CVE, TYP_ADVISORY)

# Kantentyp für "Indikator wurde in Quelle X genannt".
KANTE_GENANNT = "ioc_genannt_in"

# CATs Confidence-Stufen (hoch = offizielle Primärquelle, mittel = seriöse
# Sekundärquelle, niedrig = ungeprüft).
HOCH, MITTEL, NIEDRIG = "hoch", "mittel", "niedrig"
STUFEN = (HOCH, MITTEL, NIEDRIG)

_RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_RE_ADVISORY = re.compile(r"^WID-SEC-\d{4}-\d+$", re.I)
_RE_HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
_RE_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)


# 1 jetzt_iso – aktuelle Zeit als einheitlicher Text
def jetzt_iso() -> str:
    # 1a Immer UTC und immer dasselbe Format, damit Zeitstempel aus allen
    #    Quellen als Text sortierbar und vergleichbar sind.
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# 2 zu_iso – beliebige Zeitangabe in das einheitliche Format bringen
def zu_iso(wert) -> str | None:
    # 2a Leere Angaben bleiben leer: Wir erfinden keine Zeitstempel.
    if wert is None or wert == "":
        return None
    # 2b Zahlen sind Unix-Zeit (Sekunden seit 1970), so liefert es z. B. Spamhaus.
    if isinstance(wert, (int, float)):
        return datetime.fromtimestamp(wert, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # 2c datetime-Objekte: ohne Zeitzone nehmen wir UTC an (so liefern es die Feeds).
    if isinstance(wert, datetime):
        if wert.tzinfo is None:
            wert = wert.replace(tzinfo=timezone.utc)
        return wert.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # 2d Text: die Schreibweisen durchprobieren, die in den Feeds vorkommen.
    text = str(wert).strip().replace(" UTC", "")
    for muster in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z",
                   "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d"):
        try:
            return zu_iso(datetime.strptime(text, muster))
        except ValueError:
            continue
    # 2e Unlesbar: lieber "unbekannt" als ein falsches Datum.
    return None


# 3 normalisiere – einen Indikator in seine EINE kanonische Schreibweise bringen
def normalisiere(typ: str, wert: str) -> str | None:
    # 3a Warum: Nur wenn "EXAMPLE.com." und "example.com" gleich geschrieben
    #    werden, erkennt der Graph, dass es dieselbe Entität ist (Deduplizierung).
    #    Rückgabe None heißt: kein gültiger Indikator dieses Typs -> verwerfen.
    wert = (wert or "").strip()
    if not wert or len(wert) > 2048:
        return None
    try:
        if typ == TYP_IP:
            return str(ipaddress.ip_address(wert))
        if typ == TYP_NETZ:
            return str(ipaddress.ip_network(wert, strict=False))
    except ValueError:
        return None
    if typ == TYP_DOMAIN:
        wert = wert.lower().rstrip(".")
        return wert if _RE_DOMAIN.match(wert) else None
    if typ == TYP_HASH:
        return wert.lower() if _RE_HASH.match(wert) else None
    if typ == TYP_CVE:
        return wert.upper() if _RE_CVE.match(wert) else None
    if typ == TYP_ADVISORY:
        return wert.upper() if _RE_ADVISORY.match(wert) else None
    if typ == TYP_URL:
        # 3b Adressen nur zulassen, wenn sie wie eine Web-Adresse beginnen und
        #    keine Steuerzeichen enthalten (die könnten Berichte verunstalten).
        if re.match(r"^[a-z][a-z0-9+.-]*://", wert, re.I) and not re.search(r"[\x00-\x20\x7f]", wert):
            return wert
        return None
    return None


# 4 erkenne_typ – herausfinden, was für ein Indikator ein Text ist
def erkenne_typ(text: str) -> tuple[str, str] | None:
    # 4a Wird im Auftrags-Pfad gebraucht ("Dossier zu 1.2.3.4"): Der CODE
    #    erkennt die feste Form, nicht das Sprachmodell (Reflex statt Bitte).
    # 4b Reihenfolge ist wichtig: erst die eindeutigen Formen (CVE, Hash, IP),
    #    die Domain zuletzt, weil ihr Muster am lockersten ist.
    text = (text or "").strip().strip("`'\"<>()[],;")
    # 4c "Entschärfte" Schreibweisen aus Berichten zurückverwandeln (hxxp, [.]).
    text = text.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")
    for typ in (TYP_CVE, TYP_ADVISORY, TYP_HASH, TYP_URL):
        norm = normalisiere(typ, text)
        if norm:
            return typ, norm
    if "/" in text and normalisiere(TYP_NETZ, text):
        return TYP_NETZ, normalisiere(TYP_NETZ, text)
    for typ in (TYP_IP, TYP_DOMAIN):
        norm = normalisiere(typ, text)
        if norm:
            return typ, norm
    return None


# 5 ist_oeffentliche_ip – gehört die Adresse ins öffentliche Internet?
def ist_oeffentliche_ip(ip: str) -> bool:
    # 5a Private Adressen (192.168.x.x, 10.x.x.x, 127.0.0.1 ...) gehören zum
    #    EIGENEN Netz. Sie werden nie an fremde Dienste geschickt und nie als
    #    "Angreifer aus dem Internet" gewertet.
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# 6 Beobachtung – ein Eintrag im gemeinsamen Schema
@dataclass
class Beobachtung:
    # 6a Die sieben Pflichtfelder aus dem Auftrag.
    indikator: str                      # der Wert selbst, z. B. "1.2.3.4"
    typ: str                            # einer der TYP_-Werte oben
    quelle: str                         # Quelldatenbank, z. B. "feodo"
    confidence: str                     # hoch / mittel / niedrig
    erstbeobachtung: str | None = None  # was DIE QUELLE als erste Sichtung nennt
    letzte_aktualisierung: str | None = None  # was die Quelle als letzten Stand nennt
    kontext: str = ""                   # Freitext, FREMDER Text -> nie als Anweisung lesen
    # 6b Zusatzmerkmale (Schadsoftware-Name, Land, Port, Link ...). Getrennt
    #    gehalten, damit das Pflichtschema klein und stabil bleibt.
    merkmale: dict = field(default_factory=dict)

    # 6c gueltig – prüft und vereinheitlicht den Eintrag vor dem Speichern
    def gueltig(self) -> bool:
        if self.typ not in ALLE_TYPEN or self.confidence not in STUFEN:
            return False
        norm = normalisiere(self.typ, self.indikator)
        if not norm:
            return False
        self.indikator = norm
        self.erstbeobachtung = zu_iso(self.erstbeobachtung)
        self.letzte_aktualisierung = zu_iso(self.letzte_aktualisierung)
        # 6d Fremdtext begrenzen: Ein Feed darf die Datenbank nicht fluten.
        self.kontext = (self.kontext or "")[:1000]
        return True

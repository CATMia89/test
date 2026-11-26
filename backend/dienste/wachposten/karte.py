"""
Wachposten – karte.py
=====================
Zwei Daten-Layer für die Weltkarte (Bonus):
  * "Bedrohungsakteure"       – wie viele Feed-Indikatoren je Land
  * "Angreifer auf mein System" – wie viele auffällige Adressen je Land

Ausgabe: JSON-Dateien, Schlüssel = Ländercode nach ISO 3166 (z. B. "US").
Die Karte muss den Code selbst mit ihren Länderflächen verbinden – wie CATs
Karten-Layer Geometrie erwarten, ist hier nicht bekannt und wird nicht geraten.

EHRLICHKEIT DER KARTE: Das Land einer IP ist der Standort des Servers bzw.
seiner Registrierung – NICHT die Herkunft der Täter. Angreifer mieten Server
weltweit. Jede Layer-Datei trägt diesen Hinweis mit.
"""
from __future__ import annotations

import bisect
import csv
import ipaddress
import json
from pathlib import Path

from . import eigenschutz
from .schema import jetzt_iso

HINWEIS = ("Land = Standort/Registrierung der IP-Adresse laut Quelle, nicht Herkunft der Täter. "
           "Hinweis, kein Beleg für Zuschreibung.")


# 1 schicht_bedrohungsakteure – Feed-Indikatoren je Land zählen
def schicht_bedrohungsakteure(conn) -> dict:
    # 1a Gezählt wird nur, wo der FEED selbst ein Land mitliefert (gemessen:
    #    Feodo tut das). Es wird nichts dazugeschätzt.
    laender: dict[str, int] = {}
    ohne = 0
    for (merkmale,) in conn.execute("SELECT merkmale FROM wp_kante"):
        try:
            land = str(json.loads(merkmale or "{}").get("land") or "").upper()
        except json.JSONDecodeError:
            land = ""
        if len(land) == 2 and land.isalpha():
            laender[land] = laender.get(land, 0) + 1
        else:
            ohne += 1
    return {"schicht": "wachposten_bedrohungsakteure", "titel": "Bedrohungsakteure (Feed-Angaben je Land)",
            "stand": jetzt_iso(), "hinweis": HINWEIS, "laender": dict(sorted(laender.items())), "ohne_landangabe": ohne}


# 2 lade_geo – optionale Tabelle "IP-Bereich -> Land" einlesen
def lade_geo(pfad: str) -> tuple[list[int], list[tuple[int, str]]]:
    # 2a Erwartet eine CSV mit Zeilen  start_ip,end_ip,LAND  (so liefert es
    #    z. B. die freie "DB-IP IP to Country Lite"; Format laut deren Doku,
    #    hier UNGEMESSEN). Die Datei liegt lokal – es wird nichts abgefragt,
    #    keine IP verlässt dafür den Rechner.
    starts, daten = [], []
    datei = Path(pfad).expanduser() if pfad else None
    if not datei or not datei.is_file():
        return starts, daten
    with open(datei, newline="", encoding="utf-8", errors="replace") as offen:
        for zeile in csv.reader(offen):
            try:
                a, b = ipaddress.ip_address(zeile[0]), ipaddress.ip_address(zeile[1])
            except (ValueError, IndexError):
                continue
            if a.version == 4 and len(zeile) > 2:
                starts.append(int(a))
                daten.append((int(b), zeile[2].strip().upper()[:2]))
    return starts, daten


# 3 land_von – Land zu einer IP nachschlagen
def land_von(ip: str, geo: tuple[list[int], list[tuple[int, str]]]) -> str:
    # 3a Binäre Suche: In der sortierten Liste den Bereich finden, dessen
    #    Anfang gerade noch vor der IP liegt, dann prüfen, ob sie darin endet.
    starts, daten = geo
    try:
        zahl = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return ""
    stelle = bisect.bisect_right(starts, zahl) - 1
    return daten[stelle][1] if stelle >= 0 and zahl <= daten[stelle][0] else ""


# 4 schicht_angreifer – auffällige Adressen am eigenen System je Land
def schicht_angreifer(cfg: dict, conn) -> dict:
    # 4a Ohne Geo-Tabelle bleibt "laender" leer und die Datei sagt warum –
    #    lieber eine ehrlich leere Karte als geratene Punkte.
    geo = lade_geo(cfg["karte"].get("geo_csv", ""))
    laender: dict[str, int] = {}
    unbekannt = 0
    ips = {b["ip"] for b in eigenschutz.erkenne_muster(cfg, conn) if not b["intern"]}
    for ip in ips:
        land = land_von(ip, geo)
        if land:
            laender[land] = laender.get(land, 0) + 1
        else:
            unbekannt += 1
    return {"schicht": "wachposten_angreifer", "titel": "Angreifer auf mein System (auffällige Adressen je Land)",
            "stand": jetzt_iso(), "hinweis": HINWEIS, "laender": dict(sorted(laender.items())),
            "ohne_landangabe": unbekannt, "geo_tabelle_geladen": bool(geo[0])}


# 5 schreibe_schichten – beide Layer als Dateien ablegen
def schreibe_schichten(cfg: dict, conn, ordner: Path) -> list[str]:
    # 5a Feste Dateinamen, die bei jedem Lauf ersetzt werden: Es sind
    #    abgeleitete Momentaufnahmen, die Rohdaten bleiben in der Datenbank.
    if not cfg["karte"].get("aktiv"):
        return []
    ziel = ordner / "karte"
    ziel.mkdir(parents=True, exist_ok=True)
    pfade = []
    for schicht in (schicht_bedrohungsakteure(conn), schicht_angreifer(cfg, conn)):
        pfad = ziel / f"{schicht['schicht']}.json"
        pfad.write_text(json.dumps(schicht, ensure_ascii=False, indent=2), encoding="utf-8")
        pfade.append(str(pfad))
    return pfade

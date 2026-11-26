#!/usr/bin/env python3
"""
Wachposten – honeypot.py  (OPTIONAL, STANDARD: AUS)
===================================================
Ein Schein-Dienst auf einem hohen Port. Er zeigt ein Begrüßungsbanner, liest
ein paar Bytes mit, schreibt EINE Protokollzeile und legt auf. Mehr nicht.

WAS ER NICHT KANN (absichtlich, es gibt dafür keinen Code):
  keine Anmeldung, keine Shell, keine Dateien, keine Weiterleitung, keine
  ausgehenden Verbindungen, keine Antwort außer einem festen Banner.

!!! WARNUNG !!!
  * Nur auf EIGENER Infrastruktur betreiben (eigener Rechner, eigener
    Anschluss). Nicht auf Arbeits-, Uni-, Miet- oder Fremdnetzen ohne Erlaubnis.
  * Ein offener Port zieht Aufmerksamkeit an. Aus dem Internet erreichbar wird
    er nur, wenn du am Router bewusst eine Portfreigabe einrichtest.
  * Das Protokoll enthält IP-Adressen (können personenbezogene Daten sein).

GETRENNT VOM REST: Diese Datei importiert NICHTS aus Wachposten oder CAT und
braucht nur Python selbst. Sie läuft als eigener Prozess mit minimalen
Rechten (siehe docs/wachposten/wachposten-honeypot.service). Stürzt sie ab,
betrifft das nichts anderes. Wachposten liest später nur die Protokolldatei.

Start von Hand (zum Ausprobieren):
  python3 honeypot.py --config <pfad>/wachposten.toml --daten <pfad>/honeypot
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

# Feste Banner. "ssh" sieht aus wie ein üblicher OpenSSH-Dienst, "http" wie ein Webserver.
BANNER_SSH = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"
ANTWORT_HTTP = b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

STANDARD = {"aktiv": False, "bind": "0.0.0.0", "port": 2222, "modus": "ssh", "max_gleichzeitig": 20,
            "max_pro_ip_pro_minute": 6, "max_bytes_pro_verbindung": 512, "sekunden_pro_verbindung": 20,
            "max_log_megabyte": 50}


# 1 lade_einstellungen – den Abschnitt [honeypot] aus der Config lesen
def lade_einstellungen(pfad: str | None) -> dict:
    # 1a Eigener kleiner Leser statt Import aus konfig.py: Der Honeypot soll
    #    mit dem restlichen Code nichts gemeinsam haben.
    cfg = dict(STANDARD)
    if pfad and Path(pfad).is_file():
        with open(pfad, "rb") as datei:
            cfg.update(tomllib.load(datei).get("honeypot", {}))
    # 1b Harte Grenzen, egal was eingetragen wurde.
    cfg["max_gleichzeitig"] = min(100, max(1, int(cfg["max_gleichzeitig"])))
    cfg["max_bytes_pro_verbindung"] = min(4096, max(0, int(cfg["max_bytes_pro_verbindung"])))
    cfg["sekunden_pro_verbindung"] = min(60, max(2, int(cfg["sekunden_pro_verbindung"])))
    cfg["max_log_megabyte"] = min(500, max(1, int(cfg["max_log_megabyte"])))
    return cfg


# 2 Honeypot – der Schein-Dienst
class Honeypot:
    def __init__(self, cfg: dict, ordner: Path):
        self.cfg = cfg
        self.logdatei = ordner / "honeypot.jsonl"
        self.offen = 0                         # gerade laufende Verbindungen
        self.je_ip: dict[str, list[float]] = {}  # Zeitpunkte der letzten Verbindungen je IP
        self.voll = False                      # True, sobald das Protokoll die Größengrenze erreicht hat

    # 2a schreibe – eine Protokollzeile anhängen
    def schreibe(self, eintrag: dict) -> None:
        # Größengrenze: Ein Angreifer soll die Festplatte nicht füllen können.
        # Ist die Grenze erreicht, wird nichts mehr geschrieben und der Dienst beendet sich.
        try:
            if self.logdatei.exists() and self.logdatei.stat().st_size > self.cfg["max_log_megabyte"] * 1024 * 1024:
                self.voll = True
                return
            # 0o644 = nur der Honeypot-Benutzer darf schreiben, andere dürfen lesen.
            # Lesbar muss sie sein, weil Wachposten (anderer Benutzer) sie auswertet.
            fd = os.open(self.logdatei, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            with os.fdopen(fd, "a", encoding="utf-8") as datei:
                datei.write(json.dumps(eintrag, ensure_ascii=True) + "\n")
        except OSError:
            self.voll = True

    # 2b zu_oft – kommt diese IP gerade zu häufig?
    def zu_oft(self, ip: str) -> bool:
        jetzt = time.monotonic()
        zeiten = [t for t in self.je_ip.get(ip, []) if jetzt - t < 60]
        zeiten.append(jetzt)
        self.je_ip[ip] = zeiten
        # Merkliste klein halten: Bei sehr vielen verschiedenen IPs komplett leeren.
        if len(self.je_ip) > 5000:
            self.je_ip = {ip: zeiten}
        return len(zeiten) > int(self.cfg["max_pro_ip_pro_minute"])

    # 2c bediene – eine einzelne Verbindung abwickeln
    async def bediene(self, leser: asyncio.StreamReader, schreiber: asyncio.StreamWriter) -> None:
        gegenstelle = schreiber.get_extra_info("peername") or ("?", 0)
        ip, quellport = str(gegenstelle[0]), int(gegenstelle[1])
        daten = b""
        self.offen += 1
        try:
            # Überlastschutz: zu viele Verbindungen oder zu oft dieselbe IP -> sofort auflegen (ohne Protokollzeile).
            if self.offen > self.cfg["max_gleichzeitig"] or self.zu_oft(ip) or self.voll:
                return
            frist = self.cfg["sekunden_pro_verbindung"]
            if self.cfg["modus"] == "ssh":
                # "Langsamer" Banner: Zeichen für Zeichen mit kleiner Pause.
                # Rein passiv – es wird nur der eigene feste Text gesendet.
                for zeichen in BANNER_SSH:
                    schreiber.write(bytes([zeichen]))
                    await schreiber.drain()
                    await asyncio.sleep(0.05)
            try:
                # Mitlesen, was die Gegenseite schickt – begrenzt in Menge und Zeit.
                daten = await asyncio.wait_for(leser.read(self.cfg["max_bytes_pro_verbindung"]), timeout=frist)
            except asyncio.TimeoutError:
                daten = b""
            if self.cfg["modus"] == "http":
                schreiber.write(ANTWORT_HTTP)
                await schreiber.drain()
            # Die empfangenen Bytes werden als Hex-Text gespeichert und NIE ausgeführt oder gedeutet.
            self.schreibe({"zeit": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "ip": ip,
                           "quellport": quellport, "port": self.cfg["port"], "modus": self.cfg["modus"],
                           "bytes": len(daten), "daten_hex": daten[:256].hex()})
        except (ConnectionError, OSError, asyncio.TimeoutError):
            pass  # Gegenseite hat aufgelegt o. Ä. – für einen Honeypot Alltag.
        finally:
            self.offen -= 1
            try:
                schreiber.close()
            except Exception:  # noqa: BLE001
                pass


# 3 laufe – den Dienst starten und offen halten
async def laufe(cfg: dict, ordner: Path) -> None:
    topf = Honeypot(cfg, ordner)
    server = await asyncio.start_server(topf.bediene, cfg["bind"], cfg["port"], limit=4096)
    print(f"Honeypot lauscht auf {cfg['bind']}:{cfg['port']} (Modus {cfg['modus']}). Protokoll: {topf.logdatei}", flush=True)
    async with server:
        # 3a Alle paar Sekunden nachsehen, ob das Protokoll voll ist; dann sauber beenden.
        while not topf.voll:
            await asyncio.sleep(5)
    print("Protokoll hat die Größengrenze erreicht – Honeypot beendet sich.", flush=True)


# 4 main – Vorbedingungen prüfen, dann starten
def main() -> int:
    parser = argparse.ArgumentParser(description="Wachposten Mini-Honeypot (protokolliert nur)")
    parser.add_argument("--config", help="Pfad zur wachposten.toml")
    parser.add_argument("--daten", required=True, help="Ordner für honeypot.jsonl")
    args = parser.parse_args()
    cfg = lade_einstellungen(args.config)
    # 4a AUS-SCHALTER: ohne  [honeypot] aktiv = true  startet nichts.
    if not cfg.get("aktiv"):
        print("Honeypot ist ausgeschaltet ([honeypot] aktiv = false). Nichts gestartet.")
        return 0
    # 4b Nie als root: Ein Dienst, der Fremddaten annimmt, bekommt keine Systemrechte.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("Abbruch: Der Honeypot läuft nicht als root. Als normaler Benutzer bzw. über die systemd-Vorlage starten.")
        return 2
    # 4c Nur hohe Ports: Ports unter 1024 bräuchten Sonderrechte und kollidieren mit echten Diensten.
    if not 1024 <= int(cfg["port"]) <= 65535 or cfg["modus"] not in ("ssh", "http"):
        print("Abbruch: port muss zwischen 1024 und 65535 liegen, modus muss 'ssh' oder 'http' sein.")
        return 2
    ordner = Path(args.daten)
    ordner.mkdir(parents=True, exist_ok=True)
    try:
        asyncio.run(laufe(cfg, ordner))
    except KeyboardInterrupt:
        pass
    except OSError as fehler:
        print(f"Abbruch: Port konnte nicht geöffnet werden ({fehler}).")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

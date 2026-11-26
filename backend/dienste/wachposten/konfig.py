"""
Wachposten – konfig.py
======================
Lädt die Einstellungen (TOML-Datei), legt Standardwerte darunter und kennt
die Ordner des Moduls. Enthält auch die HARTEN BREMSEN: Werte, die der Code
nicht unterschreitet, egal was in der Config steht.
"""
from __future__ import annotations

import copy
import os
import re
import tomllib
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Projektordner: nach Bauregel über backend/core/pfade.py. Der Rückfall auf
# "relativ zu dieser Datei" greift nur, wenn pfade.py nicht importierbar ist
# (z. B. in der Probe außerhalb von cat_full).
# ---------------------------------------------------------------------------
try:
    from backend.core.pfade import KERN  # type: ignore
except Exception:  # noqa: BLE001 – jeder Importfehler führt zum Rückfall
    try:
        from core.pfade import KERN  # type: ignore
    except Exception:  # noqa: BLE001
        KERN = Path(__file__).resolve().parents[2]

# Harte Bremsen (gelten auch, wenn in der Config kleinere Werte stehen).
MIN_FEED_ABSTAND_STUNDEN = 1.0   # kein Feed wird öfter als 1x pro Stunde geholt
MIN_PAUSE_SEKUNDEN = 2.0         # Pause zwischen zwei Feed-Abrufen
MAX_GREYNOISE_PRO_LAUF = 10      # GreyNoise-Limit ohne Key: 25 Abfragen (gemessen)
MAX_FEED_MEGABYTE = 32           # größer wird kein Download angenommen

# Standardwerte. Alles, was in der TOML-Datei fehlt, kommt von hier.
STANDARD: dict = {
    "aktiv": False,               # Hauptschalter: false = Routine tut gar nichts
    "zeitfenster": [],            # z. B. ["02:00-05:30"]; leer = jederzeit
    "feeds": {
        "aktiv": True,
        "pause_sekunden": 5,
        "timeout_sekunden": 30,
        "max_megabyte": 8,
        "max_eintraege_pro_feed": 5000,
        "feodo": {"aktiv": True, "abstand_stunden": 6},
        "urlhaus": {"aktiv": True, "abstand_stunden": 6},
        "threatfox": {"aktiv": True, "abstand_stunden": 6, "tage": 1},
        "cisa_kev": {"aktiv": True, "abstand_stunden": 24},
        "cert_bund": {"aktiv": True, "abstand_stunden": 6},
        "spamhaus_drop": {"aktiv": True, "abstand_stunden": 24},
    },
    "greynoise": {"aktiv": False, "max_abfragen_pro_lauf": 5, "cache_tage": 7},
    "schluessel": {"datei": ""},
    "confidence": {
        "cisa_kev": "hoch", "cert_bund": "hoch",
        "feodo": "mittel", "urlhaus": "mittel", "threatfox": "mittel",
        "spamhaus_drop": "mittel", "greynoise": "mittel",
        "eigenes_system": "hoch",
    },
    "eigenschutz": {
        "aktiv": True,
        "rueckblick_stunden": 24,
        "ssh": True,
        "firewall": True,
        "firewall_kennungen": ["[UFW BLOCK]"],
        "webserver_logs": [],
        "bruteforce_schwelle": 5,
        "bruteforce_fenster_minuten": 10,
        "portscan_schwelle": 10,
        "wiederkehr_tage": 3,
        "eigene_ips": [],
        "max_angreifer_im_bericht": 30,
    },
    "honeypot": {
        "aktiv": False, "bind": "0.0.0.0", "port": 2222, "modus": "ssh",
        "max_gleichzeitig": 20, "max_pro_ip_pro_minute": 6,
        "max_bytes_pro_verbindung": 512, "sekunden_pro_verbindung": 20,
        "max_log_megabyte": 50,
        "protokoll": "",   # leer = <Datenordner>/honeypot/honeypot.jsonl
    },
    "cat_graph": {"aktiv": False, "db_pfad": "", "tabelle": "", "spalte_typ": "", "spalte_wert": ""},
    "karte": {"aktiv": True, "geo_csv": ""},
    "dossier": {"herausgeber": "CAT Wachposten (privat)"},
}


# 1 daten_ordner – wo Wachposten seine Dateien ablegt
def daten_ordner() -> Path:
    # 1a Die Umgebungsvariable WACHPOSTEN_DATEN lenkt ALLES um (Datenbank,
    #    Audit-Log, Berichte). Proben nutzen das, damit sie nie in die echten
    #    Daten schreiben.
    umleitung = os.environ.get("WACHPOSTEN_DATEN")
    ordner = Path(umleitung) if umleitung else KERN / "data" / "wachposten"
    ordner.mkdir(parents=True, exist_ok=True)
    return ordner


# 2 _mische – Config-Werte über die Standardwerte legen
def _mische(basis: dict, oben: dict) -> dict:
    # 2a Verschachtelte Abschnitte werden einzeln gemischt, damit ein
    #    einzelner geänderter Wert nicht den ganzen Abschnitt ersetzt.
    for name, wert in oben.items():
        if isinstance(wert, dict) and isinstance(basis.get(name), dict):
            _mische(basis[name], wert)
        else:
            basis[name] = wert
    return basis


# 3 lade – die Einstellungen lesen
def lade(pfad: Path | None = None) -> dict:
    # 3a Ohne Config-Datei gelten die Standardwerte, und dort ist der
    #    Hauptschalter AUS. Es läuft also nie etwas "aus Versehen".
    cfg = copy.deepcopy(STANDARD)
    pfad = pfad or daten_ordner() / "wachposten.toml"
    cfg["_config_gefunden"] = pfad.is_file()
    if cfg["_config_gefunden"]:
        with open(pfad, "rb") as datei:
            _mische(cfg, tomllib.load(datei))
    # 3b Harte Bremsen anwenden. Der Code klemmt die Werte fest, statt sich
    #    darauf zu verlassen, dass in der Datei vernünftige Zahlen stehen.
    feeds = cfg["feeds"]
    feeds["pause_sekunden"] = max(MIN_PAUSE_SEKUNDEN, float(feeds["pause_sekunden"]))
    feeds["max_megabyte"] = min(MAX_FEED_MEGABYTE, max(1, int(feeds["max_megabyte"])))
    for wert in feeds.values():
        if isinstance(wert, dict):
            wert["abstand_stunden"] = max(MIN_FEED_ABSTAND_STUNDEN, float(wert.get("abstand_stunden", 6)))
    gn = cfg["greynoise"]
    gn["max_abfragen_pro_lauf"] = min(MAX_GREYNOISE_PRO_LAUF, max(0, int(gn["max_abfragen_pro_lauf"])))
    return cfg


# 4 im_zeitfenster – darf die Routine gerade laufen?
def im_zeitfenster(cfg: dict, jetzt: datetime | None = None) -> bool:
    # 4a Warum: Die Grafikkarte ist meist mit dem Sprachmodell beschäftigt.
    #    Wachposten braucht zwar keine GPU, aber Netz, Platte und CPU – mit dem
    #    Zeitfenster legst du fest, wann das stören darf. Ortszeit des Rechners.
    fenster = cfg.get("zeitfenster") or []
    if not fenster:
        return True
    jetzt = jetzt or datetime.now()
    minute = jetzt.hour * 60 + jetzt.minute
    for eintrag in fenster:
        treffer = re.match(r"^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$", str(eintrag))
        if not treffer:
            continue  # 4b Unlesbarer Eintrag zählt als "kein Fenster", nicht als "immer".
        h1, m1, h2, m2 = map(int, treffer.groups())
        start, ende = h1 * 60 + m1, h2 * 60 + m2
        # 4c Fenster über Mitternacht (z. B. 23:00-04:00) sind erlaubt.
        if (start <= minute < ende) if start <= ende else (minute >= start or minute < ende):
            return True
    return False


# 5 schluessel – einen API-Key holen, ohne ihn in der Haupt-Config zu haben
def schluessel(cfg: dict, name: str) -> str:
    # 5a Reihenfolge: erst Umgebungsvariable (WACHPOSTEN_ABUSECH_KEY,
    #    WACHPOSTEN_GREYNOISE_KEY), dann die getrennte Schlüsseldatei.
    #    Warum getrennt: Die Haupt-Config landet leicht in git oder in einem
    #    Bericht, ein Schlüssel darf das nie.
    wert = os.environ.get(f"WACHPOSTEN_{name.upper()}_KEY", "").strip()
    if wert:
        return wert
    datei = (cfg.get("schluessel") or {}).get("datei") or ""
    pfad = Path(datei).expanduser() if datei else daten_ordner() / "schluessel.toml"
    if pfad.is_file():
        try:
            with open(pfad, "rb") as offen:
                return str(tomllib.load(offen).get(name, "")).strip()
        except (OSError, tomllib.TOMLDecodeError):
            return ""
    return ""

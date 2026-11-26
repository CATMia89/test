"""
Wachposten – eigenschutz.py
===========================
EIGEN-SCHUTZ-ANALYSE: wertet die Logs DEINES Rechners aus (SSH-Anmeldefehler,
Firewall-Blocks, Webserver-Zugriffe, Honeypot-Protokoll) und erkennt Muster.

RECHTLICHER RAHMEN: Gelesen werden ausschließlich Logs des eigenen Systems.
Es wird nichts zurückgeschickt, nichts gescannt, nichts gesperrt. CAT meldet
und sammelt Belege – ob etwas blockiert wird, entscheidest du.

SICHERHEIT: Alles in diesen Logs, was ein Angreifer selbst bestimmen kann
(Benutzername, aufgerufener Pfad), ist FREMDTEXT. Er wird gekürzt, von
Steuerzeichen befreit und nirgends als Anweisung behandelt.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import speicher
from .schema import ist_oeffentliche_ip, normalisiere, TYP_IP, zu_iso

_IP = r"([0-9a-fA-F:.]{3,45})"
# Zeilenanfang von "journalctl -o short-iso": Zeit, Rechnername, Programm[PID]:
_RE_JOURNAL = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:?\d\d)\s+\S+\s+([^\s\[:]+)(?:\[\d+\])?:\s(.*)$")
# SSH-Meldungen, die einen gescheiterten Zugriff bedeuten. Der Benutzername
# steht bewusst als (.*) – er kann Leerzeichen und Unsinn enthalten.
_RE_SSH = [
    (re.compile(r"^Failed (?:password|publickey|keyboard-interactive\S*) for (?:invalid user )?(.*) from " + _IP + r" port \d+"), "passwort"),
    (re.compile(r"^Invalid user (.*) from " + _IP + r"(?: port \d+)?"), "unbekannter_nutzer"),
    (re.compile(r"^Connection closed by (?:authenticating|invalid) user (.*) " + _IP + r" port \d+ \[preauth\]"), "abbruch"),
    (re.compile(r"^Disconnected from (?:authenticating|invalid) user (.*) " + _IP + r" port \d+ \[preauth\]"), "abbruch"),
    (re.compile(r"^error: maximum authentication attempts exceeded for (?:invalid user )?(.*) from " + _IP + r" port \d+"), "zu_viele_versuche"),
    # Die folgenden drei haben keinen Benutzernamen; "()" hält die Gruppen-Nummern gleich.
    (re.compile(r"^banner exchange: Connection from ()" + _IP + r" port \d+"), "kein_ssh"),
    (re.compile(r"^Unable to negotiate with ()" + _IP + r" port \d+"), "kein_ssh"),
    (re.compile(r"^Bad protocol version identification().* from " + _IP + r" port \d+\s*$"), "kein_ssh"),
]
_RE_WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]{3,10}) (\S+)[^"]*" (\d{3})')
# Pfade, die fast nur von automatischen Angriffswerkzeugen aufgerufen werden.
_RE_VERDACHT = re.compile(
    r"(\.env|\.git/|wp-login\.php|xmlrpc\.php|wp-admin|phpmyadmin|/pma/|/cgi-bin/|/boaform|"
    r"phpunit|eval-stdin|/actuator|/\.aws|/etc/passwd|\.\./|/shell|/setup\.cgi|/HNAP1|"
    r"/manager/html|/solr/|/vendor/|/owa/|/autodiscover|\$\{jndi:|/config\.json|/telescope)", re.I)


# 1 _sauber – Fremdtext aus Logs entschärfen
def _sauber(text: str, laenge: int = 80) -> str:
    # 1a Steuerzeichen und Zeilenumbrüche raus, Länge begrenzen. So kann ein
    #    Angreifer über seinen "Benutzernamen" keine Berichte verunstalten.
    return re.sub(r"[\x00-\x1f\x7f]", "?", text or "")[:laenge]


# 2 lies_journal – Zeilen aus dem System-Journal holen
def lies_journal(filter_args: list[str], seit: datetime) -> tuple[list[str], str]:
    # 2a Ruft das Programm journalctl auf – ohne sudo, ohne Shell. Fehlt die
    #    Leseberechtigung, kommt eine Erklärung zurück statt eines Absturzes.
    #    (Auf Pop!_OS dürfen Mitglieder der Gruppen adm / systemd-journal lesen.)
    if not shutil.which("journalctl"):
        return [], "journalctl nicht gefunden"
    befehl = ["journalctl", "--no-pager", "-o", "short-iso",
              "--since", seit.astimezone().strftime("%Y-%m-%d %H:%M:%S"), *filter_args]
    try:
        lauf = subprocess.run(befehl, capture_output=True, text=True, timeout=90, errors="replace")
    except (OSError, subprocess.TimeoutExpired) as fehler:
        return [], f"journalctl fehlgeschlagen ({type(fehler).__name__})"
    if lauf.returncode != 0:
        return [], f"journalctl meldet Fehler: {_sauber(lauf.stderr, 160)}"
    # 2b Obergrenze, damit ein überlaufendes Journal den Lauf nicht aufbläht.
    return lauf.stdout.splitlines()[-200000:], ""


# 3 lese_ssh_zeilen – gescheiterte SSH-Zugriffe erkennen
def lese_ssh_zeilen(zeilen: list[str]) -> list[dict]:
    # 3a Reine Textauswertung (keine Systemzugriffe) – darum ohne echtes
    #    Journal testbar.
    ereignisse = []
    for zeile in zeilen:
        kopf = _RE_JOURNAL.match(zeile)
        if not kopf or not kopf.group(2).startswith("sshd"):
            continue
        for muster, unterart in _RE_SSH:
            treffer = muster.match(kopf.group(3))
            ip = normalisiere(TYP_IP, treffer.group(2)) if treffer else None
            if ip:
                ereignisse.append({"zeit": zu_iso(kopf.group(1)), "logquelle": "ssh", "art": "ssh_fehlversuch",
                                   "ip": ip, "ziel_port": 22,
                                   "detail": f"{unterart}: nutzer={_sauber(treffer.group(1), 40)}", "roh": zeile})
                break
    return ereignisse


# 4 lese_firewall_zeilen – von der Firewall abgewiesene Pakete erkennen
def lese_firewall_zeilen(zeilen: list[str], kennungen: list[str]) -> list[dict]:
    # 4a ufw schreibt "[UFW BLOCK]" ins Kernel-Log. Für eigene nftables-Regeln
    #    trägst du deren log-prefix in der Config unter firewall_kennungen ein.
    ereignisse = []
    for zeile in zeilen:
        if not any(k in zeile for k in kennungen):
            continue
        kopf = _RE_JOURNAL.match(zeile)
        quelle = re.search(r"\bSRC=" + _IP, zeile)
        # 4b Nur EINGEHENDE Pakete zählen (IN=<Netzwerkkarte> ist gesetzt).
        if not kopf or not quelle or not re.search(r"\bIN=\S", zeile):
            continue
        ip = normalisiere(TYP_IP, quelle.group(1))
        port = re.search(r"\bDPT=(\d+)", zeile)
        proto = re.search(r"\bPROTO=(\w+)", zeile)
        if ip:
            ereignisse.append({"zeit": zu_iso(kopf.group(1)), "logquelle": "firewall", "art": "fw_block", "ip": ip,
                               "ziel_port": int(port.group(1)) if port else 0,
                               "detail": proto.group(1) if proto else "", "roh": zeile})
    return ereignisse


# 5 lese_web_zeilen – verdächtige Aufrufe im Webserver-Log erkennen
def lese_web_zeilen(zeilen: list[str], seit: datetime) -> list[dict]:
    # 5a Erwartet das übliche "combined"-Format von nginx/Apache. Gespeichert
    #    werden NUR Aufrufe verdächtiger Pfade – normale Besucher bleiben außen
    #    vor (Datensparsamkeit, und die Datenbank bleibt klein).
    ereignisse = []
    for zeile in zeilen:
        treffer = _RE_WEB.match(zeile)
        if not treffer or not _RE_VERDACHT.search(treffer.group(4)):
            continue
        try:
            zeit = datetime.strptime(treffer.group(2), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        ip = normalisiere(TYP_IP, treffer.group(1))
        if ip and zeit >= seit:
            ereignisse.append({"zeit": zu_iso(zeit), "logquelle": "web", "art": "web_verdacht", "ip": ip,
                               "ziel_port": 0, "roh": zeile,
                               "detail": f"{treffer.group(3)} {_sauber(treffer.group(4), 120)} -> {treffer.group(5)}"})
    return ereignisse


# 6 lese_honeypot – Protokoll des Mini-Honeypots einlesen
def lese_honeypot(pfad: Path, seit: datetime) -> list[dict]:
    # 6a Der Honeypot schreibt eine JSON-Zeile pro Verbindung. Die Datei wird
    #    nur gelesen; der Honeypot selbst läuft als völlig getrennter Prozess.
    ereignisse = []
    for zeile in _ende_der_datei(pfad):
        try:
            e = json.loads(zeile)
            ip, zeit = normalisiere(TYP_IP, str(e.get("ip", ""))), zu_iso(e.get("zeit"))
        except (json.JSONDecodeError, AttributeError):
            continue
        if ip and zeit and zeit >= zu_iso(seit):
            ereignisse.append({"zeit": zeit, "logquelle": "honeypot", "art": "honeypot_kontakt", "ip": ip,
                               "ziel_port": int(e.get("port") or 0), "roh": zeile,
                               "detail": f"{e.get('bytes', 0)} Bytes empfangen"})
    return ereignisse


# 7 _ende_der_datei – die letzten Megabytes einer Logdatei als Zeilen
def _ende_der_datei(pfad: Path, megabyte: int = 5) -> list[str]:
    # 7a Nur das Ende lesen: Logs können riesig sein, gebraucht wird nur der
    #    jüngste Abschnitt. Fehlende/unlesbare Datei = leere Liste.
    try:
        with open(pfad, "rb") as datei:
            datei.seek(0, 2)
            groesse = datei.tell()
            datei.seek(max(0, groesse - megabyte * 1024 * 1024))
            return datei.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


# 8 sammle – alle eingeschalteten Logquellen lesen und speichern
def sammle(cfg: dict, conn, ordner: Path) -> dict:
    # 8a Rückgabe: wie viele NEUE Ereignisse je Quelle dazukamen, plus
    #    Hinweise, falls eine Quelle nicht lesbar war (wird gesagt, nicht verschluckt).
    e = cfg["eigenschutz"]
    seit = datetime.now(timezone.utc) - timedelta(hours=float(e["rueckblick_stunden"]))
    bericht = {"neu": {}, "hinweise": []}
    gefunden: list[dict] = []
    if e.get("ssh"):
        # 8b "-t sshd -t sshd-session": beide Namen, weil neuere OpenSSH-
        #    Versionen die Anmeldung in einem Prozess namens sshd-session loggen.
        zeilen, hinweis = lies_journal(["-t", "sshd", "-t", "sshd-session"], seit)
        gefunden += lese_ssh_zeilen(zeilen)
        if hinweis:
            bericht["hinweise"].append(f"SSH-Log: {hinweis}")
    if e.get("firewall"):
        zeilen, hinweis = lies_journal(["_TRANSPORT=kernel"], seit)
        gefunden += lese_firewall_zeilen(zeilen, list(e.get("firewall_kennungen") or []))
        if hinweis:
            bericht["hinweise"].append(f"Firewall-Log: {hinweis}")
    for pfad in e.get("webserver_logs") or []:
        datei = Path(str(pfad)).expanduser()
        if not datei.is_file():
            bericht["hinweise"].append(f"Webserver-Log nicht gefunden: {datei}")
            continue
        gefunden += lese_web_zeilen(_ende_der_datei(datei), seit)
    # 8c Honeypot-Protokoll: Standardplatz im Datenordner, oder der in der
    #    Config genannte Pfad (z. B. wenn der Honeypot als eigener
    #    Systemdienst nach /var/lib/... schreibt).
    protokoll = (cfg.get("honeypot") or {}).get("protokoll") or ""
    gefunden += lese_honeypot(Path(protokoll).expanduser() if protokoll else ordner / "honeypot" / "honeypot.jsonl", seit)
    for ereignis in gefunden:
        if ereignis.get("zeit") and speicher.merke_ereignis(conn, **ereignis):
            bericht["neu"][ereignis["logquelle"]] = bericht["neu"].get(ereignis["logquelle"], 0) + 1
    conn.commit()
    return bericht


# 9 ist_extern – kommt die Adresse von außen?
def ist_extern(ip: str, cfg: dict) -> bool:
    # 9a Private Adressen und die in der Config genannten eigenen IPs gelten
    #    als "intern": Sie tauchen im Bericht getrennt auf und werden nie an
    #    fremde Dienste geschickt.
    return ist_oeffentliche_ip(ip) and ip not in (cfg["eigenschutz"].get("eigene_ips") or [])


# 10 _dichtestes_fenster – größte Zahl von Ereignissen innerhalb X Minuten
def _dichtestes_fenster(zeiten: list[str], minuten: float) -> int:
    # 10a "Schiebefenster": Für jedes Ereignis wird gezählt, wie viele im
    #     Zeitraum davor liegen. 5 Fehlversuche in 10 Minuten sind ein Angriff,
    #     5 Fehlversuche in einem Monat sind Tippfehler.
    punkte = sorted(datetime.strptime(z, "%Y-%m-%dT%H:%M:%SZ") for z in zeiten)
    bestes = anfang = 0
    for ende in range(len(punkte)):
        while punkte[ende] - punkte[anfang] > timedelta(minutes=minuten):
            anfang += 1
        bestes = max(bestes, ende - anfang + 1)
    return bestes


# 11 erkenne_muster – aus den gespeicherten Ereignissen Befunde ableiten
def erkenne_muster(cfg: dict, conn) -> list[dict]:
    # 11a Arbeitet ganz ohne Sprachmodell: feste Regeln, feste Schwellen.
    #     Jeder Befund nennt Muster, IP, Anzahl, Zeitraum – das sind BELEGE
    #     aus dem eigenen System.
    e = cfg["eigenschutz"]
    seit = zu_iso(datetime.now(timezone.utc) - timedelta(hours=float(e["rueckblick_stunden"])))
    befunde = []

    def befund(muster, ip, anzahl, erst, letzt, detail):
        befunde.append({"muster": muster, "ip": ip, "anzahl": anzahl, "erst": erst, "letzt": letzt,
                        "detail": detail, "intern": not ist_extern(ip, cfg)})

    # 11b Brute-Force: viele SSH-Fehlversuche einer IP in kurzer Zeit.
    for z in conn.execute("SELECT ip, COUNT(*) n, MIN(zeit) a, MAX(zeit) b, GROUP_CONCAT(zeit) zeiten "
                          "FROM wp_ereignis WHERE art='ssh_fehlversuch' AND zeit>=? GROUP BY ip", (seit,)):
        dichte = _dichtestes_fenster(z["zeiten"].split(","), float(e["bruteforce_fenster_minuten"]))
        if dichte >= int(e["bruteforce_schwelle"]):
            befund("brute_force", z["ip"], z["n"], z["a"], z["b"],
                   f"bis zu {dichte} SSH-Fehlversuche in {e['bruteforce_fenster_minuten']} Minuten")
    # 11c Portscan: eine IP probiert viele verschiedene Ports durch.
    for z in conn.execute("SELECT ip, COUNT(*) n, COUNT(DISTINCT ziel_port) ports, MIN(zeit) a, MAX(zeit) b "
                          "FROM wp_ereignis WHERE art='fw_block' AND zeit>=? GROUP BY ip", (seit,)):
        if z["ports"] >= int(e["portscan_schwelle"]):
            befund("portscan", z["ip"], z["n"], z["a"], z["b"],
                   f"{z['ports']} verschiedene Ports von der Firewall abgewiesen")
    # 11d Malware-typische Web-Aufrufe und Honeypot-Kontakte: jeder zählt.
    for art, muster, text in (("web_verdacht", "web_malwarepfad", "Aufrufe angriffstypischer Pfade"),
                              ("honeypot_kontakt", "honeypot", "Verbindungen zum Honeypot")):
        for z in conn.execute("SELECT ip, COUNT(*) n, MIN(zeit) a, MAX(zeit) b, MAX(detail) d FROM wp_ereignis "
                              "WHERE art=? AND zeit>=? GROUP BY ip", (art, seit)):
            befund(muster, z["ip"], z["n"], z["a"], z["b"], f"{z['n']} {text} (z. B. {z['d']})")
    # 11e Wiederkehrer: dieselbe IP an mehreren verschiedenen Tagen (30 Tage Rückblick).
    monat = zu_iso(datetime.now(timezone.utc) - timedelta(days=30))
    for z in conn.execute("SELECT ip, COUNT(*) n, COUNT(DISTINCT substr(zeit,1,10)) tage, MIN(zeit) a, MAX(zeit) b "
                          "FROM wp_ereignis WHERE zeit>=? GROUP BY ip", (monat,)):
        if z["tage"] >= int(e["wiederkehr_tage"]):
            befund("wiederkehrend", z["ip"], z["n"], z["a"], z["b"],
                   f"an {z['tage']} verschiedenen Tagen aufgefallen")
    return sorted(befunde, key=lambda b: (-b["anzahl"], b["ip"], b["muster"]))

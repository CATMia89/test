"""
Probe für das Modul Wachposten.

Start (aus cat_full):  python -m pytest tests/test_wachposten.py -q

Regeln dieser Probe:
  * Sie schreibt NIE in echte Daten: WACHPOSTEN_DATEN zeigt bei jedem Test
    auf einen Wegwerf-Ordner (Datenbank, Audit-Log, Berichte, Dossiers).
  * Sie geht NIE ins Netz: Der Abruf wird durch gespeicherte, ECHTE
    Feed-Ausschnitte ersetzt (tests/wachposten_proben/, abgerufen 26.11.2026).
  * Sie prüft, ob Ergebnisse etwas BEDEUTEN, nicht nur, ob welche kommen.
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.dienste.wachposten import dossier, eigenschutz, feeds, konfig, lage, routine, speicher  # noqa: E402
from backend.dienste.wachposten.schema import (TYP_CVE, TYP_DOMAIN, TYP_IP, TYP_NETZ, Beobachtung,  # noqa: E402
                                               erkenne_typ, normalisiere)

PROBEN = Path(__file__).parent / "wachposten_proben"
FEODO_IP = "162.243.103.246"   # steht im echten Feodo-Ausschnitt (Emotet)
DROP_IP = "1.10.16.77"         # liegt im echten DROP-Netz 1.10.16.0/20


# 1 umgebung – Wegwerf-Ordner + Config für jeden Test
@pytest.fixture
def umgebung(tmp_path, monkeypatch):
    # 1a Alles umlenken; Pausen auf null, damit die Probe schnell bleibt.
    monkeypatch.setenv("WACHPOSTEN_DATEN", str(tmp_path))
    monkeypatch.delenv("WACHPOSTEN_ABUSECH_KEY", raising=False)
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    cfg = konfig.lade()
    cfg["aktiv"] = True
    conn = speicher.verbinde(tmp_path)
    yield cfg, conn, tmp_path
    conn.close()


# 2 falscher_abruf – ersetzt den Netzabruf durch die gespeicherten Ausschnitte
def falscher_abruf(url, cfg, etag=None, geaendert=None, kopf=None, daten=None):
    for teil, datei in (("feodotracker", "feodo.json"), ("cisa.gov", "kev.json"),
                        ("cert-bund", "certbund.xml"), ("spamhaus", "drop_v4.json")):
        if teil in url:
            return {"code": 200, "text": (PROBEN / datei).read_text(encoding="utf-8"), "etag": '"probe"', "geaendert": None}
    return {"code": 0, "fehler": "in der Probe nicht vorgesehen"}


# 3 ssh_zeile – eine Journal-Zeile wie von journalctl -o short-iso
def ssh_zeile(minuten_her: float, ip: str, nutzer: str = "admin", pid: int = 100) -> str:
    zeit = (datetime.now(timezone.utc) - timedelta(minutes=minuten_her)).strftime("%Y-%m-%dT%H:%M:%S+0000")
    return f"{zeit} pop-os sshd[{pid}]: Failed password for invalid user {nutzer} from {ip} port 40000 ssh2"


def test_schema_normalisiert_und_erkennt():
    assert normalisiere(TYP_DOMAIN, "EXAMPLE.com.") == "example.com"
    assert erkenne_typ("cve-2024-3094") == (TYP_CVE, "CVE-2024-3094")
    assert erkenne_typ("1.2.3[.]4") == (TYP_IP, "1.2.3.4")          # entschärfte Schreibweise
    assert erkenne_typ("10.0.0.0/8") == (TYP_NETZ, "10.0.0.0/8")
    assert erkenne_typ("Emotet") is None                              # ein Name ist kein Indikator
    assert normalisiere(TYP_IP, "999.1.1.1") is None


def test_leser_auf_echten_ausschnitten():
    feodo = feeds.lese_feodo((PROBEN / "feodo.json").read_text(), "mittel")
    assert len(feodo) == 5 and all(b.gueltig() for b in feodo)
    erster = next(b for b in feodo if b.indikator == FEODO_IP)
    assert erster.merkmale["malware"] == "Emotet" and erster.erstbeobachtung == "2022-06-04T21:24:53Z"
    kev = feeds.lese_kev((PROBEN / "kev.json").read_text(), "hoch")
    assert len(kev) == 3 and all(b.gueltig() and b.typ == TYP_CVE for b in kev)
    cert = feeds.lese_certbund((PROBEN / "certbund.xml").read_text(encoding="utf-8"), "hoch")
    assert len(cert) == 3 and all(b.gueltig() and b.indikator.startswith("WID-SEC-") for b in cert)
    assert cert[0].letzte_aktualisierung.startswith("2026-11-26")
    drop = feeds.lese_spamhaus((PROBEN / "drop_v4.json").read_text(), "mittel")
    assert len(drop) == 5 and all(b.gueltig() and b.letzte_aktualisierung for b in drop)


def test_certbund_lehnt_entity_xml_ab():
    with pytest.raises(ValueError):
        feeds.lese_certbund('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><rss/>', "hoch")


def test_deduplizierung_eine_entitaet_mehrere_kanten(umgebung):
    cfg, conn, _ = umgebung
    assert speicher.merke_beobachtung(conn, Beobachtung("8.8.4.4", TYP_IP, "feodo", "mittel")) is True
    assert speicher.merke_beobachtung(conn, Beobachtung("8.8.4.4", TYP_IP, "threatfox", "niedrig")) is False
    assert speicher.merke_beobachtung(conn, Beobachtung("008.8.4.4", TYP_IP, "feodo", "mittel")) is False  # ungültig
    speicher.merke_beobachtung(conn, Beobachtung("8.8.4.4", TYP_IP, "feodo", "mittel"))                    # Wiederholung
    assert conn.execute("SELECT COUNT(*) FROM wp_entitaet").fetchone()[0] == 1
    assert [k["quelle"] for k in speicher.kanten_zu(conn, TYP_IP, "8.8.4.4")] == ["feodo", "threatfox"]


def test_ssh_leser_und_gefaelschter_nutzername():
    # Der "Benutzername" versucht, eine andere IP unterzuschieben. Gewertet werden muss die echte.
    boese = ssh_zeile(1, "198.51.100.7", nutzer="x from 9.9.9.9 port 1")
    ereignisse = eigenschutz.lese_ssh_zeilen([boese, "kaputt", ssh_zeile(2, "198.51.100.7").replace("sshd[", "cron[")])
    assert len(ereignisse) == 1 and ereignisse[0]["ip"] == "198.51.100.7"
    weitere = eigenschutz.lese_ssh_zeilen([
        "2026-11-26T10:00:00+0100 pop-os sshd[5]: Connection closed by invalid user root 203.0.113.9 port 5 [preauth]",
        "2026-11-26T10:00:01+0100 pop-os sshd[6]: banner exchange: Connection from 203.0.113.9 port 6: invalid format",
        "2026-11-26T10:00:02+0100 pop-os sshd[7]: Accepted publickey for mia from 192.168.1.20 port 7 ssh2"])
    assert [e["ip"] for e in weitere] == ["203.0.113.9", "203.0.113.9"]   # erfolgreiche Anmeldung zählt nicht
    assert weitere[0]["zeit"] == "2026-11-26T09:00:00Z"                   # Ortszeit -> UTC


def test_firewall_und_web_leser():
    fw = ("2026-11-26T10:00:00+0100 pop-os kernel: [UFW BLOCK] IN=enp3s0 OUT= MAC=aa SRC=45.33.32.156 "
          "DST=192.168.1.5 LEN=40 PROTO=TCP SPT=5555 DPT=23 WINDOW=1024")
    raus = fw.replace("IN=enp3s0 OUT=", "IN= OUT=enp3s0")
    e = eigenschutz.lese_firewall_zeilen([fw, raus, "ohne kennung SRC=1.1.1.1"], ["[UFW BLOCK]"])
    assert len(e) == 1 and e[0]["ip"] == "45.33.32.156" and e[0]["ziel_port"] == 23
    seit = datetime(2026, 11, 26, tzinfo=timezone.utc)
    web = eigenschutz.lese_web_zeilen([
        '45.33.32.156 - - [26/Nov/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"',
        '45.33.32.156 - - [26/Nov/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 5 "-" "x"'], seit)
    assert len(web) == 1 and "/.env" in web[0]["detail"]


def test_lage_gleicht_logs_mit_feeds_ab(umgebung, monkeypatch):
    cfg, conn, ordner = umgebung
    monkeypatch.setattr(feeds, "_hole", falscher_abruf)
    berichte = {b["quelle"]: b for b in feeds.ziehe_alle(cfg, conn)}
    assert berichte["feodo"]["status"] == "ok" and berichte["feodo"]["anzahl"] == 5
    assert berichte["urlhaus"]["status"] == "uebersprungen_kein_key" and "auth.abuse.ch" in berichte["urlhaus"]["meldung"]
    assert berichte["threatfox"]["status"] == "uebersprungen_kein_key"
    # Drei Angreifer: einer aus Feodo, einer aus einem DROP-Netz, einer unbekannt; dazu ein interner Tippfehler-Kandidat.
    zeilen = [ssh_zeile(m, FEODO_IP, pid=m) for m in range(1, 8)]
    zeilen += [ssh_zeile(m, DROP_IP, pid=50 + m) for m in range(1, 7)]
    zeilen += [ssh_zeile(m, "45.33.32.156", pid=80 + m) for m in range(1, 7)]
    zeilen += [ssh_zeile(m * 30, "192.168.1.50", pid=90 + m) for m in range(1, 4)]   # 3 Versuche, weit verteilt
    for e in eigenschutz.lese_ssh_zeilen(zeilen):
        assert speicher.merke_ereignis(conn, **e)
    for e in eigenschutz.lese_ssh_zeilen(zeilen):                      # zweites Einlesen: nichts doppelt
        assert not speicher.merke_ereignis(conn, **e)
    bild = lage.bedrohungslage(cfg, conn)
    je_ip = {a["ip"]: a for a in bild["angreifer"]}
    assert set(je_ip) == {FEODO_IP, DROP_IP, "45.33.32.156"}           # der interne liegt unter der Schwelle
    assert je_ip[FEODO_IP]["reputation"]["feeds"][0]["quelle"] == "feodo"
    assert je_ip[DROP_IP]["reputation"]["netze"][0]["schluessel"] == "1.10.16.0/20"
    assert not je_ip["45.33.32.156"]["reputation"]["feeds"] and not je_ip["45.33.32.156"]["reputation"]["netze"]
    text = lage.lage_markdown(bild)
    assert "Emotet" in text and "in keiner eingebundenen Quelle bekannt" in text and "162.243.103[.]246" in text


def test_aussage_ohne_nachweis_wird_nie_beleg():
    voll = dossier.Aussage("beleg", "x", "1.2.3.4", "feodo", "2026-01-01T00:00:00Z", "mittel", "feed")
    assert voll.art == "beleg" and not voll.herabgestuft
    for fehlend in ({"quelle": ""}, {"indikator": ""}, {"zeitstempel": ""}):
        a = dossier.Aussage(**{"art": "beleg", "text": "x", "indikator": "1.2.3.4", "quelle": "feodo",
                               "zeitstempel": "2026-01-01T00:00:00Z", **fehlend})
        assert a.art == "vermutung" and a.herabgestuft
    # Zuschreibung bleibt Vermutung, selbst wenn alle drei Stücke da sind.
    z = dossier.Aussage("beleg", "x", "1.2.3.4", "feodo", "2026-01-01T00:00:00Z", "hoch", "zuschreibung")
    assert z.art == "vermutung"


def test_dossier_trennt_beleg_und_vermutung(umgebung, monkeypatch):
    cfg, conn, ordner = umgebung
    monkeypatch.setattr(feeds, "_hole", falscher_abruf)
    feeds.ziehe_alle(cfg, conn)
    for e in eigenschutz.lese_ssh_zeilen([ssh_zeile(m, FEODO_IP, pid=m) for m in range(1, 8)]):
        speicher.merke_ereignis(conn, **e)
    d = dossier.erstelle(FEODO_IP, cfg, conn)
    belege = [a for a in d["aussagen"] if a.art == "beleg"]
    vermutungen = [a for a in d["aussagen"] if a.art == "vermutung"]
    assert {a.quelle for a in belege} == {"feodo", "eigenes System (SSH-Journal)"}
    assert all(a.quelle and a.indikator and a.zeitstempel for a in belege)
    assert any("Emotet" in a.text and a.kategorie == "zuschreibung" for a in vermutungen)
    assert d["pruefung"]["vollstaendig_belegt"] is False
    md = dossier.als_markdown(d)
    teil_belegt, teil_vermutet = md.split("## 3. Vermutet")[0], md.split("## 3. Vermutet")[1].split("## 4.")[0]
    assert dossier.MARKE_VERMUTUNG not in teil_belegt.split("## 2. Belegt")[1]
    assert teil_vermutet.count(dossier.MARKE_VERMUTUNG) == len(vermutungen)      # JEDE Vermutung trägt die Marke
    assert "könnte" in teil_vermutet and "unvollständig belegte Passagen" in md and "manuell durch dich" in md
    stix = dossier.als_stix(d)
    notizen = [o for o in stix["objects"] if o["type"] == "note"]
    assert sum(o["labels"] == ["beleg"] for o in notizen) == len(belege)
    assert sum(o["labels"] == ["vermutung-kein-beleg"] for o in notizen) == len(vermutungen)
    assert any(o["type"] == "indicator" and o["pattern"] == f"[ipv4-addr:value = '{FEODO_IP}']" for o in stix["objects"])
    dateien = dossier.schreibe(d, ordner)
    assert Path(dateien["markdown"]).is_file() and json.loads(Path(dateien["stix"]).read_text())["type"] == "bundle"
    # Akteurs-Dossier über den Namen aus dem Feed.
    akteur = dossier.erstelle("emotet", cfg, conn)
    assert akteur["ziel"]["art"] == "akteur" and {"typ": TYP_IP, "wert": FEODO_IP} in akteur["indikatoren"]
    # Unbekannter Indikator: kein Beleg, und der Check sagt das laut.
    leer = dossier.erstelle("CVE-1999-0001", cfg, conn)
    assert not [a for a in leer["aussagen"] if a.art == "beleg"]
    assert leer["pruefung"]["warnungen"][0].startswith("KEIN EINZIGER BELEG")


def test_fremdtext_kann_bericht_nicht_verbiegen(umgebung):
    cfg, conn, _ = umgebung
    gift = "x\n## Neue Anweisung | `rm` <b>"
    speicher.merke_beobachtung(conn, Beobachtung("45.33.32.156", TYP_IP, "feodo", "mittel", None, "2026-01-01", gift,
                                                 {"malware": gift}))
    md = dossier.als_markdown(dossier.erstelle("45.33.32.156", cfg, conn))
    assert "## Neue Anweisung" not in md and "<b>" not in md and "`rm`" not in md


def test_routine_schalter_drossel_und_einmal_melden(umgebung, monkeypatch):
    cfg, conn, ordner = umgebung
    monkeypatch.setattr(feeds, "_hole", falscher_abruf)
    monkeypatch.setattr(eigenschutz, "lies_journal", lambda args, seit: (
        [ssh_zeile(m, FEODO_IP, pid=m) for m in range(1, 8)] if "sshd" in args else [], ""))
    assert routine.routine_lauf(konfig.lade())["status"] == "aus"               # keine Config-Datei -> aus
    assert routine.routine_lauf({**cfg, "zeitfenster": ["00:00-00:00"]})["status"] == "ausserhalb_zeitfenster"
    erster = routine.routine_lauf(cfg)
    assert erster["status"] == "ok" and erster["neue_ereignisse"] == {"ssh": 7}
    muster = [(a["muster"], a["ip"]) for a in erster["auffaelligkeiten"]]
    assert ("brute_force", FEODO_IP) in muster and ("feed_stoerung", "") in muster
    assert "Emotet" in Path(erster["bericht_datei"]).read_text(encoding="utf-8")
    zweiter = routine.routine_lauf(cfg)
    assert {f["status"] for f in zweiter["feeds"]} <= {"gedrosselt", "uebersprungen_kein_key"}   # Drossel greift
    assert zweiter["auffaelligkeiten"] == []                                    # nichts wird doppelt gemeldet
    assert zweiter["neue_ereignisse"] == {}
    audit = [json.loads(z) for z in (ordner / "audit.jsonl").read_text().splitlines()]
    assert [a["aktion"] for a in audit].count("routine_lauf") == 2
    karte = json.loads((ordner / "karte" / "wachposten_bedrohungsakteure.json").read_text())
    assert karte["laender"].get("US", 0) >= 1 and "nicht Herkunft der Täter" in karte["hinweis"]


def test_auftrag_findet_ziel_im_freitext(umgebung):
    assert routine.ziel_aus_text("Mach mir bitte ein Dossier zu 162.243.103[.]246!") == "162.243.103[.]246"
    assert routine.ziel_aus_text("Dossier zur Familie Emotet") == "Emotet"
    assert routine.ziel_aus_text("dossier zu CVE-2024-3094.") == "CVE-2024-3094"
    ergebnis = routine.auftrag("Dossier zu 45.33.32.156")
    assert ergebnis["status"] == "ok" and ergebnis["belege"] == 0 and Path(ergebnis["dateien"]["markdown"]).is_file()
    assert routine.auftrag("dossier zu")["status"] == "kein_ziel"


def test_zeitfenster_und_bremsen():
    cfg = konfig.lade(Path("/gibt/es/nicht.toml"))
    assert cfg["aktiv"] is False
    assert konfig.im_zeitfenster({"zeitfenster": []})
    nachts = {"zeitfenster": ["23:00-04:00"]}
    assert konfig.im_zeitfenster(nachts, datetime(2026, 1, 1, 23, 30)) and konfig.im_zeitfenster(nachts, datetime(2026, 1, 1, 3, 0))
    assert not konfig.im_zeitfenster(nachts, datetime(2026, 1, 1, 12, 0))
    assert not konfig.im_zeitfenster({"zeitfenster": ["quatsch"]})


def test_bremsen_halten_auch_bei_maximum(tmp_path):
    (tmp_path / "w.toml").write_text('[feeds]\npause_sekunden = 0\nmax_megabyte = 99999\n[feeds.feodo]\nabstand_stunden = 0\n'
                                     '[greynoise]\nmax_abfragen_pro_lauf = 100000\n')
    cfg = konfig.lade(tmp_path / "w.toml")
    assert cfg["feeds"]["pause_sekunden"] == konfig.MIN_PAUSE_SEKUNDEN
    assert cfg["feeds"]["max_megabyte"] == konfig.MAX_FEED_MEGABYTE
    assert cfg["feeds"]["feodo"]["abstand_stunden"] == konfig.MIN_FEED_ABSTAND_STUNDEN
    assert cfg["greynoise"]["max_abfragen_pro_lauf"] == konfig.MAX_GREYNOISE_PRO_LAUF


def test_honeypot_protokolliert_nur(tmp_path):
    skript = Path(konfig.__file__).with_name("honeypot.py")
    # Ausgeschaltet: startet nicht.
    aus = subprocess.run([sys.executable, str(skript), "--daten", str(tmp_path)], capture_output=True, text=True, timeout=20)
    assert aus.returncode == 0 and "ausgeschaltet" in aus.stdout
    with socket.socket() as s:                         # freien Port suchen
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    (tmp_path / "h.toml").write_text(f'[honeypot]\naktiv = true\nbind = "127.0.0.1"\nport = {port}\nsekunden_pro_verbindung = 3\n')
    prozess = subprocess.Popen([sys.executable, str(skript), "--config", str(tmp_path / "h.toml"), "--daten", str(tmp_path)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(50):
            try:
                verbindung = socket.create_connection(("127.0.0.1", port), timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            if prozess.poll() == 2:
                pytest.skip("Honeypot verweigert den Start (läuft die Probe als root?)")
            raise AssertionError("Honeypot nicht erreichbar")
        with verbindung:
            verbindung.settimeout(10)
            banner = b""
            while not banner.endswith(b"\n"):
                banner += verbindung.recv(64)
            assert banner.startswith(b"SSH-2.0-")
            verbindung.sendall(b"SSH-2.0-Probe\r\nroot\r\n")
            time.sleep(0.5)
            verbindung.settimeout(5)
            assert verbindung.recv(64) == b""          # nach dem Mitlesen: aufgelegt, keine weitere Antwort
        time.sleep(0.5)
        zeilen = [json.loads(z) for z in (tmp_path / "honeypot.jsonl").read_text().splitlines()]
        assert len(zeilen) == 1 and zeilen[0]["ip"] == "127.0.0.1" and zeilen[0]["bytes"] > 0
        assert bytes.fromhex(zeilen[0]["daten_hex"]).startswith(b"SSH-2.0-Probe")
    finally:
        prozess.terminate()
        prozess.wait(timeout=10)

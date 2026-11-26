"""
Wachposten – dossier.py
=======================
DOSSIER-GENERATOR: der "Steckbrief" zu einem Indikator, einer Schadsoftware-
Familie/einem Akteursnamen oder einem Angriffsmuster.

DIE WICHTIGSTE REGEL DIESER DATEI:
  BELEGT   = Quelle + Indikator + Zeitstempel sind alle drei vorhanden.
  VERMUTET = alles andere, insbesondere jede Zuschreibung ("wer steckt
             dahinter") und jede Korrelation. Immer ausdrücklich als
             "VERDACHT/HINWEIS – KEIN BELEG" markiert.
Der Code erzwingt das selbst (siehe Aussage.__post_init__): Eine Aussage,
der eines der drei Stücke fehlt, KANN nicht als Beleg im Dossier landen.

RECHTLICHER RAHMEN: Das Dossier wird nur als Datei bei dir abgelegt. Es gibt
in diesem Modul keine Funktion, die etwas versendet oder veröffentlicht.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from . import eigenschutz, speicher
from .lage import MUSTER_TEXT, entschaerfe, reputation, sicher
from .schema import (HOCH, MITTEL, NIEDRIG, TYP_ADVISORY, TYP_CVE, TYP_DOMAIN, TYP_HASH, TYP_IP,
                     TYP_NETZ, TYP_URL, erkenne_typ, jetzt_iso)

MARKE_VERMUTUNG = "VERDACHT/HINWEIS – KEIN BELEG"
STATUS = "ENTWURF – nicht veröffentlicht, manuelle Prüfung ausstehend"
# Umrechnung von CATs Stufen in die STIX-Skala 0–100.
_STIX_CONFIDENCE = {HOCH: 85, MITTEL: 50, NIEDRIG: 15}
_NAMENSRAUM = uuid.UUID("6f1d3c0a-5b1e-4c57-9a43-0c5a77a1c0de")  # fester Wert -> stabile IDs
_LOG_NAMEN = {"ssh": "eigenes System (SSH-Journal)", "firewall": "eigenes System (Firewall-Log)",
              "web": "eigenes System (Webserver-Log)", "honeypot": "eigenes System (Honeypot-Protokoll)"}


# 1 Aussage – ein einzelner Satz im Dossier, mit seinem Nachweis
@dataclass
class Aussage:
    art: str                 # "beleg" oder "vermutung"
    text: str                # der Satz selbst
    indikator: str = ""      # worauf er sich bezieht
    quelle: str = ""         # wer es sagt
    zeitstempel: str = ""    # wann
    confidence: str = NIEDRIG
    kategorie: str = ""      # feed / eigenes_system / zuschreibung / korrelation
    grundlage: str = ""      # bei Vermutungen: worauf sie sich stützt
    herabgestuft: bool = False

    # 1a Der Türsteher. Läuft automatisch bei jedem Anlegen einer Aussage.
    def __post_init__(self):
        # 1b Fehlt Quelle, Indikator oder Zeitstempel, wird aus dem "Beleg"
        #    zwangsweise eine Vermutung – und das wird vermerkt, damit der
        #    Veröffentlichungs-Check davor warnen kann.
        if self.art != "beleg" or not (self.quelle and self.indikator and self.zeitstempel):
            if self.art == "beleg":
                self.herabgestuft = True
            self.art = "vermutung"
        # 1c Zuschreibungen und Korrelationen sind per Definition nie Belege,
        #    egal wie gut ihre Grundlage ist.
        if self.kategorie in ("zuschreibung", "korrelation"):
            self.art = "vermutung"


# 2 _belege_aus_kanten – Feed-Nennungen als belegte Aussagen
def _belege_aus_kanten(kanten: list[dict]) -> list[Aussage]:
    # 2a Formulierung immer "Quelle X führt ...": Belegt ist, WAS DIE QUELLE
    #    SAGT, nicht, dass es stimmt.
    belege = []
    for k in kanten:
        zeit = k.get("letzt_quelle") or k.get("letzt_abruf") or ""
        text = f"{k['quelle']} führt den Indikator: {sicher(k.get('kontext'), 240) or 'ohne nähere Angabe'}."
        if k.get("erst_quelle"):
            text += f" Erstbeobachtung laut Quelle: {k['erst_quelle']}."
        text += f" Von CAT abgerufen: {k['erst_abruf']} bis {k['letzt_abruf']}."
        belege.append(Aussage("beleg", text, k["schluessel"], k["quelle"], zeit, k["confidence"], "feed"))
    return belege


# 3 _belege_eigenes_system – was die eigenen Logs zu einer IP zeigen
def _belege_eigenes_system(conn, ip: str, cfg: dict) -> list[Aussage]:
    # 3a Eigene Logs sind eine Primärbeobachtung (Standard-Confidence "hoch").
    #    Belegt ist: "von dieser Adresse kam das" – nicht, wer sie benutzt hat.
    stufe = cfg["confidence"].get("eigenes_system", HOCH)
    texte = {"ssh_fehlversuch": "fehlgeschlagene SSH-Anmeldeversuche", "fw_block": "von der Firewall abgewiesene Pakete",
             "web_verdacht": "Aufrufe angriffstypischer Web-Pfade", "honeypot_kontakt": "Verbindungen zum Honeypot"}
    belege = []
    for z in conn.execute("SELECT logquelle, art, COUNT(*) n, MIN(zeit) a, MAX(zeit) b, COUNT(DISTINCT ziel_port) p "
                          "FROM wp_ereignis WHERE ip=? GROUP BY logquelle, art", (ip,)):
        text = f"{z['n']} {texte.get(z['art'], z['art'])} zwischen {z['a']} und {z['b']} (UTC)"
        if z["art"] == "fw_block":
            text += f", {z['p']} verschiedene Zielports"
        belege.append(Aussage("beleg", text + ".", ip, _LOG_NAMEN.get(z["logquelle"], z["logquelle"]),
                              z["b"], stufe, "eigenes_system"))
    return belege


# 4 _dossier_indikator – Steckbrief zu EINEM Indikator
def _dossier_indikator(typ: str, wert: str, cfg: dict, conn) -> dict:
    kanten = speicher.kanten_zu(conn, typ, wert)
    aussagen = _belege_aus_kanten(kanten)
    fragen = []
    if typ == TYP_IP:
        rep = reputation(wert, cfg, conn)  # nur Cache, keine neue Fremdabfrage
        # 4a Lage in gelisteten Netzbereichen: belegt ist die Listung des NETZES.
        for k in rep["netze"]:
            aussagen.append(Aussage(
                "beleg", f"{k['quelle']} führt den Netzbereich {k['schluessel']}, in dem die Adresse liegt: "
                         f"{sicher(k.get('kontext'), 200)}.", wert, k["quelle"],
                k.get("letzt_quelle") or k["letzt_abruf"], k["confidence"], "feed"))
            aussagen.append(Aussage(
                "vermutung", "Die Listung des ganzen Netzbereichs kann bedeuten, dass auch diese einzelne Adresse "
                             "kriminell genutzt wird.", wert, confidence=NIEDRIG, kategorie="zuschreibung",
                grundlage=f"Netz {k['schluessel']} bei {k['quelle']}; über die einzelne Adresse sagt die Liste nichts."))
        gn = rep.get("greynoise")
        if gn:
            wertung = ("als Internet-Scanner beobachtet (Einstufung: " + sicher(gn.get("einstufung") or "unbekannt", 30) + ")"
                       if gn.get("noise") else "nicht als Internet-Scanner beobachtet")
            aussagen.append(Aussage("beleg", f"GreyNoise: Adresse {wertung}.", wert, "greynoise",
                                    gn.get("abgefragt", ""), cfg["confidence"].get("greynoise", MITTEL), "feed"))
        for treffer in rep.get("cat_graph") or []:
            aussagen.append(Aussage("beleg", f"In CATs Entitätsgraph existiert bereits ein Eintrag vom Typ "
                                             f"„{sicher(treffer['typ'], 40)}“ mit diesem Wert.", wert,
                                    "CAT-Entitätsgraph", jetzt_iso(), MITTEL, "feed"))
        aussagen += _belege_eigenes_system(conn, wert, cfg)
        # 4b Korrelation 1 – gemeinsame Infrastruktur: andere auffällige
        #    Adressen im selben /24-Bereich. Nachbarschaft ist ein Indiz, mehr nicht.
        nachbarn = speicher.nachbarn_im_netz(conn, wert)
        if nachbarn:
            aussagen.append(Aussage(
                "vermutung", f"Mögliche gemeinsame Infrastruktur mit {len(nachbarn)} weiteren bekannten Adressen im "
                             f"selben /24-Netz: " + ", ".join(entschaerfe(n) for n in nachbarn[:8])
                             + (" …" if len(nachbarn) > 8 else "") + ".", wert, confidence=NIEDRIG,
                kategorie="korrelation",
                grundlage="Gleicher /24-Bereich. Nachbaradressen gehören oft, aber nicht immer, demselben Betreiber/Kunden."))
        # 4c Korrelation 2 – Timing: andere Adressen, die in denselben
        #    10-Minuten-Abschnitten bei dir auffielen (mindestens zweimal).
        gleichzeitig = [z["ip"] for z in conn.execute(
            "SELECT b.ip, COUNT(DISTINCT substr(b.zeit,1,15)) n FROM wp_ereignis a JOIN wp_ereignis b "
            "ON substr(a.zeit,1,15) = substr(b.zeit,1,15) AND b.ip <> a.ip WHERE a.ip=? "
            "GROUP BY b.ip HAVING n >= 2 ORDER BY n DESC LIMIT 6", (wert,))]
        if gleichzeitig:
            aussagen.append(Aussage(
                "vermutung", "Zeitlicher Zusammenhang: wiederholt im selben 10-Minuten-Abschnitt aktiv wie "
                             + ", ".join(entschaerfe(g) for g in gleichzeitig) + ".", wert, confidence=NIEDRIG,
                kategorie="korrelation",
                grundlage="Gleichzeitigkeit in den eigenen Logs. Kann Koordination sein – oder Zufall, weil ständig "
                          "viele Scanner unterwegs sind."))
        fragen.append("Wer betreibt die Adresse aktuell (Whois/Abuse-Kontakt)? Manuell prüfen – Adressen wechseln den Besitzer.")
        if not any(a.kategorie == "eigenes_system" for a in aussagen):
            fragen.append("Auf dem eigenen System wurde diese Adresse nicht beobachtet – es gibt nur Fremdangaben.")
    # 4d Zuschreibung: Nennt ein Feed einen Schadsoftware-Namen, ist die
    #    Verbindung "Indikator gehört zu dieser Familie/Gruppe" eine VERMUTUNG.
    for k in kanten:
        name = k["merkmale"].get("malware")
        if name:
            aussagen.append(Aussage(
                "vermutung", f"Der Indikator könnte zur Infrastruktur der Schadsoftware-Familie „{sicher(name, 60)}“ gehören.",
                wert, confidence=NIEDRIG if k["confidence"] == NIEDRIG else MITTEL, kategorie="zuschreibung",
                grundlage=f"Einordnung durch {k['quelle']} (Stand {k.get('letzt_quelle') or k['letzt_abruf']}). "
                          "Sagt nichts darüber, welche Personen dahinterstehen."))
    # 4e Offene Fragen aus den Lücken ableiten.
    quellen = {a.quelle for a in aussagen if a.art == "beleg"}
    if not kanten and typ != TYP_IP:
        fragen.append("Der Indikator steht in keinem eingebundenen Feed. Tippfehler? Oder Feed noch nicht abgerufen?")
    if len(quellen) == 1:
        fragen.append(f"Nur eine einzige Quelle ({next(iter(quellen))}). Gibt es eine unabhängige zweite Bestätigung?")
    for k in kanten:
        stand = speicher.feed_status(conn, k["quelle"]).get("letzter_inhalt")
        if stand and k["letzt_abruf"] < stand:
            fragen.append(f"{k['quelle']} führt den Indikator im aktuellen Abruf nicht mehr (zuletzt gesehen "
                          f"{k['letzt_abruf']}). Ist er noch aktiv?")
    return {"titel": f"Indikator {wert}", "ziel": {"art": "indikator", "typ": typ, "wert": wert},
            "indikatoren": [{"typ": typ, "wert": wert}], "aussagen": aussagen, "offene_fragen": fragen}


# 5 _dossier_akteur – Steckbrief zu einem Namen aus den Feeds (z. B. "Emotet")
def _dossier_akteur(name: str, cfg: dict, conn) -> dict:
    # 5a Sucht alle Indikatoren, die irgendein Feed unter diesem Namen führt.
    #    Achtung: Die Namen sind Etiketten der Feeds für Schadsoftware-Familien.
    #    Ob dahinter EIN Akteur steht, ist immer offen.
    kanten = []
    for z in conn.execute("SELECT e.typ, e.schluessel, k.* FROM wp_kante k JOIN wp_entitaet e ON e.id=k.entitaet_id "
                          "WHERE k.merkmale LIKE ? ESCAPE '\\' ORDER BY k.letzt_abruf DESC LIMIT 400",
                          ("%" + re.sub(r"([%_\\])", r"\\\1", name) + "%",)):
        k = speicher._kante(z)
        if str(k["merkmale"].get("malware") or "").lower() == name.lower():
            kanten.append(k)
    kanten = kanten[:60]
    aussagen = _belege_aus_kanten(kanten)
    indikatoren, gesehen = [], set()
    for k in kanten:
        if (k["typ"], k["schluessel"]) not in gesehen:
            gesehen.add((k["typ"], k["schluessel"]))
            indikatoren.append({"typ": k["typ"], "wert": k["schluessel"]})
            # 5b Der spannende Teil: Hat einer dieser Indikatoren auch bei DIR angeklopft?
            if k["typ"] == TYP_IP:
                aussagen += _belege_eigenes_system(conn, k["schluessel"], cfg)
    fragen = ["Die Bündelung unter einem Namen stammt von den Feeds. Wer die Infrastruktur tatsächlich betreibt, ist offen."]
    if kanten:
        aussagen.append(Aussage(
            "vermutung", f"Die {len(indikatoren)} Indikatoren gehören zu einer gemeinsamen Kampagne/Infrastruktur „{sicher(name, 60)}“.",
            sicher(name, 60), confidence=MITTEL, kategorie="zuschreibung",
            grundlage="Gleiche Benennung durch " + ", ".join(sorted({k['quelle'] for k in kanten}))
                      + ". Benennungen fassen oft viele unabhängige Betreiber derselben Schadsoftware zusammen."))
    else:
        fragen.append("Kein Feed führt Indikatoren unter diesem Namen. Schreibweise prüfen (Feeds nutzen eigene Namen).")
    return {"titel": f"Akteur/Familie „{name}“", "ziel": {"art": "akteur", "typ": "name", "wert": name},
            "indikatoren": indikatoren, "aussagen": aussagen, "offene_fragen": fragen}


# 6 _dossier_muster – Steckbrief zu einem Angriffsmuster auf das eigene System
def _dossier_muster(muster: str, cfg: dict, conn) -> dict:
    # 6a Alle Adressen, die aktuell dieses Muster zeigen (z. B. brute_force).
    befunde = [b for b in eigenschutz.erkenne_muster(cfg, conn) if b["muster"] == muster]
    aussagen, indikatoren = [], []
    for b in befunde[:40]:
        indikatoren.append({"typ": TYP_IP, "wert": b["ip"]})
        aussagen.append(Aussage("beleg", f"{MUSTER_TEXT[muster]}: {b['detail']}; {b['anzahl']} Ereignisse zwischen "
                                         f"{b['erst']} und {b['letzt']} (UTC).", b["ip"], "eigenes System (Log-Auswertung)",
                                b["letzt"], cfg["confidence"].get("eigenes_system", HOCH), "eigenes_system"))
        aussagen += [a for a in _belege_aus_kanten(speicher.kanten_zu(conn, TYP_IP, b["ip"]))]
    # 6b Häufung im selben /24-Netz als Korrelations-Hinweis.
    netze: dict[str, list[str]] = {}
    for b in befunde:
        if "." in b["ip"]:
            netze.setdefault(b["ip"].rsplit(".", 1)[0] + ".0/24", []).append(b["ip"])
    for netz, ips in netze.items():
        if len(ips) >= 2:
            aussagen.append(Aussage("vermutung", f"{len(ips)} der Adressen liegen im selben Netz {netz} – möglicherweise ein Betreiber.",
                                    netz, confidence=NIEDRIG, kategorie="korrelation",
                                    grundlage="Gleicher /24-Bereich in den eigenen Logs."))
    if len(befunde) > 1:
        aussagen.append(Aussage("vermutung", "Die Adressen könnten Teil einer koordinierten Kampagne sein.", MUSTER_TEXT[muster],
                                confidence=NIEDRIG, kategorie="zuschreibung",
                                grundlage="Gleiches Muster im selben Zeitraum. Ebenso gut möglich: unabhängige Scanner, die alle dasselbe tun."))
    return {"titel": f"Muster „{MUSTER_TEXT[muster]}“ auf dem eigenen System",
            "ziel": {"art": "muster", "typ": "muster", "wert": muster}, "indikatoren": indikatoren, "aussagen": aussagen,
            "offene_fragen": ["Gehören die Adressen zusammen oder sind es unabhängige Scanner?"] if befunde
            else ["Aktuell zeigt keine Adresse dieses Muster."]}


# 7 veroeffentlichungs_check – was vor einer Weitergabe zu prüfen ist
def veroeffentlichungs_check(dossier: dict) -> dict:
    # 7a Liefert Warnungen als Liste und das Urteil "vollständig belegt ja/nein".
    #    Der Check verhindert nichts – er sorgt dafür, dass du es WEISST.
    aussagen = dossier["aussagen"]
    belege = [a for a in aussagen if a.art == "beleg"]
    vermutungen = [a for a in aussagen if a.art == "vermutung"]
    warnungen = []
    if not belege:
        warnungen.append("KEIN EINZIGER BELEG vorhanden – in dieser Form nicht zur Weitergabe geeignet.")
    if vermutungen:
        warnungen.append(f"{len(vermutungen)} Passage(n) sind Vermutungen (Zuschreibung/Korrelation). Bei Weitergabe als "
                         "Verdacht kennzeichnen oder weglassen – nie als Tatsache formulieren.")
    herab = [a for a in aussagen if a.herabgestuft]
    if herab:
        warnungen.append(f"{len(herab)} Aussage(n) wurden herabgestuft, weil Quelle, Indikator oder Zeitstempel fehlte.")
    schwach = [a for a in belege if a.confidence == NIEDRIG]
    if schwach:
        warnungen.append(f"{len(schwach)} Beleg(e) stammen aus Quellen mit Confidence „niedrig“ (ungeprüft).")
    if len({a.quelle for a in belege}) == 1:
        warnungen.append("Alle Belege stammen aus einer einzigen Quelle – keine unabhängige Bestätigung.")
    if any(i["typ"] == TYP_IP for i in dossier["indikatoren"]):
        warnungen.append("Enthält IP-Adressen. Diese können personenbezogene Daten sein (DSGVO) – vor Veröffentlichung "
                         "prüfen, ob und in welcher Form sie genannt werden dürfen.")
    if any(a.kategorie == "feed" for a in belege):
        warnungen.append("Enthält Angaben aus Fremd-Feeds. Deren Nutzungsbedingungen regeln, ob und wie Inhalte "
                         "weitergegeben werden dürfen (siehe README, Abschnitt Quellen).")
    warnungen.append("Veröffentlichung und Weitergabe erfolgen ausschließlich manuell durch dich. CAT sendet nichts.")
    return {"vollstaendig_belegt": bool(belege) and not vermutungen and not herab, "warnungen": warnungen}


# 8 erstelle – das Dossier zu einem Ziel zusammenstellen
def erstelle(ziel: str, cfg: dict, conn) -> dict:
    # 8a Reihenfolge der Erkennung: bekanntes Muster -> Indikator (feste Form)
    #    -> sonst wird der Text als Akteurs-/Familienname behandelt.
    ziel = (ziel or "").strip()
    erkannt = erkenne_typ(ziel)
    if ziel.lower() in MUSTER_TEXT:
        dossier = _dossier_muster(ziel.lower(), cfg, conn)
    elif erkannt:
        dossier = _dossier_indikator(erkannt[0], erkannt[1], cfg, conn)
    else:
        dossier = _dossier_akteur(ziel[:80], cfg, conn)
    dossier.update(erstellt=jetzt_iso(), status=STATUS, herausgeber=cfg["dossier"]["herausgeber"])
    dossier["pruefung"] = veroeffentlichungs_check(dossier)
    return dossier


# 9 als_markdown – das Dossier als lesbarer Text (für dich)
def als_markdown(d: dict) -> str:
    # 9a Aufbau wie ein Recherche-Dossier: Kurzfassung, Belegtes, Vermutetes,
    #    Indikatoren, offene Fragen, Veröffentlichungs-Check. Belegtes und
    #    Vermutetes stehen in GETRENNTEN Abschnitten und sehen verschieden aus.
    belege = [a for a in d["aussagen"] if a.art == "beleg"]
    vermutungen = [a for a in d["aussagen"] if a.art == "vermutung"]
    z = [f"# Dossier: {sicher(d['titel'], 120) if d['ziel']['art'] != 'indikator' else 'Indikator `' + entschaerfe(d['ziel']['wert']) + '`'}",
         "", f"> **Status: {d['status']}**", f"> Erstellt: {d['erstellt']} (UTC) · Herausgeber: {sicher(d['herausgeber'], 80)}"]
    if not d["pruefung"]["vollstaendig_belegt"]:
        z.append("> **Achtung: Dieses Dossier enthält unvollständig belegte Passagen. Siehe Veröffentlichungs-Check am Ende.**")
    z += ["", "## 1. Kurzfassung", "",
          f"- Belegte Aussagen: **{len(belege)}** (aus {len({a.quelle for a in belege})} Quelle(n))",
          f"- Vermutungen/Hinweise: **{len(vermutungen)}**", f"- Indikatoren: **{len(d['indikatoren'])}**", "",
          "## 2. Belegt (Quelle + Indikator + Zeitstempel)", ""]
    if belege:
        z += ["| Nr. | Was wurde beobachtet | Indikator | Quelle | Zeitstempel (UTC) | Confidence |", "|---|---|---|---|---|---|"]
        for n, a in enumerate(belege, 1):
            z.append(f"| B{n} | {a.text} | `{entschaerfe(a.indikator)}` | {sicher(a.quelle, 60)} | {a.zeitstempel} | {a.confidence} |")
    else:
        z.append("_Keine belegten Aussagen._")
    z += ["", "## 3. Vermutet (Zuschreibung und Korrelation)", "",
          "_Alles in diesem Abschnitt ist Einschätzung, keine Tatsache._", ""]
    if not vermutungen:
        z.append("_Keine Vermutungen._")
    for n, a in enumerate(vermutungen, 1):
        art = {"zuschreibung": "Zuschreibung", "korrelation": "Korrelation"}.get(a.kategorie, "Unvollständig belegt")
        z.append(f"- **V{n} · ⚠ {MARKE_VERMUTUNG} ({art}, Confidence {a.confidence}):** {a.text}")
        z.append(f"  - Grundlage: {a.grundlage or 'Quelle, Indikator oder Zeitstempel fehlt – darum kein Beleg.'}")
    z += ["", "## 4. Indikatoren (IOCs)", "", "_Entschärfte Schreibweise ([.] / hxxp), damit nichts versehentlich anklickbar ist._", ""]
    z += [f"- `{entschaerfe(i['wert'])}` ({i['typ']})" for i in d["indikatoren"]] or ["_Keine._"]
    z += ["", "## 5. Offene Fragen", ""]
    z += [f"- {f}" for f in d["offene_fragen"]] or ["_Keine._"]
    z += ["", "## 6. Veröffentlichungs-Check", "",
          f"**Vollständig belegt: {'ja' if d['pruefung']['vollstaendig_belegt'] else 'NEIN'}**", ""]
    z += [f"- {w}" for w in d["pruefung"]["warnungen"]]
    z += ["", "---", "_Erzeugt vom Modul Wachposten. Rein beobachtend: eigenes System und öffentliche Quellen._", ""]
    return "\n".join(z)


# 10 _stix_id – stabile Kennung für ein STIX-Objekt
def _stix_id(art: str, *teile: str) -> str:
    # 10a uuid5 = aus demselben Inhalt entsteht immer dieselbe Kennung. Wer
    #     zwei Exporte desselben Indikators bekommt, erkennt sie als gleich.
    return f"{art}--{uuid.uuid5(_NAMENSRAUM, '|'.join(teile))}"


# 11 _stix_muster – einen Indikator als STIX-Suchmuster schreiben
def _stix_muster(typ: str, wert: str) -> str | None:
    w = wert.replace("\\", "\\\\").replace("'", "\\'")
    if typ in (TYP_IP, TYP_NETZ):
        return f"[{'ipv6' if ':' in wert else 'ipv4'}-addr:value = '{w}']"
    if typ == TYP_DOMAIN:
        return f"[domain-name:value = '{w}']"
    if typ == TYP_URL:
        return f"[url:value = '{w}']"
    if typ == TYP_HASH:
        return f"[file:hashes.'{ {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}[len(wert)] }' = '{w}']"
    return None


# 12 als_stix – das Dossier als Strukturformat (für CERT-Bund, Rechercheure)
def als_stix(d: dict) -> dict:
    # 12a "STIX-2.1-ARTIG": Aufbau und Objektarten folgen STIX 2.1 (bundle,
    #     identity, indicator, vulnerability, note, report). Zusatzfelder
    #     beginnen mit x_cat_. Es ist NICHT gegen einen STIX-Validator geprüft.
    # 12b Die Trennung Beleg/Vermutung bleibt maschinenlesbar erhalten:
    #     jede Aussage ist eine "note" mit x_cat_art und passendem Label.
    zeit = d["erstellt"].replace("Z", ".000Z")
    identitaet = {"type": "identity", "spec_version": "2.1", "id": _stix_id("identity", d["herausgeber"]),
                  "created": zeit, "modified": zeit, "name": d["herausgeber"], "identity_class": "individual"}
    objekte, ids = [identitaet], {}
    for i in d["indikatoren"]:
        if i["typ"] == TYP_CVE:
            obj = {"type": "vulnerability", "id": _stix_id("vulnerability", i["wert"]), "name": i["wert"],
                   "external_references": [{"source_name": "cve", "external_id": i["wert"]}]}
        elif _stix_muster(i["typ"], i["wert"]):
            obj = {"type": "indicator", "id": _stix_id("indicator", i["typ"], i["wert"]), "name": i["wert"],
                   "pattern": _stix_muster(i["typ"], i["wert"]), "pattern_type": "stix", "valid_from": zeit,
                   "indicator_types": ["unknown"]}
        else:
            continue  # z. B. Warnmeldungs-Nummern: erscheinen nur in den Notizen
        obj.update(spec_version="2.1", created=zeit, modified=zeit, created_by_ref=identitaet["id"], x_cat_typ=i["typ"])
        ids[i["wert"]] = obj["id"]
        objekte.append(obj)
    for n, a in enumerate(d["aussagen"]):
        beleg = a.art == "beleg"
        objekte.append({
            "type": "note", "spec_version": "2.1", "id": _stix_id("note", d["titel"], str(n), a.text),
            "created": zeit, "modified": zeit, "created_by_ref": identitaet["id"],
            "abstract": "BELEG" if beleg else MARKE_VERMUTUNG, "content": a.text + (f" Grundlage: {a.grundlage}" if a.grundlage else ""),
            "object_refs": [ids[a.indikator]] if a.indikator in ids else [identitaet["id"]],
            "confidence": _STIX_CONFIDENCE[a.confidence], "labels": ["beleg" if beleg else "vermutung-kein-beleg"],
            "x_cat_art": a.art, "x_cat_confidence": a.confidence, "x_cat_kategorie": a.kategorie,
            "x_cat_quelle": a.quelle, "x_cat_zeitstempel": a.zeitstempel, "x_cat_indikator": a.indikator,
            "x_cat_herabgestuft": a.herabgestuft})
    bericht = {"type": "report", "spec_version": "2.1", "id": _stix_id("report", d["titel"], d["erstellt"]),
               "created": zeit, "modified": zeit, "created_by_ref": identitaet["id"], "name": f"Dossier: {d['titel']}",
               "published": zeit, "report_types": ["threat-report"], "object_refs": [o["id"] for o in objekte[1:]] or [identitaet["id"]],
               "x_cat_status": d["status"], "x_cat_vollstaendig_belegt": d["pruefung"]["vollstaendig_belegt"],
               "x_cat_veroeffentlichungs_check": d["pruefung"]["warnungen"], "x_cat_offene_fragen": d["offene_fragen"]}
    return {"type": "bundle", "id": _stix_id("bundle", d["titel"], d["erstellt"]), "objects": objekte + [bericht]}


# 13 schreibe – beide Fassungen als Dateien ablegen
def schreibe(d: dict, ordner: Path) -> dict:
    # 13a Ablage unter <Datenordner>/dossiers/. Jede Erstellung bekommt einen
    #     eigenen Zeitstempel im Namen – es wird nie ein älteres Dossier
    #     überschrieben (nur dazulegen).
    ziel = ordner / "dossiers"
    ziel.mkdir(parents=True, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", d["ziel"]["wert"])[:60].strip("._") or "dossier"
    # 13b Dateinamen direkt zusammensetzen (nicht über "Endung ersetzen"):
    #     Eine IP enthält Punkte, die sonst als Dateiendung missverstanden würden.
    stempel = d["erstellt"].replace(":", "").replace("-", "")
    pfad_md, pfad_json = ziel / f"{name}_{stempel}.md", ziel / f"{name}_{stempel}.stix.json"
    pfad_md.write_text(als_markdown(d), encoding="utf-8")
    pfad_json.write_text(json.dumps(als_stix(d), ensure_ascii=False, indent=2), encoding="utf-8")
    speicher.audit(ordner, "dossier_erstellt", ziel=d["ziel"]["wert"], datei=str(pfad_md),
                   vollstaendig_belegt=d["pruefung"]["vollstaendig_belegt"])
    return {"markdown": str(pfad_md), "stix": str(pfad_json)}


# 14 als_dict – Dossier in reine Grunddaten wandeln (z. B. für Tests/Weitergabe im Programm)
def als_dict(d: dict) -> dict:
    return {**d, "aussagen": [asdict(a) for a in d["aussagen"]]}

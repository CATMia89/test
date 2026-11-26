"""
Wachposten – lage.py
====================
"BEDROHUNGSLAGE MEINES SYSTEMS": verbindet die Befunde aus den eigenen Logs
mit dem, was die Feeds und der Entitätsgraph über die jeweilige IP wissen.
Antwortet auf: Wer hat wann worauf zugreifen wollen – und was ist über ihn
bekannt?

Wichtig: "Was bekannt ist" bleibt ein HINWEIS. Eine IP auf einer Liste belegt,
dass die Liste sie führt – nicht, wer am anderen Ende sitzt.
"""
from __future__ import annotations

import re

from . import eigenschutz, feeds, speicher
from .schema import TYP_IP, jetzt_iso

MUSTER_TEXT = {"brute_force": "Brute-Force (SSH)", "portscan": "Portscan", "wiederkehrend": "Wiederkehrer",
               "web_malwarepfad": "Malware-typische Web-Aufrufe", "honeypot": "Honeypot-Kontakt"}


# 1 sicher – Fremdtext für Markdown unschädlich machen
def sicher(text, laenge: int = 200) -> str:
    # 1a Feed-Texte und Log-Inhalte stammen von Dritten. In Berichten, die
    #    später auch ein Sprachmodell liest, dürfen sie weder die Formatierung
    #    sprengen noch wie Anweisungen aussehen. Darum: Steuerzeichen raus,
    #    Markdown-Sonderzeichen neutralisiert, Länge begrenzt.
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(text if text is not None else ""))
    text = re.sub(r"[`|<>\[\]*_#]", "·", text)
    return text[:laenge] + ("…" if len(text) > laenge else "")


# 2 entschaerfe – Indikatoren "unklickbar" schreiben
def entschaerfe(wert: str) -> str:
    # 2a Übliche Schreibweise in Sicherheitsberichten: 1.2.3[.]4 und hxxp://.
    #    So wird aus einer gefährlichen Adresse in keinem Programm versehentlich
    #    ein anklickbarer Link. Im JSON-Export steht der Originalwert.
    # 2b Der Wert steht im Bericht immer in einem Code-Feld (`...`). Dort
    #    können nur Steuerzeichen, der Backtick und der Tabellenstrich stören –
    #    nur die werden ersetzt, damit der Indikator sonst zeichengenau bleibt.
    wert = re.sub(r"[\x00-\x20\x7f`|]", "·", str(wert))[:300].replace("http", "hxxp")
    kopf, punkt, rest = wert.rpartition(".")
    return f"{kopf}[.]{rest}" if punkt else wert


# 3 reputation – alles, was über EINE IP bekannt ist, zusammentragen
def reputation(ip: str, cfg: dict, conn, greynoise_erlaubt: bool = False) -> dict:
    # 3a Vier Blickwinkel: (1) direkte Feed-Nennung, (2) Lage in einem
    #    gelisteten Netzbereich, (3) GreyNoise, (4) CATs großer Graph.
    rep = {"feeds": speicher.kanten_zu(conn, TYP_IP, ip), "netze": speicher.netze_mit(conn, ip),
           "greynoise": None, "cat_graph": speicher.cat_graph_treffer(cfg, ip)}
    # 3b GreyNoise nur für Adressen von außen; ohne Erlaubnis nur aus dem Cache.
    if eigenschutz.ist_extern(ip, cfg):
        rep["greynoise"] = feeds.greynoise(ip, cfg, conn, nur_cache=not greynoise_erlaubt)
    return rep


# 4 bedrohungslage – das Lagebild als Datenstruktur
def bedrohungslage(cfg: dict, conn) -> dict:
    # 4a Befunde je IP bündeln, die auffälligsten zuerst, begrenzt auf
    #    max_angreifer_im_bericht (damit der Bericht lesbar bleibt).
    befunde = eigenschutz.erkenne_muster(cfg, conn)
    je_ip: dict[str, list[dict]] = {}
    for b in befunde:
        je_ip.setdefault(b["ip"], []).append(b)
    reihenfolge = sorted(je_ip, key=lambda ip: -sum(b["anzahl"] for b in je_ip[ip]))
    grenze = int(cfg["eigenschutz"]["max_angreifer_im_bericht"])
    budget = int(cfg["greynoise"]["max_abfragen_pro_lauf"]) if cfg["greynoise"].get("aktiv") else 0
    angreifer = []
    for ip in reihenfolge[:grenze]:
        # 4b GreyNoise-Budget: nur die ersten N IPs pro Lauf werden frisch
        #    abgefragt, der Rest kommt (falls vorhanden) aus dem Cache.
        frisch = budget > 0 and not speicher.cache_lies(conn, f"greynoise:{ip}")
        rep = reputation(ip, cfg, conn, greynoise_erlaubt=budget > 0)
        budget -= 1 if frisch else 0
        angreifer.append({"ip": ip, "intern": je_ip[ip][0]["intern"], "befunde": je_ip[ip], "reputation": rep})
    return {"stand": jetzt_iso(), "angreifer": angreifer, "weitere": max(0, len(reihenfolge) - grenze),
            "rueckblick_stunden": cfg["eigenschutz"]["rueckblick_stunden"]}


# 5 reputation_text – die Reputation in einem Satz
def reputation_text(rep: dict) -> str:
    # 5a Formulierung immer als "Quelle führt ..." – das ist die belegbare
    #    Aussage. Keine Sätze wie "gehört zu Gruppe X".
    teile = []
    for k in rep["feeds"]:
        malware = k["merkmale"].get("malware")
        teile.append(f"{k['quelle']} führt die IP" + (f" (Schadsoftware laut Quelle: {sicher(malware, 40)})" if malware else "")
                     + f" [{k['confidence']}]")
    for k in rep["netze"]:
        teile.append(f"liegt im bei {k['quelle']} gelisteten Netz {k['schluessel']} [{k['confidence']}]")
    gn = rep.get("greynoise")
    if gn:
        if gn.get("noise"):
            teile.append(f"GreyNoise: als Internet-Scanner bekannt (Einstufung: {sicher(gn.get('einstufung') or 'unbekannt', 30)})")
        elif gn.get("riot"):
            teile.append(f"GreyNoise: bekannter gutartiger Dienst ({sicher(gn.get('name'), 40)})")
        else:
            teile.append("GreyNoise: nicht als Scanner beobachtet")
    if rep.get("cat_graph"):
        teile.append("in CATs Entitätsgraph bereits vorhanden (" +
                     ", ".join(sorted({sicher(t['typ'], 30) for t in rep['cat_graph']})) + ")")
    return "; ".join(teile) if teile else "in keiner eingebundenen Quelle bekannt"


# 6 lage_markdown – das Lagebild als lesbarer Berichtsteil
def lage_markdown(lage: dict, feed_berichte: list[dict] | None = None, hinweise: list[str] | None = None) -> str:
    # 6a Aufbau wie die anderen Layer-Berichte: Überschrift, Kurzfazit,
    #    Tabelle, Details. Reiner Text – wie CATs Berichtsgenerator ihn
    #    einbindet, entscheidet dessen Seite.
    z = [f"## Wachposten – Bedrohungslage meines Systems", "",
         f"Stand: {lage['stand']} (UTC) · Rückblick: {lage['rueckblick_stunden']} h", ""]
    extern = [a for a in lage["angreifer"] if not a["intern"]]
    intern = [a for a in lage["angreifer"] if a["intern"]]
    if not lage["angreifer"]:
        z += ["Keine Auffälligkeiten in den ausgewerteten Logs.", ""]
    else:
        bekannt = sum(1 for a in extern if a["reputation"]["feeds"] or a["reputation"]["netze"])
        z += [f"**{len(extern)} auffällige Adressen von außen**, davon {bekannt} in Feeds bekannt."
              + (f" Zusätzlich {len(intern)} aus dem eigenen Netz." if intern else ""), "",
              "| Adresse | Muster | Ereignisse | Zeitraum (UTC) | Reputation (Hinweis, kein Beleg für Täterschaft) |",
              "|---|---|---|---|---|"]
        for a in extern + intern:
            muster = ", ".join(MUSTER_TEXT.get(b["muster"], b["muster"]) for b in a["befunde"])
            anzahl = max(b["anzahl"] for b in a["befunde"])
            erst = min(b["erst"] for b in a["befunde"])
            letzt = max(b["letzt"] for b in a["befunde"])
            z.append(f"| `{entschaerfe(a['ip'])}`{' (intern)' if a['intern'] else ''} | {muster} | {anzahl} | "
                     f"{erst} – {letzt} | {reputation_text(a['reputation'])} |")
        z += ["", "### Was genau beobachtet wurde", ""]
        for a in extern + intern:
            for b in a["befunde"]:
                z.append(f"- `{entschaerfe(a['ip'])}` – {MUSTER_TEXT.get(b['muster'], b['muster'])}: {sicher(b['detail'])}")
        if lage["weitere"]:
            z += ["", f"… und {lage['weitere']} weitere Adressen (Grenze max_angreifer_im_bericht)."]
        z.append("")
    if feed_berichte:
        z += ["### Feeds", ""]
        for f in feed_berichte:
            z.append(f"- {f['quelle']}: {f['status']}"
                     + (f" – {f['anzahl']} Einträge, {f['neu']} neu" if f["status"] == "ok" else "")
                     + (f" – {sicher(f['meldung'], 220)}" if f.get("meldung") else ""))
        z.append("")
    for h in hinweise or []:
        z.append(f"> Hinweis: {sicher(h, 220)}")
    z += ["", "_CAT hat nichts gesperrt oder verändert. Blockieren ist deine Entscheidung._", ""]
    return "\n".join(z)

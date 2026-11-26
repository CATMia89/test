# Wachposten

CATs Beobachtungs- und Dokumentationsorgan für Cyber-Bedrohungen.
Zielkette: **sehen → dokumentieren → (durch dich, nie autonom) veröffentlichen.**

## Rechtlicher Rahmen (fester Bestandteil)

Dieses Modul beobachtet **nur**

- (a) das eigene System und das eigene Netz,
- (b) öffentlich verfügbare Daten und Feeds.

Es agiert nie gegen fremde Systeme (kein Scannen, kein Eindringen, keine Zugangstests),
interagiert nie automatisiert mit Plattformen (keine Posts, Likes, Kommentare, Konten),
liest nichts hinter Login-Wänden und veröffentlicht nichts selbst. Veröffentlichungsreife
Ergebnisse gehen immer durch menschliche Prüfung. Für nichts davon existiert Code.
§ 202b/§ 202c StGB und Plattform-Nutzungsbedingungen werden dadurch nicht berührt.

Drei Punkte, die trotzdem bleiben (keine Rechtsberatung, sondern Dinge, die du wissen solltest):

1. **IP-Adressen können personenbezogene Daten sein (DSGVO).** Sie für die eigene Abwehr zu
   speichern ist üblich; sie zu *veröffentlichen* ist eine eigene Entscheidung. Der
   Veröffentlichungs-Check erinnert daran. Wachposten löscht nichts von selbst (Regel „nur
   dazulegen") – eine Aufbewahrungsfrist ist damit noch offen (siehe „Später sinnvoll").
2. **Feeds haben Nutzungsbedingungen.** abuse.ch (Fair-Use), Spamhaus DROP
   (<https://www.spamhaus.org/drop/terms/>), GreyNoise, CISA, BSI. Lesen für den Eigenbedarf ist
   vorgesehen; Weitergabe ganzer Listen meist nicht.
3. **GreyNoise ist eine Datenübermittlung:** Ist es eingeschaltet, gehen die IPs deiner
   Angreifer an einen US-Dienst. Darum Standard: aus.

## Architektur

```
 öffentliche Feeds ──► feeds.py ──┐                       ┌─► lage.py ─► berichte/wachposten_lage.md ─► CATs Berichtswesen
 (nur lesend, gedrosselt)         ├─► speicher.py ────────┤─► dossier.py ─► dossiers/*.md + *.stix.json  (ENTWURF)
 eigene Logs ──► eigenschutz.py ──┘   (Graph: Entität =   └─► karte.py ─► karte/*.json ─► Weltkarte
 (ssh, firewall, web, honeypot)        Indikator, Kante =
                                       Nennung in Quelle)
 honeypot.py  = eigener Prozess, schreibt nur honeypot.jsonl, wird von eigenschutz.py gelesen
 routine.py   = routine_lauf() für Herzschlag/Timer · auftrag(text) für Dossiers auf Zuruf
```

Untere Schicht: läuft ohne Sprachmodell und ohne GPU. Alle Schreibzugriffe landen im eigenen
Datenordner `backend/data/wachposten/` (umlenkbar mit `WACHPOSTEN_DATEN`).

## Dateien

| Datei | Aufgabe |
|---|---|
| `schema.py` | gemeinsames Beobachtungs-Schema, Indikator-Typen, Normalisierung |
| `konfig.py` | Config laden, Zeitfenster, harte Bremsen, Schlüssel |
| `speicher.py` | Graph-Schicht (SQLite), Ereignisse, Audit-Log, Nur-Lese-Brücke zu CATs Graph |
| `feeds.py` | Feed-Aggregator + GreyNoise-Einzelabfrage |
| `eigenschutz.py` | Log-Auswertung und Mustererkennung |
| `lage.py` | „Bedrohungslage meines Systems" |
| `dossier.py` | Dossier-Generator (Markdown + STIX-artig), Veröffentlichungs-Check |
| `karte.py` | zwei Karten-Layer |
| `routine.py` | autonomer Pfad und Auftrags-Pfad |
| `honeypot.py` | Mini-Honeypot (eigenständig, Standard: aus) |

## Einrichten

Aus dem Ordner `cat_full`:

```bash
mkdir -p backend/data/wachposten
cp backend/dienste/wachposten/wachposten.beispiel.toml backend/data/wachposten/wachposten.toml
python -m backend.dienste.wachposten routine --jetzt
```

Der Lauf sagt je Feed, was passiert ist. Weitere Befehle:

```bash
python -m backend.dienste.wachposten status
python -m backend.dienste.wachposten lage
python -m backend.dienste.wachposten dossier 162.243.103.246
python -m backend.dienste.wachposten dossier Emotet
python -m backend.dienste.wachposten dossier brute_force
```

## Feeds

Gemessen am 26.11.2026.

| Feed | Key | Inhalt | Confidence (Standard) |
|---|---|---|---|
| Feodo Tracker (abuse.ch) | nein | Botnet-Steuerserver (IPs) | mittel |
| CISA KEV | nein | aktiv ausgenutzte Schwachstellen (CVE) | hoch |
| CERT-Bund / BSI WID (RSS) | nein | Warnmeldungen (WID-SEC-…) | hoch |
| Spamhaus DROP | nein | gekaperte Netzbereiche (CIDR) | mittel |
| URLhaus (abuse.ch) | **ja** | Malware-Adressen | mittel |
| ThreatFox (abuse.ch) | **ja** | gemischte Indikatoren | mittel / niedrig je Eintrag |
| GreyNoise Community | optional | Einzelabfrage: „bekannter Scanner?" | mittel |

**Key-Antrag abuse.ch** (seit 21.10.2026 Pflicht für URLhaus und ThreatFox, kostenlos):
auf <https://auth.abuse.ch/> anmelden und dort einen Auth-Key erzeugen (die genaue Klickfolge der Seite
habe ich nicht gemessen). Dann die Datei `backend/data/wachposten/schluessel.toml` anlegen:

```toml
abusech = "DEIN-AUTH-KEY"
```

und mit `chmod 600 backend/data/wachposten/schluessel.toml` schützen. Ohne Key melden beide Feeds
`uebersprungen_kein_key` und der Rest läuft normal weiter.
Ehrlich dazu: Die Leser für URLhaus und ThreatFox folgen der Herausgeber-Doku, konnten aber ohne
Key **nicht am echten Dienst gemessen** werden. Dein erster Lauf mit Key zeigt es – `ok` mit
Einträgen heißt, es passt; `fehler` nennt den Grund.

**GreyNoise:** läuft ohne Key (gemessenes Limit: 25 Abfragen, danach HTTP 429 – wird erkannt und
abgewartet). Ein kostenloser GreyNoise-Key kommt als `greynoise = "…"` in dieselbe Datei.

## Wie die Indikatoren in den Entitätsgraphen passen

- Jeder Indikator ist eine **Entität** mit Typ + normalisiertem Wert. Die Typen tragen den Vorsatz
  `ioc_`, damit sie mit keinem bestehenden Typ kollidieren:
  `ioc_ip`, `ioc_netz`, `ioc_domain`, `ioc_url`, `ioc_hash`, `ioc_cve`, `ioc_advisory`.
- Jede Feed-Nennung ist eine **Kante** vom Typ `ioc_genannt_in` mit Herkunft (Quelle), Confidence
  und vier Zeitstempeln: Erst-/Letztangabe *der Quelle* und Erst-/Letztabruf *durch CAT*.
- Deduplizierung: `(Typ, Wert)` ist eindeutig. Fünf Feeds, die dieselbe IP nennen = eine Entität,
  fünf Kanten.
- Aktuell liegt das in eigenen Tabellen `wp_entitaet` / `wp_kante` (Datei `wachposten.db`), weil
  CATs echte Tabellennamen hier nicht bekannt waren und nicht geraten wurden. Die Nur-Lese-Brücke
  (`[cat_graph]` in der Config) beantwortet schon „kennt CAT diese IP von woanders?", sobald die
  Namen eingetragen sind. Das Spiegeln *in* den großen Graphen ist der nächste Schritt.

## Eigen-Schutz: welche Logs

| Quelle | Wie gelesen | Voraussetzung auf Pop!_OS |
|---|---|---|
| SSH | `journalctl -t sshd -t sshd-session` | `openssh-server` installiert (auf Desktop-Systemen meist **nicht** vorinstalliert – siehe Rückfrage 3) |
| Firewall | `journalctl _TRANSPORT=kernel`, Zeilen mit `[UFW BLOCK]` | `ufw` aktiv **und** `sudo ufw logging on` |
| Webserver | Datei aus `webserver_logs` (combined-Format) | nur falls du nginx/Apache betreibst |
| Honeypot | `honeypot.jsonl` | nur falls eingeschaltet |

Journal lesen geht ohne sudo, wenn dein Benutzer in der Gruppe `adm` oder `systemd-journal` ist
(beim Hauptbenutzer normalerweise der Fall). Ist eine Quelle nicht lesbar, steht das als Hinweis
im Bericht.

Erkannt werden: Brute-Force (viele SSH-Fehlversuche in kurzer Zeit), Portscan (viele verschiedene
abgewiesene Ports), Wiederkehrer (an mehreren Tagen), malware-typische Web-Pfade, Honeypot-Kontakte.
**CAT sperrt nichts.** Der Bericht nennt die Adressen; blockieren ist deine Entscheidung.

## Mini-Honeypot (optional, Standard: AUS)

> **WARNUNG – nur auf eigener Infrastruktur betreiben.** Eigener Rechner, eigener Anschluss.
> Nicht in Arbeits-, Uni- oder Fremdnetzen. Ein offener Port zieht Aufmerksamkeit an; aus dem
> Internet erreichbar wird er nur, wenn du am Router bewusst eine Portfreigabe einrichtest.
> Das Protokoll enthält IP-Adressen.

Was er tut: Banner zeigen, bis zu 512 Bytes mitlesen, eine Protokollzeile schreiben, auflegen.
Was er nicht kann: Anmeldung, Shell, Dateien, Weiterleitung, ausgehende Verbindungen.
Getrennt vom Rest: eigene Datei ohne Importe aus CAT, eigener Prozess, eigene Config, läuft nie
als root, nur Ports ab 1024, begrenzt in Verbindungen, Rate pro IP und Protokollgröße.

Einrichtung als abgeschotteter Dienst: siehe `docs/wachposten/wachposten-honeypot.service`
(Befehle stehen im Kopf der Datei). Config: `docs/wachposten/wachposten-honeypot.beispiel.toml`.
Danach in der `wachposten.toml` unter `[honeypot]` den Protokollpfad eintragen:
`protokoll = "/var/lib/wachposten-honeypot/honeypot.jsonl"`.

## Dossiers

`auftrag("Dossier zu …")` oder der Befehl `dossier …`. Ziel kann sein: ein Indikator (IP, Domain,
URL, Hash, CVE, WID-SEC-Nummer), ein Name aus den Feeds (z. B. Emotet) oder ein Muster
(`brute_force`, `portscan`, `wiederkehrend`, `web_malwarepfad`, `honeypot`).

- **Belegt** = Quelle + Indikator + Zeitstempel vorhanden. Formuliert als „Quelle X führt …".
- **Vermutet** = jede Zuschreibung und jede Korrelation. Eigener Abschnitt, jede Zeile trägt
  „⚠ VERDACHT/HINWEIS – KEIN BELEG" plus Grundlage.
- Der Code erzwingt das: Fehlt einem Beleg eines der drei Stücke, wird er automatisch zur
  Vermutung herabgestuft (`Aussage.__post_init__` in `dossier.py`).
- **Veröffentlichungs-Check** am Ende jedes Dossiers; Status ist immer „ENTWURF".
- Ausgabe: `dossiers/<ziel>_<zeit>.md` und `.stix.json`. Das JSON ist **STIX-2.1-artig**
  (bundle, identity, indicator/vulnerability, note, report; Zusatzfelder `x_cat_…`), aber nicht
  gegen einen STIX-Validator geprüft.
- Beispiel mit erfundenen Daten: `docs/wachposten/beispiel_dossier.md`.

Fremdtexte (Feed-Kontext, Benutzernamen und Pfade aus Logs) werden vor der Ausgabe entschärft,
damit sie weder die Formatierung sprengen noch für ein mitlesendes Sprachmodell wie Anweisungen
aussehen. Indikatoren stehen im Markdown „entschärft" (`1.2.3[.]4`, `hxxp://`).

## Einbindung in CAT

**Autonomer Pfad** – eine Zeile im Herzschlag/Timer:

```python
from backend.dienste.wachposten import routine_lauf
ergebnis = routine_lauf()          # tut von selbst nichts, wenn aus / außerhalb Zeitfenster / läuft schon
for a in ergebnis.get("auffaelligkeiten", []):
    ...                            # ans Berichtswesen: a["muster"], a["ip"], a["detail"], a["reputation"]
```

`ergebnis["bericht_markdown"]` ist der fertige Berichtsteil, `ergebnis["bericht_datei"]` sein Pfad.
Jede Auffälligkeit wird nur **einmal** gemeldet (Fingerabdruck = Muster + IP, sonst nichts).
Bis der Herzschlag angebunden ist, geht es auch ohne Eingriff in CATs Code über die Vorlagen
`docs/wachposten/wachposten-routine.service` und `.timer`.

**Auftrags-Pfad:**

```python
from backend.dienste.wachposten import auftrag
ergebnis = auftrag("Dossier zu 162.243.103.246")   # ergebnis["markdown"], ergebnis["dateien"]
```

Der Indikator wird per fester Mustererkennung aus dem Text gezogen, nicht vom Modell.

**Schalter:** `aktiv` (alles), `feeds.aktiv`, je Feed `aktiv`, `greynoise.aktiv`,
`eigenschutz.aktiv`, `karte.aktiv`, Honeypot `aktiv`. Bremsen im Code, die auch bei
Maximal-Einstellungen halten: jeder Feed höchstens 1×/Stunde, mindestens 2 s Pause, höchstens
32 MB je Abruf, höchstens 10 GreyNoise-Abfragen je Lauf.

## Karten-Layer

`karte/wachposten_bedrohungsakteure.json` und `karte/wachposten_angreifer.json`: Zähler je
Ländercode (ISO 3166). Der erste nutzt nur Länderangaben, die ein Feed selbst liefert (derzeit
Feodo). Der zweite braucht eine lokale Tabelle IP→Land (`[karte] geo_csv`); ohne sie bleibt er leer.
Beide tragen den Hinweis: **Land = Standort der IP, nicht Herkunft der Täter.**
Wie die Layer in die Karte eingehängt werden, hängt an deren Layer-Format (Rückfrage 2).

## Probe

```bash
python -m pytest tests/test_wachposten.py -q
```

Schreibt nur in Wegwerf-Ordner, geht nicht ins Netz (nutzt echte, gespeicherte Feed-Ausschnitte).

## Später sinnvoll

- Spiegeln der `ioc_`-Entitäten und Kanten in CATs großen Entitätsgraphen.
- Aufbewahrungsfrist für eigene Log-Ereignisse (Löschen nur als Zwei-Schritt mit deiner Bestätigung).
- Whois/RDAP-Abfrage zu Angreifer-IPs (öffentliche Registerdaten: Betreiber, Abuse-Kontakt).
- Fertig formulierte Abuse-Meldung an den Netzbetreiber als Entwurf zum manuellen Absenden.
- Weitere freie Quellen: NVD/EPSS (Schwere und Ausnutzungswahrscheinlichkeit zu CVEs), MalwareBazaar.
- Abgleich CISA KEV / CERT-Bund gegen die auf deinem Rechner installierten Pakete.
- „Blockier-Vorschlag per Knopf": CAT bereitet die ufw-Regel vor, du bestätigst.
- Koordinierte Manipulationskampagnen: Auswertung öffentlich zugänglicher Daten (z. B. offizielle
  Transparenzberichte und freigegebene Datensätze der Plattformen) – ohne Plattform-Interaktion.
- Signierte Dossiers (Prüfsumme/GPG), damit Empfänger Unverändertheit prüfen können.

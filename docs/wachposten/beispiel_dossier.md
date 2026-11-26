<!-- BEISPIEL: Alle Daten in dieser Datei sind ERFUNDEN. 203.0.113.42 ist eine reine Dokumentations-Adresse
     (RFC 5737), „BeispielBot“ gibt es nicht. Die Datei zeigt nur Aufbau und Kennzeichnung eines Dossiers. -->

# Dossier: Indikator `203.0.113[.]42`

> **Status: ENTWURF – nicht veröffentlicht, manuelle Prüfung ausstehend**
> Erstellt: 2026-11-26T19:59:39Z (UTC) · Herausgeber: CAT Wachposten (privat)
> **Achtung: Dieses Dossier enthält unvollständig belegte Passagen. Siehe Veröffentlichungs-Check am Ende.**

## 1. Kurzfassung

- Belegte Aussagen: **2** (aus 2 Quelle(n))
- Vermutungen/Hinweise: **1**
- Indikatoren: **1**

## 2. Belegt (Quelle + Indikator + Zeitstempel)

| Nr. | Was wurde beobachtet | Indikator | Quelle | Zeitstempel (UTC) | Confidence |
|---|---|---|---|---|---|
| B1 | feodo führt den Indikator: Botnet-Steuerserver (C2), Status online, Port 443, AS64500 BEISPIEL-NETZ. Erstbeobachtung laut Quelle: 2026-10-02T08:15:00Z. Von CAT abgerufen: 2026-11-26T19:59:39Z bis 2026-11-26T19:59:39Z. | `203.0.113[.]42` | feodo | 2026-11-24T00:00:00Z | mittel |
| B2 | 14 fehlgeschlagene SSH-Anmeldeversuche zwischen 2026-11-25T03:12:00Z und 2026-11-25T03:20:40Z (UTC). | `203.0.113[.]42` | eigenes System (SSH-Journal) | 2026-11-25T03:20:40Z | hoch |

## 3. Vermutet (Zuschreibung und Korrelation)

_Alles in diesem Abschnitt ist Einschätzung, keine Tatsache._

- **V1 · ⚠ VERDACHT/HINWEIS – KEIN BELEG (Zuschreibung, Confidence mittel):** Der Indikator könnte zur Infrastruktur der Schadsoftware-Familie „BeispielBot“ gehören.
  - Grundlage: Einordnung durch feodo (Stand 2026-11-24T00:00:00Z). Sagt nichts darüber, welche Personen dahinterstehen.

## 4. Indikatoren (IOCs)

_Entschärfte Schreibweise ([.] / hxxp), damit nichts versehentlich anklickbar ist._

- `203.0.113[.]42` (ioc_ip)

## 5. Offene Fragen

- Wer betreibt die Adresse aktuell (Whois/Abuse-Kontakt)? Manuell prüfen – Adressen wechseln den Besitzer.

## 6. Veröffentlichungs-Check

**Vollständig belegt: NEIN**

- 1 Passage(n) sind Vermutungen (Zuschreibung/Korrelation). Bei Weitergabe als Verdacht kennzeichnen oder weglassen – nie als Tatsache formulieren.
- Enthält IP-Adressen. Diese können personenbezogene Daten sein (DSGVO) – vor Veröffentlichung prüfen, ob und in welcher Form sie genannt werden dürfen.
- Enthält Angaben aus Fremd-Feeds. Deren Nutzungsbedingungen regeln, ob und wie Inhalte weitergegeben werden dürfen (siehe README, Abschnitt Quellen).
- Veröffentlichung und Weitergabe erfolgen ausschließlich manuell durch dich. CAT sendet nichts.

---
_Erzeugt vom Modul Wachposten. Rein beobachtend: eigenes System und öffentliche Quellen._

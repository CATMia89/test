"""
Wachposten – Aufruf von der Kommandozeile.

Aus dem Ordner cat_full heraus:
  python -m backend.dienste.wachposten status
  python -m backend.dienste.wachposten routine          (hält Zeitfenster ein)
  python -m backend.dienste.wachposten routine --jetzt  (übergeht das Zeitfenster)
  python -m backend.dienste.wachposten lage
  python -m backend.dienste.wachposten dossier 1.2.3.4
  python -m backend.dienste.wachposten dossier Emotet
"""
from __future__ import annotations

import json
import sys

from . import konfig, lage, speicher
from .routine import auftrag, routine_lauf, status


# 1 main – den gewünschten Befehl ausführen und das Ergebnis anzeigen
def main(argumente: list[str]) -> int:
    befehl = argumente[0] if argumente else "status"
    if befehl == "status":
        # 1a Überblick als lesbares JSON.
        print(json.dumps(status(), ensure_ascii=False, indent=2))
    elif befehl == "routine":
        # 1b Der Lauf SAGT, welchen Weg er genommen hat (Status + je Feed eine Zeile).
        ergebnis = routine_lauf(erzwinge="--jetzt" in argumente)
        print(f"Status: {ergebnis['status']}  {ergebnis.get('meldung', '')}")
        for f in ergebnis.get("feeds", []):
            print(f"  Feed {f['quelle']:<14} {f['status']:<24} {f['anzahl']:>5} Einträge, {f['neu']:>5} neu  {f['meldung']}")
        for h in ergebnis.get("hinweise", []):
            print(f"  Hinweis: {h}")
        if ergebnis["status"] == "ok":
            print(f"  Neue Ereignisse: {ergebnis['neue_ereignisse']}")
            print(f"  Neue Auffälligkeiten: {len(ergebnis['auffaelligkeiten'])}")
            print(f"  Bericht: {ergebnis['bericht_datei']}")
    elif befehl == "lage":
        # 1c Lagebild aus den gespeicherten Daten, ohne neue Abrufe.
        cfg = konfig.lade()
        conn = speicher.verbinde(konfig.daten_ordner())
        try:
            print(lage.lage_markdown(lage.bedrohungslage(cfg, conn)))
        finally:
            conn.commit()
            conn.close()
    elif befehl == "dossier" and len(argumente) > 1:
        ergebnis = auftrag(" ".join(argumente[1:]))
        if ergebnis["status"] != "ok":
            print(ergebnis["meldung"])
            return 1
        print(ergebnis["markdown"])
        print(f"Dateien: {ergebnis['dateien']['markdown']}\n         {ergebnis['dateien']['stix']}")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

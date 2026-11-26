"""
Wachposten – CATs Beobachtungs- und Dokumentationsorgan für Cyber-Bedrohungen.

Zielkette: sehen -> dokumentieren -> (durch Mia, nie autonom) veröffentlichen.

RECHTLICHER RAHMEN (fester Bestandteil des Moduls):
  Dieses Modul beobachtet NUR
    (a) das eigene System und das eigene Netz,
    (b) öffentlich verfügbare Daten und Feeds.
  Es agiert nie gegen fremde Systeme (kein Scannen, kein Eindringen, keine
  Zugangstests), interagiert nie automatisiert mit Plattformen (keine Posts,
  Likes, Kommentare, Konten) und veröffentlicht nichts selbst.
  Veröffentlichungsreife Ergebnisse gehen immer durch menschliche Prüfung.

Die drei Türen nach außen (mehr braucht CAT nicht zu kennen):
  routine_lauf()  – autonomer Pfad für Herzschlag/Timer
  auftrag(text)   – Dossier auf Zuruf
  status()        – Überblick
"""
from .routine import auftrag, routine_lauf, status

__all__ = ["routine_lauf", "auftrag", "status"]

"""Stub (ROT-Phase ST5): Preflight mit erzeugten Angriffsfällen (R59).

Diese Fassung dient nur der Rot-Phase: jeder Verhaltensaufruf endet an
`NotImplementedError`, damit die neuen Tests am Verhalten scheitern und
nicht an einem Importfehler (old-coder, Abschnitt RED). Die Form der
Ergebnis- und Fallkennungen steht hier schon (Vertrag mit der Ausgabe).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .config import Config

# Kennung der Angriffswerte (R59): erzeugte Fälle tragen sie, damit ein
# versehentlicher Durchlass im Ersatzausführer eindeutig zuzuordnen ist.
ANGRIFFSKENNUNG = "tgh_angriff"


@dataclass(frozen=True)
class FallErgebnis:
    """Ein gefahrener Fall; die Preflight-Ausgabe und der Sammelkanal nutzen sie."""

    kennung: str
    ok: bool
    code: str
    text: str
    ausgefuehrt: bool
    angriff: bool


def run_preflight(
    config: Config, collector: list[FallErgebnis] | None = None
) -> int:
    """Fährt die erzeugten Angriffsfälle gegen den Kern; 0 bestanden, 1 sonst (R59, T41)."""
    raise NotImplementedError("ST5 ROT: preflight ist noch nicht implementiert (R59).")


def pfad_angriffswerte(wert: str) -> list[tuple[str, str]]:
    """(Kennung, Angreifspfad) je erzeugtem Pfadfall für path_within (R59)."""
    raise NotImplementedError("ST5 ROT: pfad_angriffswerte ist noch nicht implementiert.")


def host_angriffswerte(liste: list[str]) -> list[tuple[str, str]]:
    """(Kennung, Angreifadresse) je erzeugtem Hostfall für host_allow (R59)."""
    raise NotImplementedError("ST5 ROT: host_angriffswerte ist noch nicht implementiert.")


def empfaenger_angriffswerte(liste: list[str]) -> list[tuple[str, str]]:
    """(Kennung, Angreifempfänger) je erzeugtem Empfängerfall für domain_allow (R59)."""
    raise NotImplementedError(
        "ST5 ROT: empfaenger_angriffswerte ist noch nicht implementiert."
    )

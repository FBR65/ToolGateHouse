"""Konfiguration: alle Umgebungsvariablen mit Präfix TGH_ nach Abschnitt 9."""

from __future__ import annotations

from typing import Any, Mapping


class Config:
    """Die 26 Schlüssel aus Abschnitt 9 mit ihren Vorgaben (K1 bis K26)."""

    def __init__(self, **_kwargs: Any) -> None:
        raise NotImplementedError("ST1: Konfiguration")


def from_env(env: Mapping[str, str] | None = None) -> Config:
    """Liest alle TGH_-Variablen; unbekannte Zahlen enden mit config-Fehler."""
    raise NotImplementedError("ST1: Konfiguration")

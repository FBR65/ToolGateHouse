"""Erkennung (ST3): Werkzeuglisten je MCP-Server lesen, Manifest und Entwürfe schreiben.

RED-Fassung: die Verhaltensweisen nach R1 bis R5 kommen mit GREEN; jede
berührte Funktion löst noch NotImplementedError aus, damit die neuen Tests
am Verhalten und nicht am Import scheitern.
"""

from __future__ import annotations

from typing import Any

from toolgatehouse.core import ToolGateError


class DiscoveryError(ToolGateError):
    """Fehler der Erkennung: beendet den Lauf mit Exitcode 2 (R1, R58)."""


def definition_sha256(
    server: str,
    name: str,
    description: str,
    input_schema: Any,
    annotations: Any,
) -> str:
    """definition_sha256 nach R2."""
    raise NotImplementedError("discover: die Formel nach R2 folgt im GREEN.")


def load_server_entries(servers_file: str) -> list[Any]:
    """Liest die Serverliste mit Prüfungen nach R1 und R5."""
    raise NotImplementedError("discover: die Serverliste folgt im GREEN.")


def draft_tool_entry(server_id: str, tool_name: str) -> dict[str, Any]:
    """Werkzeugzeile des Entwurfs nach R4."""
    raise NotImplementedError("discover: der Entwurf folgt im GREEN.")


def run_discovery(config: Any, listener: Any = None) -> Any:
    """Gesamtlauf: Manifest und Entwürfe schreiben (R1 bis R5)."""
    raise NotImplementedError("discover: der Lauf folgt im GREEN.")

"""Protokoll: JSON-Zeilen mit Hash-Kette, Anker und Prüfung (R43 bis R49).

Erhebenter Schreiber der Kette (R63). Kern und CLI reichen Zeilen als
Wörterbücher ohne seq, prev und entry_hash here; dieses Modul füllt sie.
"""

from __future__ import annotations


class AuditChain:
    """Schreibstelle für die Protokollkette samt Anker (R47, R68)."""

    def __init__(
        self,
        audit_path: str,
        anchor_path: str = "",
        anchor_url: str = "",
        timeout_s: float = 2.0,
    ) -> None:
        raise NotImplementedError("ST1: Protokoll")

    def write(self, entry: dict) -> None:
        raise NotImplementedError("ST1: Protokoll")


def verify_chain(audit_path: str) -> tuple[bool, str]:
    raise NotImplementedError("ST1: Protokollprüfung")


def verify_anchor(audit_path: str, anchor_path_or_url: str, timeout_s: float) -> tuple[bool, str]:
    raise NotImplementedError("ST1: Protokollprüfung")

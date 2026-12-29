"""Policy: YAML laden und prüfen, Bestätigung schreiben, Status melden (R7 bis R12)."""

from __future__ import annotations

from typing import Any

from .core import Manifest, PolicyError, PolicyServer, PolicyTool


class PolicyFileError(Exception):
    """Ungültige Policy-Datei; die deutsche Meldung nennt die Zeile (R11)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def load_policy(policy_dir: str, server_id: str) -> PolicyServer:
    raise NotImplementedError("ST1: Policy")


def load_policies(
    policy_dir: str, server_ids: list[str] | tuple[str, ...]
) -> dict[str, PolicyServer | PolicyError]:
    raise NotImplementedError("ST1: Policy")


def confirm_policy(
    manifest: Manifest,
    policy_dir: str,
    server_id: str,
    tool_name: str,
    extra_redact_keys: tuple[str, ...] = (),
) -> PolicyTool:
    raise NotImplementedError("ST1: Policy")


def policy_status(
    manifest: Manifest, policy_dir: str, server_id: str, extra_redact_keys: tuple[str, ...] = ()
) -> list[tuple[str, str, str]]:
    raise NotImplementedError("ST1: Policy")

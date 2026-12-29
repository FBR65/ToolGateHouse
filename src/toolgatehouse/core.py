"""Kern von ToolGateHouse: Prüfkette, Budgets, Digest, Redaktion.

Nur Standardbibliothek (R60). Schreibstelle (audit), Freigabe-Client, Ausführer,
Sitzungsablage und geladene Policy-Objekte werden von außen übergeben (R63).
Diese Module importiert der Kern nicht.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

# ---------------------------------------------------------------------------
# Fehlerklassen
# ---------------------------------------------------------------------------


class ToolGateError(Exception):
    """Fehler mit festem Code; der Text ist deutsch."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class ConfigError(ToolGateError):
    """Konfigurationsfehler, der einen Start verhindert."""


class StoreBusy(Exception):
    """Die SQLite-Datei blieb über busy_timeout hinaus gesperrt (R26)."""


class ApprovalUnreachable(Exception):
    """Der Freigabedienst ist nicht erreichbar oder antwortet falsch (R38)."""


class AuditWriteError(Exception):
    """Basisfehler des Protokollschreibens."""


class LineWriteFailed(AuditWriteError):
    """Die Protokollzeile selbst wurde nicht geschrieben (R49)."""


class AnchorSendFailed(AuditWriteError):
    """Die Zeile wurde geschrieben, aber der Anker wurde nicht gesetzt (R49)."""


# ---------------------------------------------------------------------------
# Kanonisches JSON, Hashes, Redaktion
# ---------------------------------------------------------------------------


def canonical_json(obj: Any) -> str:
    """Kanonisches JSON mit sortierten Schlüsseln (R2, R8, R30, R44)."""
    raise NotImplementedError("ST1: kanonisches JSON")


def sha256_text(text: str) -> str:
    """sha256 als 64 Hexzeichen."""
    raise NotImplementedError("ST1: sha256")


def digest_for(subject: str, server: str, tool: str, args: Mapping[str, Any]) -> str:
    """Digest je Anfrage: die ersten 32 Hexzeichen nach R30."""
    raise NotImplementedError("ST1: Digest")


def args_sha256_for(args: Mapping[str, Any]) -> str:
    """voller sha256 über kanonisches JSON der Argumente (R30)."""
    raise NotImplementedError("ST1: args_sha256")


def confirmation_hash(
    definition_sha256: str,
    scope: str,
    tags: Sequence[str],
    approval: bool,
    cost: float,
    rules: Mapping[str, Any],
) -> str:
    """confirmed_sha256 nach R8 über {definition_sha256, scope, tags, approval, cost, rules}."""
    raise NotImplementedError("ST1: Bestätigungshash")


_SECRET_MARKERS: tuple[str, ...] = ("token", "secret", "password", "api_key")


def is_redacted_name(name: str, extra_keys: Sequence[str] = ()) -> bool:
    """Ist der Schlüsselname nach R45 redaktionspflichtig?"""
    raise NotImplementedError("ST1: Redaktionsprüfung")


def redact_value(value: Any, extra_keys: Sequence[str] = ()) -> Any:
    """Rekursive Redaktion über Objekte und Listen (R45)."""
    raise NotImplementedError("ST1: Redaktion")


def truncate_text(value: str, limit: int = 200) -> str:
    """Langer Einzelwert auf `limit` Zeichen gekürzt, mit Hinweis (R43, R65)."""
    raise NotImplementedError("ST1: Kürzung")


# ---------------------------------------------------------------------------
# Datenklassen
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SessionRecord:
    """Zeile der Tabelle sessions (R21, DM3). Zeiten als Unix-Epochen. """

    id: str
    subject: str
    scopes: tuple[str, ...]
    max_calls: int
    spend_limit: float
    calls: int
    spent: float
    created_at: float
    expires_at: float
    token_sha256: str


@dataclass(frozen=True)
class ToolDefinition:
    """Ein Werkzeug im Manifest (R1, R2, DM1)."""

    server: str
    name: str
    description: str
    input_schema: Mapping[str, Any]
    annotations: Mapping[str, Any]
    definition_sha256: str


@dataclass(frozen=True)
class Manifest:
    """Momentaufnahme der erkannten Werkzeuge (DM1)."""

    servers: Mapping[str, Mapping[str, ToolDefinition]]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Manifest:
        raise NotImplementedError("ST1: Manifest")

    @classmethod
    def from_file(cls, path: str | Path) -> Manifest:
        raise NotImplementedError("ST1: Manifest")

    def schema_of(self, server: str, tool: str) -> Mapping[str, Any] | None:
        """Input-Schema des Werkzeugs oder None, wenn es im Manifest fehlt."""
        raise NotImplementedError("ST1: Manifest")


@dataclass(frozen=True)
class PolicyTool:
    """Geprüfte Regel je Werkzeug (R7, R8)."""

    name: str
    scope: str
    tags: tuple[str, ...]
    approval: bool
    cost: float
    rules: Mapping[str, Mapping[str, Any]]
    confirmed_sha256: str
    confirmed_by: str
    confirmed_at: str


@dataclass(frozen=True)
class PolicyServer:
    """Geprüfte Policy je Server (R7)."""

    server_id: str
    mode: str
    tools: Mapping[str, PolicyTool]


@dataclass(frozen=True)
class PolicyError:
    """Markiert eine ungültige Policy: jeder Aufruf endet mit policy_invalid (R11)."""

    server_id: str
    message: str


# ---------------------------------------------------------------------------
# Protokolle der übergebenen Bausteine (R63)
# ---------------------------------------------------------------------------


@runtime_checkable
class AuditSink(Protocol):
    """Schreibstelle: füllt seq, prev, entry_hash und setzt den Anker (R47, R63).

    Löst LineWriteFailed aus, wenn die Zeile nicht existiert; danach
    AnchorSendFailed, wenn die Zeile steht, aber der Anker scheitert.
    """

    def write(self, entry: Mapping[str, Any]) -> None: ...


@runtime_checkable
class Executor(Protocol):
    """Ausführer: (server, tool, args) -> Ergebnis (R63)."""

    def __call__(self, server: str, tool: str, args: Mapping[str, Any]) -> Any: ...


@dataclass(frozen=True)
class ApprovalResponse:
    """Antwort des Freigabedienstes auf die Anfrage (R29)."""

    id: str
    digest: str
    state: str
    request_reason: str
    decision_reason: str


@runtime_checkable
class ApprovalService(Protocol):
    """Freigabe-Client: Anfrage anlegen bzw. verbrauchen (R29, R31, R63)."""

    def create_or_get(
        self,
        *,
        subject: str,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        digest: str,
        request_reason: str,
    ) -> ApprovalResponse: ...

    def consume(self, request_id: str) -> str: ...


@runtime_checkable
class SessionStore(Protocol):
    """Sitzungsablage mit bedingten Transaktionen (R25, R26)."""

    def book_call(self, session_id: str, now: float) -> bool: ...

    def read_spent(self, session_id: str) -> float: ...

    def book_spend(self, session_id: str, amount: float) -> bool: ...

    def get_session(self, session_id: str) -> SessionRecord | None: ...


# ---------------------------------------------------------------------------
# Konfigurationsprüfung für den Bibliotheksstart (R58)
# ---------------------------------------------------------------------------


def is_loopback_host(host: str) -> bool:
    """Hostnames der Schleife: 127.0.0.0/8, ::1, localhost."""
    raise NotImplementedError("ST1: Loopback-Prüfung")


def validate_start_config(config: Any) -> None:
    """Wirft ToolGateError mit Code audit_failed bei jedem startblockierenden
    Konfigurationsfehler (R58): fehlendes, doppeltes oder http-Ankerziel
    außerhalb Loopback, leeres TGH_APPROVAL_TOKEN, http-URL nach R61."""
    raise NotImplementedError("ST1: Startkonfiguration")


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------

# Vorgabe der Kürzungslänge je Einzelwert in Protokoll und Protokollansicht (R43, R65).
TRUNCATE_LIMIT = 200


@dataclass(frozen=True)
class CallResult:
    """Ergebnis eines Aufrufs: Ergebnis bei Erlaubnis, sonst fester Code (R15)."""

    ok: bool
    code: str
    text: str
    value: Any = None
    request_id: str = ""


class Gateway:
    """Die eine Prüfstelle zwischen Modell und Werkzeug (R13 ff.).

    Alle Abhängigkeiten werden übergeben (R63):
    manifest, policies (geladen, geprüft), auditor (Schreibstelle),
    approvals (Freigabe-Client), sessions (Sitzungsablage), executor.
    """

    def __init__(
        self,
        config: Any,
        manifest: Manifest,
        policies: Mapping[str, PolicyServer | PolicyError],
        auditor: AuditSink,
        approvals: ApprovalService,
        sessions: SessionStore,
        executor: Executor,
    ) -> None:
        raise NotImplementedError("ST1: Gateway")

    def call(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
    ) -> CallResult:
        """Durchläuft die feste Reihenfolge von R13/R49."""
        raise NotImplementedError("ST1: Gateway.call")

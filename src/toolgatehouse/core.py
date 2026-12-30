"""Kern von ToolGateHouse: Prüfkette, Budgets, Digest, Redaktion.

Nur Standardbibliothek (R60). Schreibstelle (audit), Freigabe-Client, Ausführer,
Sitzungsablage und geladene Policy-Objekte werden von außen übergeben (R63).
Diese Module importiert der Kern nicht.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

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
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    """sha256 als 64 Hexzeichen."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest_for(subject: str, server: str, tool: str, args: Mapping[str, Any]) -> str:
    """Digest je Anfrage: die ersten 32 Hexzeichen nach R30."""
    payload = {"subject": subject, "server": server, "tool": tool, "args": dict(args)}
    return sha256_text(canonical_json(payload))[:32]


def args_sha256_for(args: Mapping[str, Any]) -> str:
    """voller sha256 über kanonisches JSON der Argumente (R30)."""
    return sha256_text(canonical_json(dict(args)))


def confirmation_hash(
    definition_sha256: str,
    scope: str,
    tags: Sequence[str],
    approval: bool,
    cost: float,
    rules: Mapping[str, Any],
    *,
    terms: Sequence[Mapping[str, str]] = (),
) -> str:
    """confirmed_sha256 nach R8 über {definition_sha256, scope, tags, approval, cost, rules}.

    Sind Terme gebunden (R5), geht der Schlüssel ``terms`` als Liste von
    ``{id, term_sha256}`` zusätzlich ein. Ohne Terme bleibt der Hash der aus
    Revision 23 (R27: ein System ohne Terme verhält sich wie die Basis).
    """
    payload: dict[str, Any] = {
        "definition_sha256": definition_sha256,
        "scope": scope,
        "tags": list(tags),
        "approval": bool(approval),
        "cost": float(cost),
        "rules": dict(rules),
    }
    if terms:
        payload["terms"] = [dict(item) for item in terms]
    return sha256_text(canonical_json(payload))


_SECRET_MARKERS: tuple[str, ...] = ("token", "secret", "password", "api_key")


def _matches_builtin(name_lower: str) -> bool:
    return any(marker in name_lower for marker in _SECRET_MARKERS)


def is_redacted_name(name: str, extra_keys: Sequence[str] = ()) -> bool:
    """Ist der Schlüsselname nach R45 redaktionspflichtig?

    Eingebaut: name (klein) enthält token, secret, password oder api_key.
    Liste: kleingeschriebene exakte Kollision — card trifft card, nicht card_holder.
    """
    lowered = name.lower()
    if _matches_builtin(lowered):
        return True
    return lowered in {key.lower() for key in extra_keys}


def redact_value(value: Any, extra_keys: Sequence[str] = ()) -> Any:
    """Rekursive Redaktion über Objekte und Listen (R45)."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and is_redacted_name(key, extra_keys):
                out[key] = "[redacted]"
            else:
                out[key if isinstance(key, str) else str(key)] = redact_value(
                    item, extra_keys
                )
        return out
    if isinstance(value, (list, tuple)):
        return [redact_value(item, extra_keys) for item in value]
    return value


def truncate_text(value: str, limit: int = 200) -> str:
    """Langer Einzelwert auf `limit` Zeichen gekürzt, mit Hinweis (R43, R65)."""
    if len(value) <= limit:
        return value
    return f"{value[:limit]}[gekürzt, gesamt {len(value)} Zeichen]"


# ---------------------------------------------------------------------------
# Regelgrammatik (R7, Treffermethoden)
# ---------------------------------------------------------------------------


def path_within_ok(value: str, base_dir: str) -> bool:
    """path_within: der aufgelöste Pfad muss im aufgelösten Verzeichnis liegen (R7)."""
    if not isinstance(value, str) or not value:
        return False
    base = Path(base_dir).expanduser().resolve()
    try:
        resolved = Path(value).expanduser().resolve(strict=False)
    except (OSError, ValueError):
        return False
    if not resolved.is_absolute():
        return False
    return resolved == base or resolved.is_relative_to(base)


def host_allowed_ok(value: str, allowed_hosts: Sequence[str]) -> bool:
    """host_allow: https, Hostname ohne Port, klein, exakter Treffer (R7)."""
    if not isinstance(value, str) or not value:
        return False
    parts = urlsplit(value)
    if parts.scheme != "https":
        return False
    hostname = parts.hostname
    if not hostname:
        return False
    lowered = hostname.lower()
    return lowered in {host.strip().lower() for host in allowed_hosts}


def domain_allowed(value: str, allowed_domains: Sequence[str]) -> bool:
    """domain_allow: lokal@domain, genau ein @, Domainteil exakt klein (R7)."""
    if not isinstance(value, str) or not value:
        return False
    if any(character.isspace() for character in value):
        return False
    if value.count("@") != 1:
        return False
    domain_part = value.split("@", 1)[1].lower()
    return domain_part in {entry.strip().lower() for entry in allowed_domains}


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
        """Baut das Manifest aus der JSON-Struktur nach R1 (Form: servers[].tools[])."""
        servers: dict[str, dict[str, ToolDefinition]] = {}
        for entry in data.get("servers", []):
            server_id = str(entry["id"])
            tools: dict[str, ToolDefinition] = {}
            for tool in entry.get("tools", []):
                name = str(tool["name"])
                tools[name] = ToolDefinition(
                    server=server_id,
                    name=name,
                    description=str(tool.get("description", "")),
                    input_schema=dict(tool.get("input_schema", {})),
                    annotations=dict(tool.get("annotations", {})),
                    definition_sha256=str(tool["definition_sha256"]),
                )
            servers[server_id] = tools
        return cls(servers=servers)

    @classmethod
    def from_file(cls, path: str | Path) -> Manifest:
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def schema_of(self, server: str, tool: str) -> Mapping[str, Any] | None:
        """Input-Schema des Werkzeugs oder None, wenn es im Manifest fehlt."""
        tool_entry = self.servers.get(server, {}).get(tool)
        if tool_entry is None:
            return None
        return tool_entry.input_schema

    def definition_of(self, server: str, tool: str) -> ToolDefinition | None:
        return self.servers.get(server, {}).get(tool)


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
    terms: tuple[tuple[str, str], ...] = ()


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


PolicyLader = Callable[[], Mapping[str, PolicyServer | PolicyError] | None]


def term_ground(entry: PolicyTool, terms_dir: str) -> str:
    """Prüft gebundene Terme gegen die Termdateien (R6); Meldung oder Leer.

    Die Termdateien werden je Aufruf neu gelesen, damit eine geänderte Definition
    sofort als ``term_stale`` auffällt. Ein Fehler der Termdatei wirkt wie ein
    fehlender Term (fail-closed). ``terms`` wird spät geladen, weil es an diesem
    Modul hängt.
    """
    if not entry.terms:
        return ""
    from . import terms as _terms

    try:
        vorrat = _terms.load_terms(terms_dir)
    except _terms.TermsError as exc:
        return f"Die Termdateien sind ungültig: {exc.message}"
    for term_id, gespeichert in entry.terms:
        term = vorrat.get(term_id)
        if term is None:
            return f"Der Term {term_id} fehlt in den Termdateien."
        if not term.zertifiziert:
            return f"Der Term {term_id} ist nicht bestätigt."
        if term.sha256 != gespeichert:
            return f"Der Term {term_id} hat sich geändert (R5, R6)."
    return ""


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


@runtime_checkable
class SinnPruefer(Protocol):
    """Sinnprüfer: (anfrage) -> urteil mit allowed und grund (R7)."""

    def __call__(self, anfrage: Mapping[str, Any]) -> Mapping[str, Any]: ...


@runtime_checkable
class Fakten(Protocol):
    """Faktenleser: (begriff, schluessel) -> wert (R16)."""

    def wert(self, begriff: str, schluessel: str) -> Any: ...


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
        terms: Sequence[Mapping[str, Any]] = (),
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
    """Hostnames der Schleife: 127.0.0.0/8, ::1, localhost (R61)."""
    lowered = host.strip().strip("[]").lower()
    if lowered in ("localhost", "::1"):
        return True
    return lowered.startswith("127.")


def _url_host(url: str) -> str:
    from urllib.parse import urlsplit

    hostname = urlsplit(url).hostname
    if not hostname:
        raise ToolGateError("config", f"Die URL trägt keinen Host: {url}")
    return hostname


def validate_start_config(config: Any) -> None:
    """Wirft ToolGateError mit Code audit_failed bei jedem startblockierenden
    Konfigurationsfehler (R58): fehlendes, doppeltes oder http-Ankerziel
    ausserhalb Loopback, leeres TGH_APPROVAL_TOKEN, http-URL nach R61."""
    anchor_path = getattr(config, "anchor_path", "")
    anchor_url = getattr(config, "anchor_url", "")
    if bool(anchor_path) and bool(anchor_url):
        raise ToolGateError(
            "audit_failed",
            "Es sind beide Ankerziele gesetzt (TGH_ANCHOR_PATH und TGH_ANCHOR_URL).",
        )
    if not anchor_path and not anchor_url:
        raise ToolGateError(
            "audit_failed",
            "Es ist kein Ankerziel gesetzt (TGH_ANCHOR_PATH oder TGH_ANCHOR_URL).",
        )
    if anchor_url:
        _check_url_https_outside_loopback("TGH_ANCHOR_URL", anchor_url)
    approval_url = getattr(config, "approval_url", "")
    if approval_url:
        _check_url_https_outside_loopback("TGH_APPROVAL_URL", approval_url)
    if not getattr(config, "approval_token", ""):
        raise ToolGateError(
            "audit_failed",
            "TGH_APPROVAL_TOKEN ist leer; der Start ist verweigert (R37).",
        )


def _check_url_https_outside_loopback(name: str, url: str) -> None:
    scheme = url.split("://", 1)[0].lower()
    if scheme not in ("http", "https"):
        raise ToolGateError(
            "audit_failed",
            f"{name} nutzt kein http oder https: {url}",
        )
    if scheme == "http" and not is_loopback_host(_url_host(url)):
        raise ToolGateError(
            "audit_failed",
            f"{name} nutzt http ausserhalb von Loopback: {url} (R61: dort nur https).",
        )


# ---------------------------------------------------------------------------
# Schema-Typprüfung (R13, R16)
# ---------------------------------------------------------------------------

_TYPE_CHECKS: dict[str, Any] = {
    "string": lambda value: isinstance(value, str),
    "number": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "boolean": lambda value: isinstance(value, bool),
    "array": lambda value: isinstance(value, list),
    "object": lambda value: isinstance(value, Mapping),
    "null": lambda value: value is None,
}


def _check_type_and_value(value: Any, schema: Mapping[str, Any]) -> tuple[bool, str]:
    """Typ und Wert nach dem Manifest-Schema (Typ, required-Felder laufen über die
    Argumentnamen-Gleichheit, enum, minimum, maximum, maxLength, pattern)."""
    expected = schema.get("type")
    if (
        isinstance(expected, str)
        and expected in _TYPE_CHECKS
        and not _TYPE_CHECKS[expected](value)
    ):
        return False, f"der Wert gehört nicht zum Typ {expected}."
    enum_values = schema.get("enum")
    if isinstance(enum_values, list) and value not in enum_values:
        return False, "der Wert liegt ausserhalb der Aufzählung."
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and value < minimum:
            return False, f"der Wert liegt unter dem Minimum {minimum}."
        if maximum is not None and value > maximum:
            return False, f"der Wert liegt über dem Maximum {maximum}."
    if isinstance(value, str):
        max_length = schema.get("maxLength")
        if max_length is not None and len(value) > int(max_length):
            return False, f"der Wert ist länger als {max_length} Zeichen."
        pattern = schema.get("pattern")
        if pattern is not None and not re.search(str(pattern), value):
            return False, f"der Wert passt nicht zum Muster {pattern}."
    return True, ""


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
        nachlader: PolicyLader | None = None,
        pruefer: SinnPruefer | None = None,
        fakten: Fakten | None = None,
    ) -> None:
        validate_start_config(config)
        self._config = config
        self._manifest = manifest
        self._policies = dict(policies)
        self._nachlader = nachlader
        self._auditor = auditor
        self._approvals = approvals
        self._sessions = sessions
        self._executor = executor
        self._pruefer = pruefer
        self._fakten = fakten
        self._blockiert = False
        self._extra_redact: tuple[str, ...] = tuple(getattr(config, "redact_keys", ()))
        self._started: set[str] = set()
        self._stale: dict[str, dict[str, str]] = {}
        for server_id, policy in self._policies.items():
            if isinstance(policy, PolicyServer):
                self._check_redaction_rules(server_id, policy)
        if self._pruefer is None:
            for server_id, policy in self._policies.items():
                if isinstance(policy, PolicyServer) and any(
                    werkzeug.terms for werkzeug in policy.tools.values()
                ):
                    raise ToolGateError(
                        "sinn_config",
                        f"Der Server {server_id} bindet Terme, aber SINN_PRUEFER ist leer (R28).",
                    )

    def _check_redaction_rules(self, server_id: str, policy: PolicyServer) -> None:
        """Regeln auf redigierten Feldnamen machen das Werkzeug policy_stale (R11, R45)."""
        for name, tool in policy.tools.items():
            offenders = [
                field_name
                for field_name in tool.rules
                if is_redacted_name(field_name, self._extra_redact)
            ]
            if offenders:
                mark = self._stale.setdefault(server_id, {})
                mark[name] = f"Regel auf redigiertem Feld {offenders[0]} (R11)."

    # ------------------------------------------------------------------
    # Nachladen (R11, T79)
    # ------------------------------------------------------------------

    @property
    def policies(self) -> Mapping[str, PolicyServer | PolicyError]:
        """Der geladene Zustand des Kerns; der Wirtsprozess liest ihn für
        Werkzeuglisten (R51) und zeigt dem Betrieb, was gerade gilt."""
        return dict(self._policies)

    def lade_policies_neu(
        self, policies: Mapping[str, PolicyServer | PolicyError]
    ) -> None:
        """Ersetzt die geladenen Objekte nach dem Nachladen (R11, T79).

        Ungültige Dateien stehen im Mapping als PolicyError und lassen danach
        jeden Aufruf dieses Servers mit policy_invalid enden; die alte Policy
        gilt nicht weiter.
        """
        self._policies = dict(policies)
        self._stale = {}
        for server_id, policy in self._policies.items():
            if isinstance(policy, PolicyServer):
                self._check_redaction_rules(server_id, policy)

    def _lade_policies_neu(self) -> None:
        """Fragt vor jedem Aufruf den Nachlader; None heißt unverändert (R11)."""
        if self._nachlader is None:
            return
        frisch = self._nachlader()
        if frisch is not None:
            self.lade_policies_neu(frisch)

    # ------------------------------------------------------------------
    # Ergebnis- und Zeilenhelfer
    # ------------------------------------------------------------------

    def _denied(
        self, code: str, text: str, session: SessionRecord, server: str, tool: str,
        args_redacted: Mapping[str, Any], request_id: str = "", detail: str = "",
    ) -> CallResult:
        entry = (
            self._base_line(session, server, tool, args_redacted, request_id)
            | {"decision": "denied", "reason": code, "result": ""}
        )
        if detail:
            entry["detail"] = detail
        failure = self._executed_line(entry)
        if failure is not None:
            # R49: scheitert Protokoll oder Anker an der denied-Zeile, bleibt
            # sie allein und der Aufruf endet mit audit_failed, nichts läuft.
            return CallResult(
                ok=False, code="audit_failed",
                text=_TEXTS["audit_failed"], value=None, request_id=request_id,
            )
        return CallResult(ok=False, code=code, text=text, value=None, request_id=request_id)

    @staticmethod
    def _base_line(
        session: SessionRecord, server: str, tool: str,
        args_redacted: Mapping[str, Any], request_id: str,
    ) -> dict[str, Any]:
        return {
            "subject": session.subject,
            "session": session.id,
            "server": server,
            "tool": tool,
            "request_id": request_id,
            "args_redacted": dict(args_redacted),
        }

    def _try_write(self, entry: dict[str, Any]) -> None:
        """Best-effort-Schreiben der Schliesszeile (R49): ein Fehlschlag der
        Schliesszeile selbst bleibt unbeobachtet, die Paarung meldet das."""
        with suppress(LineWriteFailed, AnchorSendFailed):
            self._auditor.write(entry)

    def _executed_line(
        self, entry: dict[str, Any]
    ) -> LineWriteFailed | AnchorSendFailed | None:
        """Schreibt eine Zeile, deren Scheitern den Aufruf bricht (R49): die
        Zeilen `allowed`/`shadow_denied` vor der Ausführung sowie die
        ungepaarten Zeilen `denied`, `consume_failed` und `session_start`."""
        try:
            self._auditor.write(entry)
        except LineWriteFailed as exc:
            return exc
        except AnchorSendFailed as exc:
            return exc
        return None

    def _close_with_audit_failed(
        self, session: SessionRecord, server: str, tool: str,
        args_redacted: Mapping[str, Any],
    ) -> None:
        entry = self._base_line(session, server, tool, args_redacted, "")
        entry.update({"decision": "audit_failed", "reason": "audit_failed", "result": ""})
        with suppress(LineWriteFailed, AnchorSendFailed):
            self._auditor.write(entry)

    # ------------------------------------------------------------------
    # Prüfvorbereitung: Bestätigung, Trifecta, Argumente
    # ------------------------------------------------------------------

    def _term_state(self, entry: PolicyTool) -> str:
        """Prüft die gebundenen Terme gegen die Termdateien (R6); Meldung oder Leer."""
        return term_ground(entry, getattr(self._config, "terms_dir", "./terms"))

    # ------------------------------------------------------------------
    # Sinnprüfung (R7 bis R11, R30)
    # ------------------------------------------------------------------

    @staticmethod
    def _detail_text(value: Any) -> str:
        """Grund des Prüfers auf höchstens 200 Zeichen, Kürzung endet auf drei Punkte (R11)."""
        text = str(value)
        if len(text) <= 200:
            return text
        return text[:197] + "..."

    def _term_anfrage_liste(
        self, entry: PolicyTool, terms_dir: str
    ) -> list[dict[str, Any]]:
        """Terme mit Begriff, Definition und Quelle für den Prüfer (R7)."""
        from . import terms as _terms

        vorrat = _terms.load_terms(terms_dir)
        liste: list[dict[str, Any]] = []
        for term_id, wert in entry.terms:
            term = vorrat.get(term_id)
            if term is None:
                continue
            liste.append(
                {
                    "id": term.id,
                    "begriff": term.begriff,
                    "definition": term.definition,
                    "quelle": term.quelle,
                    "term_sha256": wert,
                }
            )
        return liste

    def _sinn_pruefen(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        entry: PolicyTool,
        redacted: Mapping[str, Any],
    ) -> CallResult | None:
        """Befragt den Sinnprüfer (R7 bis R11); None heisst weiter, sonst die Abweisung."""
        if not entry.terms:
            return None
        if self._blockiert or self._pruefer is None:
            return self._denied(
                "sinn_unreachable", _TEXTS["sinn_unreachable"],
                session, server, tool, redacted,
            )
        terms_dir = getattr(self._config, "terms_dir", "./terms")

        def leser(begriff: str, schluessel: str) -> Any:
            if self._fakten is None:
                return None
            return self._fakten.wert(begriff, schluessel)

        anfrage: dict[str, Any] = {
            "subject": session.subject,
            "session": session.id,
            "server": server,
            "tool": tool,
            "args": dict(args),
            "terms": self._term_anfrage_liste(entry, terms_dir),
            "leser": leser,
        }
        timeout = float(getattr(self._config, "sinn_check_timeout_s", 2.0))
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            future = pool.submit(self._pruefer, anfrage)
            try:
                urteil = future.result(timeout=timeout)
            except concurrent.futures.TimeoutError:
                self._blockiert = True
                return self._denied(
                    "sinn_unreachable", _TEXTS["sinn_unreachable"],
                    session, server, tool, redacted,
                )
            except Exception as exc:  # noqa: BLE001 — jeder Prüferfehler weist ab (R10)
                return self._denied(
                    "sinn_unreachable",
                    f"{_TEXTS['sinn_unreachable']} ({exc})",
                    session, server, tool, redacted,
                )
        finally:
            pool.shutdown(wait=False)
        if not isinstance(urteil, Mapping) or "allowed" not in urteil:
            return self._denied(
                "sinn_unreachable", _TEXTS["sinn_unreachable"],
                session, server, tool, redacted,
            )
        if not bool(urteil.get("allowed")):
            detail = self._detail_text(urteil.get("grund", ""))
            return self._denied(
                "sinn_denied",
                f"{_TEXTS['sinn_denied']} Grund: {detail}",
                session, server, tool, redacted, detail=detail,
            )
        return None

    def _confirmation_state(self, server: str, tool: str) -> tuple[str, str]:
        """(Zustand, Grund): ok, unconfirmed, policy_stale oder term_stale (R8, R11, R13, R6)."""
        if tool in self._stale.get(server, {}):
            return "policy_stale", self._stale[server][tool]
        policy = self._policies[server]
        assert isinstance(policy, PolicyServer)
        entry = policy.tools[tool]
        definition = self._manifest.definition_of(server, tool)
        if definition is None:
            return "not_allowlisted", f"Das Werkzeug {tool} steht nicht im Manifest."
        if not entry.confirmed_sha256:
            return "unconfirmed", "Das Werkzeug ist nicht bestätigt."
        term_ground = self._term_state(entry)
        if term_ground:
            return "term_stale", term_ground
        expected = confirmation_hash(
            definition.definition_sha256,
            entry.scope,
            entry.tags,
            entry.approval,
            entry.cost,
            entry.rules,
            terms=[{"id": term_id, "term_sha256": wert} for term_id, wert in entry.terms],
        )
        if entry.confirmed_sha256 != expected:
            return "policy_stale", "Die Bestätigung passt nicht zu Definition und Regeln (R8)."
        return "ok", ""

    def _trifecta(self, session: SessionRecord) -> bool:
        scopes = set(session.scopes)
        tags: set[str] = set()
        for server_id, policy in self._policies.items():
            if not isinstance(policy, PolicyServer):
                continue
            for name, tool in policy.tools.items():
                if tool.scope not in scopes or tool.scope == "*":
                    continue
                state, _ground = self._confirmation_state(server_id, name)
                if state == "ok":
                    tags.update(tool.tags)
        return {"private", "untrusted", "external"} <= tags

    def _args_redacted(self, args: Mapping[str, Any]) -> dict[str, Any]:
        """Redaktion nach R45, danach Kürzung langer Einzelwerte (R45, R65)."""
        redacted: dict[str, Any] = redact_value(dict(args), self._extra_redact)
        result: dict[str, Any] = self._truncate_all(redacted)
        return result

    def _truncate_all(self, value: Any) -> Any:
        """Kürzt lange Zeichenketten rekursiv (R65); Redaktion ist geschehen."""
        if isinstance(value, Mapping):
            return {key: self._truncate_all(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._truncate_all(item) for item in value]
        if isinstance(value, str):
            return truncate_text(value, TRUNCATE_LIMIT)
        return value

    def _scope_ok(self, session: SessionRecord, tool: PolicyTool) -> bool:
        """Exakte Gleichheit; ein Sternchen im Sitzungsscope passt auf nichts (R12)."""
        return any(
            candidate == tool.scope for candidate in session.scopes if candidate != "*"
        )

    def _argument_ground(self, server: str, tool: str, args: Mapping[str, Any]) -> str:
        """Meldung für bad_arguments aus Schema, Regeln und Grösse, sonst Leer (R13, R16, R65, R7)."""
        if "terms" in args:
            return "Die Anfrage führt ein eigenes Feld terms; die Termliste kommt aus der Policy (R22)."
        ok, ground = self._check_arguments(server, tool, args)
        if not ok:
            return ground
        policy = self._policies.get(server)
        if isinstance(policy, PolicyServer):
            entry = policy.tools.get(tool)
            if entry is not None:
                rule_ground = self._check_rules(entry, dict(args))
                if rule_ground:
                    return rule_ground
        size = len(canonical_json(dict(args)).encode("utf-8"))
        if size > getattr(self._config, "arg_limit_bytes", 65536):
            return f"Die Argumente sind {size} Bytes gross und über der Grenze (R65)."
        return ""

    def _check_arguments(
        self, server: str, tool: str, args: Mapping[str, Any]
    ) -> tuple[bool, str]:
        """Argumentnamen, Typen und Werte nach dem Manifest-Schema (R13, R16)."""
        schema = self._manifest.schema_of(server, tool)
        if schema is None:
            return False, f"Das Werkzeug {tool} steht nicht im Manifest."
        properties = schema.get("properties")
        if not isinstance(properties, Mapping) or not properties:
            # Schema ohne Aufzählung unter properties gilt als feldfrei (R13, A1).
            return (not args), "Das Schema führt keine Felder auf."
        names = set(args)
        expected = set(properties)
        missing = sorted(expected - names)
        extra = sorted(names - expected)
        if missing:
            return False, f"Es fehlen Argumente: {', '.join(missing)}."
        if extra:
            return False, f"Es sind fremde Argumente dabei: {', '.join(extra)}."
        for name, value in args.items():
            ok, ground = _check_type_and_value(value, properties[name])
            if not ok:
                return False, f"Das Argument {name} ist unzulässig: {ground}"
        return True, ""

    def _check_rules(
        self, entry: PolicyTool, args: Mapping[str, Any]
    ) -> str:
        """Zusatzregeln aus der Policy nach R7; die Meldung des ersten Fehlers, sonst Leer."""
        for field_name, rule in entry.rules.items():
            if field_name not in args:
                return f"Die Regel zu {field_name} findet kein Argument."
            value = args[field_name]
            kind = rule.get("kind")
            expected = rule.get("value")
            if isinstance(expected, str) and kind == "path_within" and not path_within_ok(
                value, expected
            ):
                return f"Der Pfad {value} liegt nicht in {expected} (path_within)."
            if (
                isinstance(expected, list)
                and kind == "host_allow"
                and not host_allowed_ok(value, [str(item) for item in expected])
            ):
                return f"Die Adresse {value} passt nicht zu {expected} (host_allow)."
            if (
                isinstance(expected, list)
                and kind == "domain_allow"
                and not domain_allowed(value, [str(item) for item in expected])
            ):
                return f"Die Empfängerin {value} passt nicht zu {expected} (domain_allow)."
        return ""

    # ------------------------------------------------------------------
    # Aufruf
    # ------------------------------------------------------------------

    def call(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
    ) -> CallResult:
        """Durchläuft die feste Reihenfolge von R13/R49."""
        try:
            self._lade_policies_neu()
        except Exception as exc:  # noqa: BLE001 — Nachladen nur fail-closed (R11)
            redacted = self._args_redacted(dict(args))
            return self._denied(
                "policy_invalid",
                f"Die Policy liess sich nicht nachladen ({exc}).",
                session, server, tool, redacted,
            )
        try:
            return self._call(session, server, tool, args)
        except StoreBusy as exc:
            redacted = self._args_redacted(dict(args))
            return self._denied(
                "store_busy",
                f"Die Datenbank blieb gesperrt; Aufruf nicht gebucht ({exc}).",
                session, server, tool, redacted,
            )

    def _call(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
    ) -> CallResult:
        """Der eigentliche Kettendurchlauf."""
        redacted = self._args_redacted(dict(args))
        if session.id not in self._started:
            startzeile = {
                "subject": session.subject,
                "session": session.id,
                "server": "",
                "tool": "",
                "request_id": "",
                "args_redacted": {},
                "result": "",
                "decision": "session_start",
                "reason": f"trifecta: {'true' if self._trifecta(session) else 'false'}",
            }
            failure = self._executed_line(startzeile)
            if failure is not None:
                # R49: scheitert der Anker an der session_start-Zeile, bleibt
                # sie allein und der Aufruf endet mit audit_failed.
                return CallResult(
                    ok=False, code="audit_failed", text=_TEXTS["audit_failed"]
                )
            self._started.add(session.id)

        policy = self._policies.get(server)
        if isinstance(policy, PolicyError):
            return self._denied(
                "policy_invalid", policy.message, session, server, tool, redacted
            )
        if policy is None:
            return self._denied(
                "policy_missing",
                f"Für den Server {server} existiert keine Policy.",
                session, server, tool, redacted,
            )
        entry = policy.tools.get(tool)
        if entry is None:
            return self._denied(
                "not_allowlisted",
                f"Das Werkzeug {tool} ist für diese Policy nicht zugelassen.",
                session, server, tool, redacted,
            )
        state, ground = self._confirmation_state(server, tool)
        if state != "ok":
            return self._denied(state, ground, session, server, tool, redacted)

        now = time.time()
        if now >= session.expires_at:
            return self._denied(
                "session_expired",
                "Die Sitzung ist abgelaufen.",
                session, server, tool, redacted,
            )
        shadow = policy.mode == "shadow"

        # Der Schattenmodus endet hier in einem eigenen Weg (R18, R26): Die
        # nicht-ausgeführten Klassen lehnen ohne Buchung ab (Zeile denied),
        # jede Ausführung bucht Aufrufzähler und Ausgabe genau einmal.
        if shadow:
            sinn = self._sinn_pruefen(session, server, tool, args, entry, redacted)
            if sinn is not None:
                return sinn
            denial_code: str | None = None
            if not self._scope_ok(session, entry):
                denial_code = "missing_scope"
            elif entry.approval:
                denial_code = "approval_required"
            else:
                argument_ground = self._argument_ground(server, tool, args)
                if argument_ground:
                    return self._denied(
                        "bad_arguments", argument_ground, session, server, tool, redacted
                    )
            if not self._sessions.book_call(session.id, now):
                fresh = self._sessions.get_session(session.id)
                if fresh is not None and fresh.expires_at <= now:
                    return self._denied(
                        "session_expired", "Die Sitzung ist abgelaufen.",
                        session, server, tool, redacted,
                    )
                return self._denied(
                    "budget", "Die Aufrufgrenze der Sitzung ist erreicht.",
                    session, server, tool, redacted,
                )
            if not self._sessions.book_spend(session.id, entry.cost):
                return self._denied(
                    "budget",
                    "Die Ausgabengrenze der Sitzung ist erreicht.",
                    session, server, tool, redacted,
                )
            decision = "shadow_denied" if denial_code else "allowed"
            failure = self._executed_line(
                self._base_line(session, server, tool, redacted, "")
                | {"decision": decision, "reason": denial_code or "", "result": ""}
            )
            if failure is not None:
                if isinstance(failure, AnchorSendFailed):
                    self._close_with_audit_failed(session, server, tool, redacted)
                return CallResult(
                    ok=False, code="audit_failed", text=_TEXTS["audit_failed"]
                )
            return self._run_executor(
                session, server, tool, args, redacted, now, result_code=decision
            )

        # Enforce: fester Weg nach R13/R49.
        if not self._scope_ok(session, entry):
            return self._denied(
                "missing_scope",
                f"Der Aufruf braucht den Scope {entry.scope}, den die Sitzung nicht hält.",
                session, server, tool, redacted,
            )

        argument_ground = self._argument_ground(server, tool, args)
        if argument_ground:
            return self._denied(
                "bad_arguments", argument_ground, session, server, tool, redacted
            )

        sinn = self._sinn_pruefen(session, server, tool, args, entry, redacted)
        if sinn is not None:
            return sinn

        if not self._sessions.book_call(session.id, now):
            fresh = self._sessions.get_session(session.id)
            if fresh is not None and fresh.expires_at <= now:
                return self._denied(
                    "session_expired",
                    "Die Sitzung ist abgelaufen.",
                    session, server, tool, redacted,
                )
            return self._denied(
                "budget",
                "Die Aufrufgrenze der Sitzung ist erreicht.",
                session, server, tool, redacted,
            )

        spent = self._sessions.read_spent(session.id)
        if spent + entry.cost > session.spend_limit:
            return self._denied(
                "budget",
                "Die Ausgabengrenze der Sitzung würde überschritten (R49).",
                session, server, tool, redacted,
            )

        request_id = ""
        if entry.approval:
            outcome = self._run_approval(session, server, tool, args, redacted)
            if isinstance(outcome, CallResult):
                return outcome
            request_id = outcome
            # Nach dem Verbrauch bedingt buchen (R26, R49).
            if not self._sessions.book_spend(session.id, entry.cost):
                return self._denied(
                    "budget",
                    "Die Ausgabengrenze scheiterte nach dem Verbrauch (RIS15).",
                    session, server, tool, redacted, request_id,
                )
        elif entry.cost > 0 and not self._sessions.book_spend(session.id, entry.cost):
            return self._denied(
                "budget",
                "Die Ausgabengrenze der Sitzung ist erreicht.",
                session, server, tool, redacted,
            )

        return self._execute(
            session, server, tool, args, redacted, "allowed", "", now, request_id
        )

    # ------------------------------------------------------------------
    # Freigabe (R29, R31, R39)
    # ------------------------------------------------------------------

    def _run_approval(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        redacted: Mapping[str, Any],
    ) -> CallResult | str:
        """Liefert bei Ferscheid CallResult, sonst die request_id."""
        digest = digest_for(session.subject, server, tool, dict(args))
        reason = f"Server {server}, Werkzeug {tool}, Scope der Sitzung"
        aufruf: dict[str, Any] = {
            "subject": session.subject,
            "server": server,
            "tool": tool,
            "args": dict(args),
            "digest": digest,
            "request_reason": reason,
        }
        try:
            policy = self._policies.get(server)
            entry = policy.tools.get(tool) if isinstance(policy, PolicyServer) else None
            if entry is not None and entry.terms:
                aufruf["terms"] = self._term_anfrage_liste(
                    entry, getattr(self._config, "terms_dir", "./terms")
                )
            response = self._approvals.create_or_get(**aufruf)
        except ApprovalUnreachable as exc:
            return self._denied(
                "approval_unreachable",
                f"Der Freigabedienst ist nicht erreichbar ({exc}).",
                session, server, tool, redacted,
            )
        if response.digest != digest:
            return self._denied(
                "approval_unreachable",
                "Der Freigabedienst meldet einen fremden Digest (R13).",
                session, server, tool, redacted,
            )
        if response.state == "denied":
            return self._denied(
                "approval_denied",
                "Die Freigabeanfrage wurde abgelehnt.",
                session, server, tool, redacted, response.id,
            )
        if response.state == "granted":
            try:
                consumed = self._approvals.consume(response.id)
            except ApprovalUnreachable as exc:
                consumed = ""
                error_text = f"Der Freigabedienst ist nicht erreichbar ({exc})."
            else:
                error_text = ""
            if consumed != "granted":
                mapping = {
                    "pending": "approval_required",
                    "consumed": "approval_required",
                    "denied": "approval_denied",
                    "expired": "approval_expired",
                }
                code = mapping.get(consumed, "approval_unreachable")
                text = error_text or _APPROVAL_TEXTS.get(
                    code, "Der Verbrauch der Freigabe ist gescheitert."
                )
                # R49: scheitert der Verbrauch, folgt die Zeile consume_failed
                # und der Aufruf wird nicht ausgeführt (T46, R43). Scheitert
                # Protokoll oder Anker an der Zeile, bleibt sie allein und der
                # Aufruf endet mit audit_failed (R49).
                fehl = self._executed_line(
                    self._base_line(session, server, tool, redacted, response.id)
                    | {"decision": "consume_failed", "reason": code, "result": ""}
                )
                if fehl is not None:
                    return CallResult(
                        ok=False, code="audit_failed",
                        text=_TEXTS["audit_failed"], value=None,
                        request_id=response.id,
                    )
                return CallResult(
                    ok=False, code=code, text=text, value=None, request_id=response.id
                )
            return response.id
        return self._denied(
            "approval_required",
            "Der Aufruf braucht eine Freigabe; die Anfrage wurde angelegt.",
            session, server, tool, redacted, response.id,
        )

    # ------------------------------------------------------------------
    # Ausführung und tool_result (R49, R52, R66)
    # ------------------------------------------------------------------

    def _execute(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        redacted: Mapping[str, Any],
        decision: str,
        reason: str,
        now: float,
        request_id: str,
    ) -> CallResult:
        failure = self._executed_line(
            self._base_line(session, server, tool, redacted, request_id)
            | {"decision": decision, "reason": reason, "result": ""}
        )
        if failure is not None:
            if isinstance(failure, AnchorSendFailed):
                self._close_with_audit_failed(session, server, tool, redacted)
            return CallResult(
                ok=False, code="audit_failed", text=_TEXTS["audit_failed"]
            )
        return self._run_executor(session, server, tool, args, redacted, now)

    def _run_executor(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        redacted: Mapping[str, Any],
        now: float,
        result_code: str = "allowed",
    ) -> CallResult:
        timeout = float(getattr(self._config, "tool_timeout_s", 60.0))
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
        try:
            future = pool.submit(self._executor, server, tool, dict(args))
            try:
                value = future.result(timeout=timeout)
                result_text = "ok"
                error_code = ""
            except concurrent.futures.TimeoutError:
                value = None
                result_text = (
                    f"tool_error: Zeitüberschreitung nach {timeout} s (R66)."
                )
                error_code = "tool_error"
            except Exception as exc:  # noqa: BLE001 — jeder Werkzeugfehler ist tool_error (R52)
                value = None
                result_text = truncate_text(f"tool_error: {exc}", TRUNCATE_LIMIT)
                error_code = "tool_error"
        finally:
            pool.shutdown(wait=False)
        belege: list[dict[str, Any]] = []
        if not error_code:
            beleg_fehler, belege = self._belege_lesen(value, server, tool)
            if beleg_fehler:
                result_text = beleg_fehler
                error_code = "tool_error"
                belege = []
        # Die tool_result-Zeile schreibt der Kern selbst (R49, R63); ein
        # fehlgeschlagenes Schreiben ändert die Antwort nicht (R49).
        with suppress(LineWriteFailed, AnchorSendFailed):
            self._auditor.write(
                self._base_line(session, server, tool, redacted, "")
                | {"decision": "tool_result", "reason": "", "result": result_text}
            )
        self._belegzeile(session, server, tool, redacted, belege)
        if error_code:
            return CallResult(
                ok=False, code=error_code, text=result_text, value=None
            )
        return CallResult(
            ok=True, code=result_code, text="Der Aufruf lief.", value=value
        )

    def _belege_lesen(
        self, wert: Any, server: str, tool: str
    ) -> tuple[str, list[dict[str, Any]]]:
        """Liest die Belege aus der Ausführer-Rückgabe (R12); Fehlertext oder Leer und Liste."""
        if not (isinstance(wert, Mapping) and "belege" in wert):
            return "", []
        roh = wert.get("belege")
        if roh is None:
            return "", []
        if not isinstance(roh, (list, tuple)):
            return "tool_error: beleg ungueltig", []
        policy = self._policies.get(server)
        erlaubt: set[str] = set()
        if isinstance(policy, PolicyServer):
            eintrag = policy.tools.get(tool)
            if eintrag is not None:
                erlaubt = {term_id for term_id, _hash in eintrag.terms}
        felder = ("term_id", "wert", "einheit", "zeitraum", "quelle", "term_sha256")
        belege: list[dict[str, Any]] = []
        for beleg in roh:
            if not isinstance(beleg, Mapping):
                return "tool_error: beleg ungueltig", []
            if any(feld not in beleg for feld in felder):
                return "tool_error: beleg ungueltig", []
            if str(beleg["term_id"]) not in erlaubt:
                return "tool_error: beleg ungueltig", []
            belege.append({feld: beleg[feld] for feld in felder})
        return "", belege

    def _belegzeile(
        self,
        session: SessionRecord,
        server: str,
        tool: str,
        redacted: Mapping[str, Any],
        belege: list[dict[str, Any]],
    ) -> None:
        """Schreibt die Belegzeile nach `tool_result` (R13, R14); Fehlschlag bleibt Befund."""
        detail = canonical_json(belege)
        grenze = int(getattr(self._config, "sinn_evidence_max_bytes", 8192))
        if len(detail.encode("utf-8")) > grenze:
            detail = "[zu gross]"
        with suppress(LineWriteFailed, AnchorSendFailed):
            self._auditor.write(
                self._base_line(session, server, tool, redacted, "")
                | {
                    "decision": "evidence",
                    "reason": "",
                    "result": "",
                    "beleg_sha256": sha256_text(canonical_json(belege)),
                    "detail": detail,
                }
            )


_APPROVAL_TEXTS = {
    "approval_required": "Die Anfrage ist noch offen oder wurde verbraucht; der Aufruf braucht eine neue Freigabe.",
    "approval_denied": "Die Freigabeanfrage wurde abgelehnt.",
    "approval_expired": "Die Freigabe ist abgelaufen.",
}

_TEXTS = {
    "policy_missing": "Für den Server existiert keine Policy.",
    "policy_invalid": "Die Policy-Datei ist ungültig; jeder Aufruf wird abgewiesen.",
    "not_allowlisted": "Das Werkzeug steht nicht im Manifest und wird abgewiesen.",
    "unconfirmed": "Das Werkzeug ist nicht bestätigt.",
    "policy_stale": "Die Bestätigung ist veraltet oder unzulässig.",
    "missing_scope": "Der Scope fehlt in der Sitzung.",
    "session_expired": "Die Sitzung ist abgelaufen.",
    "bad_arguments": "Die Argumente entprechen nicht dem Schema oder den Regeln.",
    "budget": "Das Budget der Sitzung ist erschöpft.",
    "approval_required": "Der Aufruf braucht eine Freigabe.",
    "approval_denied": "Die Freigabeanfrage wurde abgelehnt.",
    "approval_expired": "Die Freigabe ist abgelaufen.",
    "approval_unreachable": "Der Freigabedienst ist nicht erreichbar oder antwortet falsch.",
    "audit_failed": "Das Protokoll oder der Anker ist gescheitert; der Aufruf wurde nicht ausgeführt.",
    "store_busy": "Die Datenbank blieb gesperrt; der Aufruf wurde nicht ausgeführt.",
    "tool_error": "Der Werkzeugaufruf ist fehlgeschlagen.",
    "term_stale": "Ein gebundener Term fehlt oder hat sich geändert; die Bestätigung gilt nicht mehr.",
    "sinn_denied": "Der Sinnprüfer hat den Aufruf abgewiesen.",
    "sinn_unreachable": "Der Sinnprüfer oder der Faktenleser ist nicht erreichbar oder hat das Zeitlimit überschritten.",
    "sinn_config": "Die Konfiguration der Sinnschicht ist unvollständig oder falsch.",
}

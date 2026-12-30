"""MCP-Proxy über stdio und Streamable HTTP (R50 bis R55, §8).

Der Proxy ist die einzige ausgelieferte Prozessform (R55, R58). Er führt selbst
keine Prüfung aus und schreibt keine Protokollzeile (T76, R63, R52): Er übergibt
dem Kern eine Ausführer-Funktion, der Kern ruft sie auf und schreibt allowed und
tool_result selbst (R49). Werkzeugfehler und Zeitlimit gehen als Ergebnis mit
`isError: true` und dem Text `tool_error: <Grund>` an den Client (R52, R66, T77).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .core import ToolGateError

PROXY_TRANSPORTS = ("stdio", "http")

HTTP_PORT_DEFAULT = 8700
BEARER_PREFIXES = ("bearer ",)


class ProxyConfigError(ToolGateError):
    """Startfehler des Proxys; die CLI endet mit Exitcode 2 und deutscher Meldung (R58)."""

    def __init__(self, message: str) -> None:
        super().__init__("config", message)


@dataclass(frozen=True)
class ProxyToolEntry:
    """Ein Werkzeug der Werkzeugtabelle, wie `tools/list` es ausliefert (R51, R53)."""

    external_name: str
    description: str
    input_schema: Mapping[str, Any]
    annotations: Mapping[str, Any]


def build_name_table(pairs: Iterable[tuple[str, str]]) -> Mapping[str, tuple[str, str]]:
    """Werkzeugtabelle aus Paaren (server, tool): Name nach aussen ist `server__tool` (R53)."""
    raise NotImplementedError("R53: die Werkzeugtabelle folgt im GREEN-Schritt.")


def wire_result(result: Any) -> Any:
    """Drachtform je Ergebnis: isError mit `Code: Grund`, erlaubt das Innere (R52, T38, T77)."""
    raise NotImplementedError("R52: die Drahtform folgt im GREEN-Schritt.")


def to_mcp_tool(entry: Any) -> Any:
    """Ein Tabelleneintrag als MCP-Werkzeug für `tools/list` (R51)."""
    raise NotImplementedError("R51: die Werkzeugform folgt im GREEN-Schritt.")


def call_upstream(
    entry: Any,
    tool: str,
    args: Mapping[str, Any],
    *,
    opener: Callable[[Any, str, Mapping[str, Any]], Any] | None = None,
) -> Any:
    """Ruft den echten Werkzeugserver auf; ein isError des Servers wird ein Werkzeugfehler (R52)."""
    raise NotImplementedError("R52: der echte Aufruf folgt im GREEN-Schritt.")


def check_upstream_manifest(entries: Sequence[Any], manifest: Any, listener: Any = None) -> None:
    """Vergleicht beim Start je Server tools/list mit dem Manifest (R64, T48)."""
    raise NotImplementedError("R64: der Startvergleich folgt im GREEN-Schritt.")


def session_guard(app: Any, resolver: Callable[[str], Any]) -> Any:
    """ASGI-Wächter: löst das Bearer-Token zur Sitzung; sonst HTTP 401 vor jedem Aufruf (R22, R50)."""
    raise NotImplementedError("R22: der Wächter folgt im GREEN-Schritt.")


def build_mcp_server(service: Any) -> Any:
    """Das MCP-Serveur-Objekt mit den beiden Händlern (R51, R52)."""
    raise NotImplementedError("R50: die MCP-Händler folgen im GREEN-Schritt.")


class ProxyService:
    """Der Proxy: Werkzeugtabelle, Sitzungsauflösung, Kern mit Ausführer (R50 bis R54)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._stub_args = (args, kwargs)

    def resolve_session(self, token: str) -> Any | None:
        """Löst das Token in konstanter Zeit zum Sitzungsdatensatz; ohne Token None (R22)."""
        raise NotImplementedError("R22: die Auflösung folgt im GREEN-Schritt.")

    def list_for_session(self, session: Any) -> list[ProxyToolEntry]:
        """tools/list: nur bestätigte, aktuelle Werkzeuge mit passendem Scope (R51, T37)."""
        raise NotImplementedError("R51: die Auflistung folgt im GREEN-Schritt.")

    def call_tool(self, session: Any, external_name: str, args: Mapping[str, Any]) -> Any:
        """tools/call: über die Werkzeugtabelle in den Kern; fremde Namen laufen nicht (R52, R54, T68)."""
        raise NotImplementedError("R52: der Aufruf folgt im GREEN-Schritt.")

    def executor(self, server: str, tool: str, args: Mapping[str, Any]) -> Any:
        """Ausführer, den der Kern aufruft; der Kern schreibt die Zeilen selbst (R49, R63, T76)."""
        raise NotImplementedError("R63: der Ausführer folgt im GREEN-Schritt.")

    def session_of(self, ctx: Any) -> Any | None:
        """Sitzung der Anfrage: stdio hat die Festsitzung, HTTP die aus dem Wächter (R50)."""
        raise NotImplementedError("R50: die Sitzungslesung folgt im GREEN-Schritt.")


def build_service(
    config: Any,
    manifest: Any,
    policies: Mapping[str, Any],
    entries: Sequence[Any],
    *,
    sessions: Any,
    auditor: Any = None,
    approvals: Any = None,
    executor: Any = None,
    opener: Any = None,
    stdio_session: Any = None,
    table: Mapping[str, tuple[str, str]] | None = None,
) -> ProxyService:
    """Baut den Proxy-Dienst ohne Startprüfungen; die Prüfungen liegen bei `prepare` (R58, R64)."""
    raise NotImplementedError("R53: der Dienstbau folgt im GREEN-Schritt.")


def prepare(config: Any, transport: str) -> ProxyService:
    """Startkette: Konfiguration, Dateien, Werkzeugtabelle, Token, Manifestvergleich (R58, R64, T48)."""
    raise NotImplementedError("R58: die Startkette folgt im GREEN-Schritt.")


def run_proxy(config: Any, transport: str = "http") -> None:
    """Startet den Proxy als Prozessform; Startfehler enden mit Exitcode 2 in der CLI (R50, R58)."""
    raise NotImplementedError("R50: der Start folgt im GREEN-Schritt.")

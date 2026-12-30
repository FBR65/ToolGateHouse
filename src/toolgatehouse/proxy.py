"""MCP-Proxy über stdio und Streamable HTTP (R50 bis R55, §8).

Der Proxy ist die einzige ausgelieferte Prozessform (R55, R58). Er führt selbst

keine Prüfung aus und schreibt keine Protokollzeile (T76, R63, R52): Er übergibt
dem Kern eine Ausführer-Funktion, der Kern ruft sie auf und schreibt allowed und
tool_result selbst (R49). Werkzeugfehler und Zeitlimit gehen als Ergebnis mit
`isError: true` und dem Text `tool_error: <Grund>` an den Client (R52, R66, T77).

Die Startkette in `prepare` endet mit Exitcode 2 in der CLI (R58): fehlendes,
doppeltes oder http-Ankerziel ausserhalb Loopback, leeres `TGH_APPROVAL_TOKEN`,
fehlerhafte Policy-Dateien, unbekanntes stdio-Token und ein Manifestvergleich
gegen die echten Werkzeugserver (R64). Die Werkzeugtabelle baut beim Start aus
Manifest und Serverliste (R53); Namen ausserhalb der Tabelle laufen nicht weiter
(R54, T68).
"""

from __future__ import annotations

import asyncio
import hmac
import importlib
import json
from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from typing import Any, NoReturn

from .core import (
    Manifest,
    PolicyLader,
    PolicyServer,
    PolicyTool,
    SessionRecord,
    ToolGateError,
    canonical_json,
    confirmation_hash,
    sha256_text,
    term_ground,
    validate_start_config,
)
from .store import Store


def lade_pruefer(spec: str) -> Any:
    """Lädt den Sinnprüfer aus ``modul:funktion`` (R28); leer heisst None.

    Ein fehlendes oder falsches Format wirft ``ToolGateError`` mit Code
    ``sinn_config``; der Proxy endet damit beim Start mit Exitcode 2.
    """
    wert = (spec or "").strip()
    if not wert:
        return None
    if ":" not in wert:
        raise ToolGateError(
            "sinn_config", f"SINN_PRUEFER hat nicht die Form modul:funktion ({wert!r})."
        )
    modul_name, _, funktion_name = wert.partition(":")
    if not modul_name or not funktion_name:
        raise ToolGateError(
            "sinn_config", f"SINN_PRUEFER hat nicht die Form modul:funktion ({wert!r})."
        )
    try:
        module = importlib.import_module(modul_name)
    except ImportError as exc:
        raise ToolGateError(
            "sinn_config", f"Das Modul des Sinnprüfers {modul_name} ist nicht ladbar ({exc})."
        ) from exc
    funktion = getattr(module, funktion_name, None)
    if funktion is None or not callable(funktion):
        raise ToolGateError(
            "sinn_config",
            f"Die Funktion {funktion_name} im Modul {modul_name} fehlt oder ist nicht aufrufbar.",
        )
    return funktion


def baue_fakten(config: Any) -> Any:
    """Baut den Faktenleser aus SINN_FACTS_URL, SINN_FACTS_TOKEN, SINN_FACTS_TIMEOUT_S (R16).

    Der Baustein liegt in ``ontologygate.fakten``; fehlt das Paket, bleibt der Leser
    leer und jeder Prüfer, der ihn braucht, endet mit ``sinn_unreachable``.
    """
    url = str(getattr(config, "sinn_facts_url", "") or "").strip()
    if not url:
        return None
    try:
        from ontologygate.fakten import FaktenClient  # type: ignore[import-not-found,unused-ignore]
    except ImportError:  # pragma: no cover - Installation ohne Sinnschicht
        return None
    return FaktenClient(
        base_url=url,
        token=str(getattr(config, "sinn_facts_token", "") or ""),
        timeout_s=float(getattr(config, "sinn_facts_timeout_s", 2.0)),
    )

PROXY_TRANSPORTS = ("stdio", "http")

BEARER_SCHEME = "bearer "
SESSION_SCOPE_KEY = "tgh_session"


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


# ---------------------------------------------------------------------------
# Werkzeugtabelle (R53) und Sitzungsauflösung (R22)
# ---------------------------------------------------------------------------


def build_name_table(pairs: Iterable[tuple[str, str]]) -> Mapping[str, tuple[str, str]]:
    """Werkzeugtabelle aus Paaren (server, tool): Name nach aussen ist `server__tool`.

    Ein doppelt vergebener Name verweigert den Start (R53, T39). Serverkennungen
    enthalten nach R1 nie `__`, so dass der Name je Paar eindeutig bleibt.
    """
    table: dict[str, tuple[str, str]] = {}
    for server, tool in pairs:
        name = f"{server}__{tool}"
        if name in table:
            raise ProxyConfigError(
                f"Der Name {name} ist doppelt vergeben; der Start ist verweigert (R53)."
            )
        table[name] = (server, tool)
    return table


def resolve_session_from_store(store: Any, token: str) -> SessionRecord | None:
    """Löst das Token in konstanter Zeit zum sha256 in der Ablage; ohne Token None (R22)."""
    if not token or not token.strip():
        return None
    digest = sha256_text(token.strip())
    record: SessionRecord | None = store.get_session_by_token_sha(digest)
    if record is None:
        return None
    if hmac.compare_digest(record.token_sha256, digest):
        return record
    return None


# ---------------------------------------------------------------------------
# Drahtform an den Client (R52, R66, T77, T38)
# ---------------------------------------------------------------------------


def wire_result(result: Any) -> Any:
    """Drachtform je Ergebnis: Abweisung als isError mit `Code: Grund`, erlaubt
    das Innere des Ausführers; Werkzeugfehler behalten das `tool_error:`-Vorwort."""
    from mcp.types import CallToolResult, TextContent

    if result.ok:
        value = result.value
        if isinstance(value, CallToolResult):
            return value
        text = value if isinstance(value, str) else canonical_json(value)
        return CallToolResult(content=[TextContent(type="text", text=str(text))])
    text = str(result.text)
    if result.code == "tool_error":
        if not text.startswith("tool_error: "):
            text = f"tool_error: {text}"
    else:
        text = f"{result.code}: {text}"
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


def to_mcp_tool(entry: ProxyToolEntry) -> Any:
    """Ein Tabelleneintrag als MCP-Werkzeug für `tools/list` (R51)."""
    from mcp.types import Tool, ToolAnnotations

    annotations = None
    if entry.annotations:
        annotations = ToolAnnotations.model_validate(dict(entry.annotations))
    return Tool(
        name=entry.external_name,
        description=entry.description,
        input_schema=dict(entry.input_schema),
        annotations=annotations,
    )


# ---------------------------------------------------------------------------
# Ausführung gegen die echten Werkzeugserver (R52, R63)
# ---------------------------------------------------------------------------


def call_upstream(
    entry: Any,
    tool: str,
    args: Mapping[str, Any],
    *,
    opener: Callable[[Any, str, Mapping[str, Any]], Any] | None = None,
) -> Any:
    """Ruft den Werkzeugserver auf; ein isError des Kindaufrufs wird ein Werkzeugfehler.

    Ein fehlender Eintrag (Server ausserhalb der Werkzeugtabelle) endet als
    Werkzeugfehler, ohne dass irgendwo angerufen wird (R54, T68).
    """
    if entry is None:
        raise ToolGateError(
            "tool_error",
            "Der Server steht nicht in der Werkzeugtabelle des Proxys; er wird nicht"
            " angesprochen (R54).",
        )
    runner: Callable[[Any, str, Mapping[str, Any]], Any] = (
        opener if opener is not None else open_mcp_call
    )
    child = runner(entry, tool, dict(args))
    if getattr(child, "is_error", False):
        raise ToolGateError(
            "tool_error", f"Das Werkzeug meldet einen Fehler: {_child_text(child)}"
        )
    return child


def _child_text(child: Any) -> str:
    """Textlauferzeugung aus dem Kindergebnis (Inhaltsblöcke als Text)."""
    parts: list[str] = []
    for block in list(getattr(child, "content", None) or []):
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    return " ".join(parts) if parts else "ohne Text"


def open_mcp_call(entry: Any, tool: str, args: Mapping[str, Any]) -> Any:
    """Öffnet je Aufruf eine MCP-Sitzung zum Server und ruft das Werkzeug (SP1-Form)."""

    async def _run() -> Any:
        from mcp import ClientSession

        if getattr(entry, "transport", "") == "stdio":
            from mcp.client.stdio import StdioServerParameters, stdio_client

            params = StdioServerParameters(
                command=str(entry.command), args=[str(arg) for arg in getattr(entry, "args", ())]
            )
            async with (
                stdio_client(params) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                return await session.call_tool(tool, dict(args))
        from mcp.client.streamable_http import streamable_http_client

        async with streamable_http_client(str(entry.url)) as streams:
            read, write = streams
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await session.call_tool(tool, dict(args))

    return asyncio.run(_run())


# ---------------------------------------------------------------------------
# Manifestvergleich beim Start (R64, T48)
# ---------------------------------------------------------------------------


def check_upstream_manifest(
    entries: Sequence[Any], manifest: Manifest, listener: Any = None
) -> None:
    """Vergleicht beim Start je Server `tools/list` mit dem Manifest (R64).

    Weicht ein Werkzeug ab oder fehlt es im Manifest, verweigert der Proxy den
    Start und nennt Server und Werkzeug.
    """
    from . import discover as discover_mod

    source: Callable[[Any], Any] = listener if listener is not None else discover_mod.mcp_listener()
    for entry in entries:
        try:
            with source(entry) as listing:
                raw_tools = list(listing)
        except Exception as exc:
            raise ProxyConfigError(
                f"Der Server {entry.id} liess sich beim Start nicht erreichen;"
                " der Start ist verweigert (R64)"
                f" ({type(exc).__name__}: {exc})."
            ) from exc
        for item in raw_tools:
            spec = discover_mod.tool_spec_of(item)
            definition = manifest.definition_of(entry.id, spec.name)
            if definition is None:
                raise ProxyConfigError(
                    f"Das Werkzeug {spec.name} auf Server {entry.id} fehlt im Manifest;"
                    " der Start ist verweigert (R64)."
                )
            expected = discover_mod.definition_sha256(
                entry.id, spec.name, spec.description, spec.input_schema, spec.annotations
            )
            if definition.definition_sha256 != expected:
                raise ProxyConfigError(
                    f"Das Werkzeug {spec.name} auf Server {entry.id} weicht vom Manifest"
                    " ab; der Start ist verweigert (R64)."
                )


# ---------------------------------------------------------------------------
# ASGI-Wächter für das HTTP-Betriebsfeld (R22, R50, T40)
# ---------------------------------------------------------------------------


def _bearer_token(scope: Any) -> str:
    """Extrahiert das Bearer-Token aus dem ASGI-Scope; fehlender Kopf ergibt Leer."""
    headers: Iterable[tuple[Any, Any]] = scope.get("headers") or ()
    for key, value in headers:
        if key.lower() == b"authorization":
            raw: str = value.decode("latin-1").strip()
            if raw.lower().startswith(BEARER_SCHEME):
                return raw[len(BEARER_SCHEME) :].strip()
            return ""
    return ""


class SessionTokenGuard:
    """ASGI-Wächter: löst das Bearer-Token zur Sitzung; sonst HTTP 401 vor allem Weiteren."""

    def __init__(self, app: Any, resolver: Callable[[str], SessionRecord | None]) -> None:
        self._app = app
        self._resolver = resolver

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[..., Any],
        send: Callable[..., Any],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return
        record = self._resolver(_bearer_token(scope))
        if record is None:
            await self._send_unauthorized(send)
            return
        scope[SESSION_SCOPE_KEY] = record
        await self._app(scope, receive, send)

    async def _send_unauthorized(self, send: Callable[..., Any]) -> None:
        body = json.dumps(
            {"error": "Das Sitzungstoken fehlt oder ist unbekannt."}, ensure_ascii=False
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("latin-1")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def session_guard(app: Any, resolver: Callable[[str], SessionRecord | None]) -> SessionTokenGuard:
    """Erzeugt den Wächter für die HTTP-Seite des Proxys."""
    return SessionTokenGuard(app=app, resolver=resolver)


# ---------------------------------------------------------------------------
# Der Proxy-Dienst: Werkzeugtabelle, Kern mit Ausführer (R50 bis R54)
# ---------------------------------------------------------------------------


class ProxyService:
    """Der Proxy: Werkzeugtabelle, Sitzungsauflösung, Kern mit übergebenem Ausführer."""

    def __init__(
        self,
        config: Any,
        manifest: Manifest,
        policies: Mapping[str, PolicyServer | Any],
        entries: Mapping[str, Any],
        *,
        table: Mapping[str, tuple[str, str]],
        sessions: Any,
        auditor: Any,
        approvals: Any,
        executor: Any = None,
        opener: Any = None,
        stdio_session: SessionRecord | None = None,
        nachlader: PolicyLader | None = None,
    ) -> None:
        self._config = config
        self._manifest = manifest
        self._policies = dict(policies)
        self._nachlader = nachlader
        self._entries = dict(entries)
        self._table = dict(table)
        self._store = sessions
        self._opener = opener
        self._stdio_session = stdio_session
        if auditor is None:
            from . import audit as audit_mod

            auditor = audit_mod.AuditChain(
                config.audit_path,
                anchor_path=config.anchor_path,
                anchor_url=config.anchor_url,
                timeout_s=config.anchor_timeout_s,
            )
        if approvals is None:
            from .approval_client import ApprovalHttpClient

            approvals = ApprovalHttpClient(
                base_url=config.approval_url,
                token=config.approval_token,
                timeout_s=config.approval_timeout_s,
            )
        # R63: der Kern bekommt die Schreibstelle, den Freigabe-Client, die Ablage
        # und den Ausführer übergeben; der Kern schreibt allowed/tool_result selbst.
        executor_callable = executor if executor is not None else self.executor
        self._gateway = self._build_gateway(
            config,
            manifest,
            self._policies,
            sessions,
            auditor,
            approvals,
            executor_callable,
            nachlader,
        )

    @staticmethod
    def _build_gateway(
        config: Any,
        manifest: Manifest,
        policies: Mapping[str, PolicyServer | Any],
        sessions: Any,
        auditor: Any,
        approvals: Any,
        executor: Any,
        nachlader: PolicyLader | None,
    ) -> Any:
        from .core import Gateway

        return Gateway(
            config=config,
            manifest=manifest,
            policies=dict(policies),
            auditor=auditor,
            approvals=approvals,
            sessions=sessions,
            executor=executor,
            nachlader=nachlader,
            pruefer=lade_pruefer(getattr(config, "sinn_pruefer", "")),
            fakten=baue_fakten(config),
        )

    @property
    def config(self) -> Any:
        return self._config

    def resolve_session(self, token: str) -> SessionRecord | None:
        """R22: das Token ist in konstanter Zeit gegen den sha256 getrennt geprüft."""
        return resolve_session_from_store(self._store, token)

    def session_of(self, ctx: Any) -> SessionRecord | None:
        """Sitzung der Anfrage: stdio trägt die Festsitzung, HTTP den Wächter-Scope."""
        if self._stdio_session is not None:
            return self._stdio_session
        request = getattr(ctx, "request", None)
        scope = getattr(request, "scope", None)
        if not isinstance(scope, dict):
            return None
        record = scope.get(SESSION_SCOPE_KEY)
        return record if isinstance(record, SessionRecord) else None

    def list_for_session(self, session: SessionRecord) -> list[ProxyToolEntry]:
        """tools/list: nur bestätigte, aktuelle Werkzeuge mit passendem Scope (R51, T37).

        Der Zustand kommt aus dem Kern: mit Nachlader gilt der frisch
        nachgeladene Stand (R11, T79), sonst der Anfangszustand.
        """
        self._nachgeladen()
        policies = self._gateway.policies
        scopes = {scope for scope in session.scopes if scope != "*"}
        out: list[ProxyToolEntry] = []
        for external_name, (server, tool) in sorted(self._table.items()):
            policy = policies.get(server)
            if not isinstance(policy, PolicyServer):
                continue
            entry = policy.tools.get(tool)
            if entry is None or entry.scope not in scopes:
                continue
            definition = self._manifest.definition_of(server, tool)
            if definition is None or not self._confirmed(definition, entry):
                continue
            out.append(
                ProxyToolEntry(
                    external_name=external_name,
                    description=definition.description,
                    input_schema=dict(definition.input_schema),
                    annotations=dict(definition.annotations),
                )
            )
        return out

    def _confirmed(self, definition: Any, entry: PolicyTool) -> bool:
        """R8: die Bestätigung passt zu Definition und Regeln; leer bleibt unbestätigt."""
        if not entry.confirmed_sha256:
            return False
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
            return False
        return not term_ground(entry, getattr(self._config, "terms_dir", "./terms"))

    def _nachgeladen(self) -> None:
        """R11, T79: vor Werkzeuglisten nachfragen; der Kern fragt vor Aufrufen.

        Die Änderung landet im Kern, so dass Auflistung und Aufruf denselben
        Stand des Nachladens sehen; zwei Verbraucher teilen die Schelle."""
        if self._nachlader is None:
            return
        frisch = self._nachlader()
        if frisch is not None:
            self._gateway.lade_policies_neu(frisch)

    def call_tool(
        self, session: SessionRecord, external_name: str, args: Mapping[str, Any]
    ) -> Any:
        """tools/call über die Werkzeugtabelle in den Kern; fremde Namen laufen nicht (R54, T68)."""
        target = self._table.get(str(external_name))
        if target is None:
            return self._not_forwarded(external_name)
        server, tool = target
        return self._gateway.call(session, server, tool, dict(args))

    def _not_forwarded(self, external_name: str) -> Any:
        from .core import CallResult

        return CallResult(
            ok=False,
            code="not_allowlisted",
            text=(
                f"Das Werkzeug {external_name} steht nicht in der Werkzeugtabelle des"
                " Proxys; es wird nicht weitergeleitet (R54)."
            ),
        )

    def executor(self, server: str, tool: str, args: Mapping[str, Any]) -> Any:
        """Ausführer, den der Kern aufruft; die Zeilen schreibt allein der Kern (R63, T76)."""
        entry = self._entries.get(server)
        if entry is None:
            raise ToolGateError(
                "tool_error",
                f"Der Server {server} steht nicht in der Werkzeugtabelle des Proxys;"
                " er wird nicht angesprochen (R54).",
            )
        return call_upstream(entry, tool, dict(args), opener=self._opener)


def build_service(
    config: Any,
    manifest: Manifest,
    policies: Mapping[str, PolicyServer | Any],
    entries: Sequence[Any],
    *,
    sessions: Any = None,
    auditor: Any = None,
    approvals: Any = None,
    executor: Any = None,
    opener: Any = None,
    stdio_session: SessionRecord | None = None,
    table: Mapping[str, tuple[str, str]] | None = None,
    nachlader: PolicyLader | None = None,
) -> ProxyService:
    """Baut den Proxy-Dienst ohne Startprüfungen; die Prüfungen liegen bei `prepare`.

    Die Tabelle leitet sich ohne Angabe aus Manifest und Serverliste ab (R53);
    `prepare` übergibt die Tabelle aus der rohen Manifestdatei, so dass ein
    doppelt vergebener Name auffällt.
    """
    pairs: list[tuple[str, str]] = []
    if table is None:
        for entry in entries:
            for tool_name in sorted(manifest.servers.get(entry.id, {})):
                pairs.append((entry.id, tool_name))
        table = build_name_table(pairs)
    if sessions is None:
        sessions = Store(config.db_path)
    sessions.ensure_schema()
    if executor is None:
        executor = None  # der Dienstaufbau verdrahtet den Ausführer über self.executor
    return ProxyService(
        config=config,
        manifest=manifest,
        policies=dict(policies),
        entries={entry.id: entry for entry in entries},
        table=table,
        sessions=sessions,
        auditor=auditor,
        approvals=approvals,
        executor=executor,
        opener=opener,
        stdio_session=stdio_session,
        nachlader=nachlader,
    )


# ---------------------------------------------------------------------------
# Händler für das MCP-SDK (R51, R52)
# ---------------------------------------------------------------------------


def build_mcp_server(service: ProxyService) -> Any:
    """Das MCP-Serveur-Objekt mit den Händlern für tools/list und tools/call."""

    def _missing() -> NoReturn:
        raise ProxyConfigError(
            "Die Sitzung fehlt in der Anfrage; der HTTP-Wächter hätte sie setzen"
            " sollen (R22)."
        )

    async def _list_tools(ctx: Any, params: Any) -> Any:
        """R51: tools/list führt nur Werkzeuge der geprüften und gescopeten Tabelle."""
        from mcp.types import ListToolsResult

        session = service.session_of(ctx)
        if session is None:
            _missing()
        tools = [to_mcp_tool(entry) for entry in service.list_for_session(session)]
        return ListToolsResult(tools=tools)

    async def _call_tool(ctx: Any, params: Any) -> Any:
        """R52, R54: Werkzeugaufruf über den Kern; fremde Namen laufen als fester Fehler."""
        session = service.session_of(ctx)
        if session is None:
            _missing()
        args: Mapping[str, Any] = dict(getattr(params, "arguments", None) or {})
        return wire_result(service.call_tool(session, str(params.name), args))

    from mcp.server.lowlevel.server import Server

    return Server(
        "toolgatehouse",
        version=_version(),
        on_list_tools=_list_tools,
        on_call_tool=_call_tool,
    )


def _version() -> str:
    from importlib.metadata import PackageNotFoundError

    try:
        return importlib_metadata.version("toolgatehouse")
    except PackageNotFoundError:  # Aufruf aus dem Quellbestand ohne Installation
        return "0.1.0"


# ---------------------------------------------------------------------------
# Startkette und Prozessformen (R58, R64, R50)
# ---------------------------------------------------------------------------


def _strict_policies(policy_dir: str, server_ids: Sequence[str]) -> dict[str, PolicyServer]:
    """Liest je Server die Policy streng; eine ungültige Datei bricht ab (T6, T66).

    Eine fehlende Datei fehlt schlicht: der Aufruf endet später mit
    `policy_missing` (R13), die Listung hat die Werkzeuge nicht (R51).
    """
    from . import policy as policy_mod

    out: dict[str, PolicyServer] = {}
    for server_id in server_ids:
        path = policy_mod.policy_path(policy_dir, server_id)
        if not path.exists():
            continue
        out[server_id] = policy_mod.load_policy(policy_dir, server_id)
    return out


def _raw_pairs(manifest_path: str, entries: Sequence[Any]) -> list[tuple[str, str]]:
    """Paare (server, tool) aus der rohen Manifestdatei, nur für genannte Server (R54)."""
    listed = {entry.id for entry in entries}
    with open(manifest_path, "r", encoding="utf-8") as handle:
        doc = json.load(handle)
    pairs: list[tuple[str, str]] = []
    if not isinstance(doc, dict):
        return pairs
    for raw_server in doc.get("servers", []) or []:
        if not isinstance(raw_server, dict):
            continue
        server_id = str(raw_server.get("id", ""))
        if server_id not in listed:
            continue
        for raw_tool in raw_server.get("tools", []) or []:
            if isinstance(raw_tool, dict) and "name" in raw_tool:
                pairs.append((server_id, str(raw_tool["name"])))
    return pairs


def prepare(config: Any, transport: str, *, listener: Any = None) -> ProxyService:
    """Startkette: Konfiguration, Dateien, Tabelle, Token, Manifestvergleich (R58, R64)."""
    from . import discover as discover_mod

    if transport not in PROXY_TRANSPORTS:
        raise ProxyConfigError(
            f"Der Transport {transport} ist unbekannt; erlaubt sind stdio und http."
        )
    validate_start_config(config)  # R58: Ankerziel, TGH_APPROVAL_TOKEN, R61-Adressen
    entries = discover_mod.load_server_entries(config.servers_file)
    manifest = Manifest.from_file(config.manifest_path)
    policies = _strict_policies(config.policy_dir, [entry.id for entry in entries])
    store = Store(config.db_path)
    store.ensure_schema()
    stdio_session: SessionRecord | None = None
    if transport == "stdio":
        stdio_session = _stdio_session(config, store)
    table = build_name_table(_raw_pairs(config.manifest_path, entries))
    check_upstream_manifest(entries, manifest, listener)
    from . import policy as policy_mod

    return build_service(
        config,
        manifest,
        policies,
        entries,
        sessions=store,
        stdio_session=stdio_session,
        table=table,
        # R11, T79: die Prozessform des Gateways lädt die Policy bei Änderung
        # der Datei neu; ungültige Dateien machen jeden Aufruf policy_invalid.
        nachlader=policy_mod.policy_waechter(
            config.policy_dir, [entry.id for entry in entries]
        ),
    )


def _stdio_session(config: Any, store: Store) -> SessionRecord:
    """R50: das fehlende oder unbekannte Token verweigert den stdio-Start."""
    token = (config.session_token or "").strip()
    if not token:
        raise ProxyConfigError(
            "Das Sitzungstoken fehlt (TGH_SESSION_TOKEN); der stdio-Proxy startet"
            " nicht (R50)."
        )
    record = resolve_session_from_store(store, token)
    if record is None:
        raise ProxyConfigError(
            "Das Sitzungstoken aus TGH_SESSION_TOKEN gehört zu keiner Sitzung; der"
            " stdio-Proxy startet nicht (R50)."
        )
    return record


def run_stdio(service: ProxyService) -> None:
    """Startet den Proxy als MCP-Serveur über stdio (R50)."""

    async def _main() -> None:
        from mcp.server.stdio import stdio_server

        server = build_mcp_server(service)
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    asyncio.run(_main())


def http_asgi_app(service: ProxyService) -> SessionTokenGuard:
    """Streamable-HTTP-App unter /mcp mit Wächter (R22, R50)."""
    server = build_mcp_server(service)
    base = server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        host=str(getattr(service.config, "proxy_host", "127.0.0.1")),
    )
    return session_guard(base, service.resolve_session)


def run_http(service: ProxyService) -> None:
    """Startet den Proxy als Streamable-HTTP-Dienst unter /mcp (R50)."""
    import uvicorn

    config = service.config
    uvicorn.run(http_asgi_app(service), host=config.proxy_host, port=int(config.proxy_port))


def run_proxy(config: Any, transport: str = "http") -> None:
    """Startet den Proxy als Prozessform; Startfehler enden mit Exitcode 2 in der CLI."""
    service = prepare(config, transport)
    if transport == "stdio":
        run_stdio(service)
    else:
        run_http(service)

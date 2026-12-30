"""Ergänzende Anschlusstests der ST4: Startkette über prepare (mit gefälschtem
Nachlass), Wächterkanten, Verweisverhalten der Listung und die Standard-
verdrahtung des Ausführers (R63)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import support
import support_proxy
from support import read_config

SERVER_A = support_proxy.SERVER_A
SERVER_B = support_proxy.SERVER_B
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
]


def _tree(tmp_path: Path, *, with_b: bool = False) -> dict[str, Any]:
    servers_entries = list(HTTP_ENTRIES)
    server_tools: dict = {SERVER_A: {"t1": ("Lese eins", SCHEMA)}}
    if with_b:
        servers_entries = servers_entries + [
            {"id": SERVER_B, "transport": "http", "url": "http://127.0.0.1:9102/mcp"}
        ]
        server_tools[SERVER_B] = {"t1": ("Lese eins", SCHEMA)}
    return support_proxy.write_tree(
        tmp_path,
        servers_entries=servers_entries,
        tools=server_tools,
        policies_builder=lambda md: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md)]
        },
    )


def _service(tmp_path: Path, *, opener: Callable[[Any, str, dict], Any] | None = None):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA)}},
        policies_builder=lambda md: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md)]
        },
    )
    service, store, record, token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A,),
        session_scopes=("srv-a:t1",),
        opener=opener,
    )
    return service, store, record, token


class MatchingListing:
    """Fälschung des Nachlasses, die exakt die Manifestdefinitionen ausliefert."""

    def __init__(self, manifest_dict: dict[str, Any]) -> None:
        self._manifest = manifest_dict

    @contextlib.contextmanager
    def listen(self, entry: Any):
        for server in self._manifest["servers"]:
            if str(server.get("id")) == str(entry.id):
                tools = []
                for tool in server["tools"]:
                    raw = dict(tool)
                    raw.pop("definition_sha256", None)
                    tools.append(
                        support_proxy.FakeListing(
                            str(raw["name"]),
                            str(raw.get("description", "")),
                            dict(raw.get("input_schema", {})),
                        )
                    )
                yield tools
                return
        raise AssertionError(f"unerreichter Server im Prüfstand: {entry.id}")


def test_prepare_happy_path_builds_the_service_with_the_raw_table(tmp_path):
    """Die Startkette liest Dateien, löst das stdio-Token und übernimmt die Tabelle."""
    manifest_dict = _tree(tmp_path, with_b=True)
    store = support_proxy.track_store(support.make_store(tmp_path))
    token, _record = support.make_session(store, scopes=("srv-a:t1", "srv-b:t1"))
    config = read_config(
        tmp_path, servers_file=str(tmp_path / "servers.yaml"), session_token=token
    )
    service = support_proxy.prepare(
        config, "stdio", listener=MatchingListing(manifest_dict).listen
    )
    assert sorted(service._table) == ["srv-a__t1", "srv-b__t1"]
    assert service.session_of(None) is not None


def test_prepare_refuses_an_unknown_transport(tmp_path):
    """Ein Transport ausserhalb stdio/http verweigert den Start (R58)."""
    _tree(tmp_path)
    config = read_config(tmp_path, servers_file=str(tmp_path / "servers.yaml"))
    with pytest.raises(support_proxy.ProxyConfigError) as excinfo:
        support_proxy.prepare(config, "webhook")
    assert "stdio und http" in excinfo.value.message


def test_prepare_refuses_when_the_server_is_unreachable(tmp_path):
    """Ein unerreichbarer Werkzeugserver verweigert den Start (R64)."""
    _tree(tmp_path)

    def raising_listener(entry: Any):
        raise RuntimeError("Der Server antwortet nicht.")

    config = read_config(tmp_path, servers_file=str(tmp_path / "servers.yaml"))
    with pytest.raises(support_proxy.ProxyConfigError) as excinfo:
        support_proxy.prepare(config, "http", listener=raising_listener)
    assert SERVER_A in excinfo.value.message
    assert "R64" in excinfo.value.message


def test_executor_default_wiring_runs_through_the_service(tmp_path):
    """Ohne eingesetzten Ausführer läuft der Aufruf über den Dienstausführer (R63)."""
    seen: list[tuple[str, str, dict]] = []

    def opener(entry: Any, tool: str, args: dict) -> Any:
        from mcp.types import CallToolResult, TextContent

        seen.append((entry.id, tool, dict(args)))
        return CallToolResult(content=[TextContent(type="text", text="via opener")])

    service, _store, record, _token = _service(tmp_path, opener=opener)
    result = service.call_tool(record, "srv-a__t1", {"path": "x"})
    assert result.ok is True
    assert seen == [(SERVER_A, "t1", {"path": "x"})]
    wire = support_proxy.wire_result(result)
    assert wire.content[0].text == "via opener"


def test_guard_passes_non_http_scopes_through(tmp_path):
    """Nicht-http-Segmente laufen ohne Prüfung an die nachgeordnete App."""
    service, _store, _record, _token = _service(tmp_path)
    seen: list[dict] = []

    async def downstream(scope, receive, send):
        seen.append(dict(scope))

    guard = support_proxy.session_guard(downstream, resolver=service.resolve_session)
    asyncio.run(guard({"type": "lifespan"}, None, support_proxy.SendRecorder()))
    assert len(seen) == 1


def test_guard_returns_401_for_a_non_bearer_authorization(tmp_path):
    """Ein Kopf ohne Bearer-Vorsatz zählt als fehlendes Token (R22)."""
    service, _store, _record, _token = _service(tmp_path)
    recorder = support_proxy.SendRecorder()
    guard = support_proxy.session_guard(
        lambda scope_, receive, send: None, resolver=service.resolve_session
    )
    asyncio.run(guard(support_proxy.asgi_scope({"Authorization": "Grundscheme xyz"}), None, recorder))
    assert recorder.status == 401


def test_listing_skips_servers_with_a_policy_error(tmp_path):
    """Server mit ungültiger Policy liefern kein Werkzeug (Verteidigungszweig, R51)."""
    from toolgatehouse.core import Manifest, PolicyError

    manifest_dict = _tree(tmp_path)
    store = support_proxy.track_store(support.make_store(tmp_path))
    _token, record = support.make_session(store, scopes=("srv-a:t1",))
    manifest = Manifest.from_dict(manifest_dict)

    class _Entry:
        id = SERVER_A

    hand_built = support_proxy.build_service(
        read_config(tmp_path, servers_file=str(tmp_path / "servers.yaml")),
        manifest,
        {SERVER_A: PolicyError(server_id=SERVER_A, message="Die Datei ist ungültig.")},
        [_Entry()],
        sessions=store,
    )
    assert hand_built.list_for_session(record) == []


def test_listing_skips_tools_without_a_policy_line(tmp_path):
    """Werkzeuge der Tabelle ohne Policy-Zeile liefern kein Werkzeug (R51)."""
    from toolgatehouse import policy as policy_mod
    from toolgatehouse.core import Manifest

    manifest_dict = _tree(tmp_path)
    store = support_proxy.track_store(support.make_store(tmp_path))
    _token, record = support.make_session(store, scopes=("srv-a:t1", "srv-a:t2"))
    manifest = Manifest.from_dict(manifest_dict)
    loaded = policy_mod.load_policy(str(tmp_path / "policies"), SERVER_A)

    class _Entry:
        id = SERVER_A

    hand_built = support_proxy.build_service(
        read_config(tmp_path, servers_file=str(tmp_path / "servers.yaml")),
        manifest,
        {SERVER_A: loaded},
        [_Entry()],
        sessions=store,
        table={"srv-a__t1": (SERVER_A, "t1"), "srv-a__t2": (SERVER_A, "t2")},
    )
    assert [entry.external_name for entry in hand_built.list_for_session(record)] == ["srv-a__t1"]


def test_handler_reports_the_missing_guard_session(tmp_path):
    """Ohne Wächter-Scope weisen die Händler mit ProxyConfigError ab (R22)."""
    service, _store, record, _token = _service(tmp_path)
    server = support_proxy.build_mcp_server(service)
    list_handler = server.get_request_handler("tools/list").handler
    call_handler = server.get_request_handler("tools/call").handler
    ctx = support_proxy.FakeCtx({})
    with pytest.raises(support_proxy.ProxyConfigError):
        asyncio.run(list_handler(ctx, None))
    with pytest.raises(support_proxy.ProxyConfigError):
        asyncio.run(call_handler(ctx, support_proxy.FakeParams("srv-a__t1", {})))
    assert record.id


def test_service_holds_the_injected_dependencies(tmp_path):
    """R63: Schreibstelle und Freigabe-Client bleiben die übergebenen Objekte."""
    manifest_dict = _tree(tmp_path)
    auditor = support.FaultySink(str(tmp_path / "audit.jsonl"), anchor_path="")
    approvals = support.FakeApprovals()
    service, _store, _record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A,),
        session_scopes=("srv-a:t1",),
        auditor=auditor,
        approvals=approvals,
    )
    assert service.config.approval_url
    assert service.resolve_session("nichts-gekannnt") is None
    assert service._gateway._auditor is auditor
    assert service._gateway._approvals is approvals


def test_session_of_http_without_any_context_reads_none(tmp_path):
    """Ohne Anfragekontext liest die Sitzungslesung None (HTTP, guard-frei)."""
    service, _store, _record, _token = _service(tmp_path)
    assert service.session_of(None) is None


def test_executor_of_the_service_refuses_a_foreign_server(tmp_path):
    """Der Dienstausführer weist einen Server ausserhalb der Tabelle ab (R54)."""
    from toolgatehouse.core import ToolGateError

    service, _store, _record, _token = _service(tmp_path)
    with pytest.raises(ToolGateError) as excinfo:
        support_proxy.ProxyService.executor(service, "fremd", "t1", {})
    assert excinfo.value.code == "tool_error"
    assert "Werkzeugtabelle" in excinfo.value.message


def test_build_service_creates_the_store_from_the_config(tmp_path):
    """Ohne übergebene Ablage öffnet der Dienstaufbau die Ablage aus K1 (R63)."""
    from toolgatehouse.core import Manifest

    manifest_dict = _tree(tmp_path)
    manifest = Manifest.from_dict(manifest_dict)

    class _Entry:
        id = SERVER_A

    hand_built = support_proxy.build_service(
        read_config(tmp_path, servers_file=str(tmp_path / "servers.yaml")),
        manifest,
        {},
        [_Entry()],
    )
    assert "srv-a__t1" in hand_built._table


def test_raw_pairs_skip_unlisted_servers_and_nameless_tools(tmp_path):
    """Die Tabelle kommt nur für genannte Server mit benannten Werkzeugen (R53, R54)."""
    import json

    from toolgatehouse import proxy as proxy_mod

    raw = {
        "servers": [
            {"id": SERVER_A, "fetched_at": "x", "tools": [{"name": "t1"}, {"no_name": True}]},
            {"id": SERVER_B, "fetched_at": "x", "tools": [{"name": "t9"}]},
            {"id": "fremd-server", "tools": [{"name": "t9"}]},
        ]
    }
    target = tmp_path / "manifest.json"
    target.write_text(json.dumps(raw), encoding="utf-8")

    class Entry:
        id = SERVER_A

    pairs = proxy_mod._raw_pairs(str(target), [Entry()])
    assert pairs == [(SERVER_A, "t1")]

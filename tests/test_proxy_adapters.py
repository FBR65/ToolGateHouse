"""Anschluss der Händler: Werkzeugform für tools/list, Drahtform für tools/call,
Sitzungslesung je Transport und das Grenzverhalten des Ausführers."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.types import CallToolResult, TextContent

from toolgatehouse.core import CallResult, ToolGateError

import support
import support_proxy

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH
HTTP_ENTRIES = [{"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"}]


def _service(tmp_path, *, executor: Any = None, opener: Any = None, transport: str = "http"):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA)}},
        policies_builder=lambda md: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md)]
        },
    )
    service, _store, record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A,),
        session_scopes=("srv-a:t1",),
        executor=executor,
        opener=opener,
        transport=transport,
    )
    return service, record


# ---------------------------------------------------------------------------
# Drahtform
# ---------------------------------------------------------------------------


def test_wire_allowed_child_result_passes_through():
    """Ein erlaubter Aufruf mit einem Kindergebnis reicht seinen Inhalt durch (T38)."""
    child = CallToolResult(
        content=[TextContent(type="text", text="Inhalt vom Server")], is_error=False
    )
    wire = support_proxy.wire_result(CallResult(ok=True, code="allowed", text="", value=child))
    assert wire is child


def test_wire_allowed_string_value_becomes_text():
    """Eine Zeichenkette ist der Text des Ergebnisses."""
    wire = support_proxy.wire_result(CallResult(ok=True, code="allowed", text="", value="Hallo"))
    assert wire.is_error is False
    assert wire.content[0].text == "Hallo"


def test_wire_allowed_other_value_becomes_canonical_text():
    """Andere Werte laufen als kanonisches JSON in einen Textblock."""
    wire = support_proxy.wire_result(CallResult(ok=True, code="allowed", text="", value={"b": 1, "a": 2}))
    assert wire.content[0].text == '{"a":2,"b":1}'


def test_wire_rejection_prefixes_the_code():
    """Die Abweisung trägt den Code vor dem Grund (R52)."""
    wire = support_proxy.wire_result(
        CallResult(ok=False, code="missing_scope", text="Der Scope fehlt.")
    )
    assert wire.is_error is True
    assert wire.content[0].text == "missing_scope: Der Scope fehlt."


def test_wire_tool_error_keeps_its_prefix():
    """tool_error bleibt bei vorhandenem Vorwort unverändert (T77)."""
    wire = support_proxy.wire_result(
        CallResult(ok=False, code="tool_error", text="tool_error: Zeitüberschreitung.")
    )
    assert wire.is_error is True
    assert wire.content[0].text == "tool_error: Zeitüberschreitung."


def test_wire_tool_error_adds_the_prefix_when_missing():
    """Ohne Vorwort wird tool_error als Vorwort ergänzt."""
    wire = support_proxy.wire_result(
        CallResult(ok=False, code="tool_error", text="Der Aufruf ist gescheitert.")
    )
    assert wire.content[0].text == "tool_error: Der Aufruf ist gescheitert."


# ---------------------------------------------------------------------------
# Werkzeugform und Sitzungslesung
# ---------------------------------------------------------------------------


def test_to_mcp_tool_carries_external_name_and_schema():
    """Die Werkzeugform trägt den externen Namen, Beschreibung und Schema."""
    entry = support_proxy.ProxyToolEntry(
        external_name="srv-a__t1", description="Lese eins", input_schema=SCHEMA, annotations={}
    )
    tool = support_proxy.to_mcp_tool(entry)
    assert tool.name == "srv-a__t1"
    assert tool.description == "Lese eins"
    assert dict(tool.input_schema) == SCHEMA
    assert tool.annotations is None


def test_to_mcp_tool_carries_annotations_from_the_manifest():
    """Anmerkungen aus dem Manifest erscheinen als ToolAnnotations."""
    entry = support_proxy.ProxyToolEntry(
        external_name="srv-a__t1",
        description="Lese eins",
        input_schema=SCHEMA,
        annotations={"title": "Probe", "read_only_hint": True},
    )
    tool = support_proxy.to_mcp_tool(entry)
    assert tool.annotations.title == "Probe"
    assert tool.annotations.read_only_hint is True


def test_session_of_stdio_transport_uses_the_fixed_session(tmp_path):
    """Im stdio-Betrieb liefert die Sitzungslesung die Festsitzung, ohne Kontext."""
    service, record = _service(tmp_path, transport="stdio")
    assert service.session_of(None).id == record.id


def test_session_of_http_transport_reads_the_guard_scope(tmp_path):
    """Im HTTP-Betrieb liest die Sitzungslesung den Scope, den der Wächter gesetzt hat."""
    service, record = _service(tmp_path)
    ctx = support_proxy.FakeCtx({"tgh_session": record})
    assert service.session_of(ctx).id == record.id


def test_session_of_http_transport_without_guard_scope_is_none(tmp_path):
    """Ohne den Wächter-Scope liefert die Lesung None, und der Händler weist den Start
    ordentlich ab."""
    service, _record = _service(tmp_path)
    ctx = support_proxy.FakeCtx({})
    assert service.session_of(ctx) is None


# ---------------------------------------------------------------------------
# Händler über das SDK
# ---------------------------------------------------------------------------


def test_mcp_handler_lists_the_scoped_tools(tmp_path):
    """Der tools/list-Händler liefert die geprüften Werkzeuge als ListToolsResult (T37)."""
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={
            SERVER_A: {
                "t1": ("Lese eins", SCHEMA),
                "t2": ("Ohne Scope", SCHEMA),
            }
        },
        policies_builder=lambda md: {
            SERVER_A: [
                support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md),
                support_proxy.confirmed_tool(
                    SERVER_A, "t2", manifest_dict=md, scope="srv-a:fremd-scope"
                ),
            ]
        },
    )
    service, _store, record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A,),
        session_scopes=("srv-a:t1",),
    )
    server = support_proxy.build_mcp_server(service)
    handler = server.get_request_handler("tools/list").handler
    ctx = support_proxy.FakeCtx({"tgh_session": record})
    result = asyncio.run(handler(ctx, None))
    assert [tool.name for tool in result.tools] == ["srv-a__t1"]
    assert result.tools[0].description == "Lese eins"
    assert dict(result.tools[0].input_schema) == SCHEMA


def test_mcp_call_handler_wires_rejection_and_success(tmp_path):
    """Der tools/call-Händler liefert Ablehnung als isError und Erfolg durch (T38)."""
    executor = support.SpyExecutor(result="probe-antwort")
    service, record = _service(tmp_path, executor=executor)
    server = support_proxy.build_mcp_server(service)
    handler = server.get_request_handler("tools/call").handler
    ctx = support_proxy.FakeCtx({"tgh_session": record})

    rejected = asyncio.run(
        handler(ctx, support_proxy.FakeParams("fremd__tool", {}))
    )
    assert rejected.is_error is True
    assert rejected.content[0].text.startswith("not_allowlisted: ")

    allowed = asyncio.run(handler(ctx, support_proxy.FakeParams("srv-a__t1", {"path": "x"})))
    assert allowed.is_error is False
    assert allowed.content[0].text == "probe-antwort"
    assert executor.calls == [(SERVER_A, "t1", {"path": "x"})]


def test_mcp_call_handler_without_arguments_rejects(tmp_path):
    """Fehlende Pflichtargumente enden als bad_arguments in der Drahtform (R16)."""
    service, record = _service(tmp_path)
    server = support_proxy.build_mcp_server(service)
    handler = server.get_request_handler("tools/call").handler
    ctx = support_proxy.FakeCtx({"tgh_session": record})
    result = asyncio.run(handler(ctx, support_proxy.FakeParams("srv-a__t1", None)))
    assert result.is_error is True
    assert result.content[0].text.startswith("bad_arguments: ")


# ---------------------------------------------------------------------------
# Grenzverhalten des Ausführers
# ---------------------------------------------------------------------------


def test_call_upstream_turns_child_is_error_into_tool_error():
    """Ein isError des Kindaufrufs wird ein Werkzeugfehler mit deutschem Text (R52)."""
    entry = SimpleNamespace(id="srv-a", transport="http", url="http://127.0.0.1:9101/mcp")
    child = CallToolResult(
        content=[TextContent(type="text", text="Der Server meldet einen Fehler.")],
        is_error=True,
    )

    def opener(_entry, _tool, _args):
        return child

    with pytest.raises(Exception) as excinfo:
        support_proxy.call_upstream(entry, "t1", {}, opener=opener)
    assert excinfo.value.code == "tool_error"
    assert "Der Server meldet einen Fehler." in excinfo.value.message


def test_call_upstream_passthrough_on_plain_result():
    """Der normale Kindergebnis läuft unverändert in den Kern."""
    entry = SimpleNamespace(id="srv-a", transport="http", url="http://127.0.0.1:9101/mcp")
    child = SimpleNamespace(content="irgendwas", is_error=False)

    def opener(_entry, _tool, _args):
        return child

    value = support_proxy.call_upstream(entry, "t1", {"path": "x"}, opener=opener)
    assert value is child


def test_call_upstream_without_entry_refuses_as_tool_error():
    """Ein unbekannter Server (kein Eintrag) endet als Werkzeugfehler; der Server
    selbst wird nie aufgerufen."""
    called: list[tuple] = []

    def opener(_entry, _tool, _args):
        called.append(("x",))
        return None

    with pytest.raises(ToolGateError) as excinfo:
        support_proxy.call_upstream(None, "t1", {}, opener=opener)
    assert excinfo.value.code == "tool_error"
    assert "Werkzeugtabelle" in excinfo.value.message
    assert called == []

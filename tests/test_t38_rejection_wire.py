"""T38 (R52): eine Abweisung kommt als isError mit Code und Grund zurück, der
Werkzeugserver wird nicht aufgerufen; ein erlaubter Aufruf liefert das Ergebnis."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import support
import support_proxy

from toolgatehouse.core import CallResult

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
]


def _make(tmp_path: Path, *, executor: Any = None):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={
            SERVER_A: {
                "t1": ("Lese eins", SCHEMA),
                "t9": ("Nicht erlaubt", SCHEMA),
            },
        },
        policies_builder=lambda md: {
            SERVER_A: [
                support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md),
                # t9 bleibt in der Policy unbestätigt (R51): bestätigt=False.
                support_proxy.confirmed_tool(
                    SERVER_A, "t9", manifest_dict=md, confirmed=False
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
        executor=executor,
    )
    return service, record


def test_t38_rejected_call_is_wire_error_with_code_and_ground(tmp_path):
    """Ein vom Kern abgewiesener Aufruf wird als isError mit `Code: Grund` geliefert."""
    service, record = _make(tmp_path)
    result = service.call_tool(record, "srv-a__t9", {"path": "x"})
    assert isinstance(result, CallResult)
    assert result.ok is False
    assert result.code == "unconfirmed"
    wire = support_proxy.wire_result(result)
    assert wire.is_error is True
    assert wire.content[0].text.startswith("unconfirmed: ")
    assert "nicht bestätigt" in wire.content[0].text


def test_t38_rejection_does_not_reach_the_server(tmp_path):
    """Bei einer Abweisung wird der Werkzeugserver nicht aufgerufen (R52)."""
    executor = support.SpyExecutor()
    service, record = _make(tmp_path, executor=executor)
    service.call_tool(record, "srv-a__t9", {"path": "x"})
    assert executor.calls == []


def test_t38_allowed_call_returns_executor_result(tmp_path):
    """Ein erlaubter Aufruf erreicht den Ausführer und liefert sein Ergebnis."""
    executor = support.SpyExecutor(result={"probe": "antwort"})
    service, record = _make(tmp_path, executor=executor)
    result = service.call_tool(record, "srv-a__t1", {"path": "x"})
    assert result.ok is True
    assert result.value == {"probe": "antwort"}
    assert executor.calls == [(SERVER_A, "t1", {"path": "x"})]
    wire = support_proxy.wire_result(result)
    assert wire.is_error is False
    texts = [block.text for block in wire.content]
    assert '"probe":"antwort"' in texts[0] or "antwort" in texts[0]


def test_t38_wire_missing_scope_carries_the_code(tmp_path):
    """Der Scope-Abweisung trägt den Code mit dem Grund in der Drahtform (R52, R15)."""
    executor = support.SpyExecutor()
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
        session_scopes=("srv-a:fremd",),
        executor=executor,
    )
    result = service.call_tool(record, "srv-a__t1", {"path": "x"})
    assert result.ok is False and result.code == "missing_scope"
    wire = support_proxy.wire_result(result)
    assert wire.is_error is True
    assert wire.content[0].text.startswith("missing_scope: ")
    assert executor.calls == []


def test_t38_tool_error_keeps_the_ground_text(tmp_path):
    """Ein Ausführungsfehler kommt mit tool_error und Grund als isError (R52, R66)."""
    executor = support.SpyExecutor(error=RuntimeError("Der Server ist kaputt."))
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
    )
    result = service.call_tool(record, "srv-a__t1", {"path": "x"})
    assert result.ok is False and result.code == "tool_error"
    wire = support_proxy.wire_result(result)
    assert wire.is_error is True
    assert wire.content[0].text.startswith("tool_error: ")
    assert "Der Server ist kaputt." in wire.content[0].text

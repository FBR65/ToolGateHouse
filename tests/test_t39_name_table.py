"""T39 (R53): zwei Server mit gleichem Werkzeugnamen erscheinen als `server__tool`
und kollidieren nicht; ein doppelt vergebener Name verhindert den Start."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import support
import support_proxy

from toolgatehouse.core import ToolGateError
from toolgatehouse.proxy import ProxyConfigError

SERVER_A = support_proxy.SERVER_A
SERVER_B = support_proxy.SERVER_B
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
    {"id": SERVER_B, "transport": "http", "url": "http://127.0.0.1:9102/mcp"},
]


def _make(tmp_path: Path, *, executor: Any = None):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={
            SERVER_A: {"t1": ("Von A", SCHEMA)},
            SERVER_B: {"t1": ("Von B", SCHEMA)},
        },
        policies_builder=lambda md: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md)],
            SERVER_B: [support_proxy.confirmed_tool(SERVER_B, "t1", manifest_dict=md)],
        },
    )
    service, _store, record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A, SERVER_B),
        session_scopes=("srv-a:t1", "srv-b:t1"),
        executor=executor,
    )
    return service, record


def test_t39_same_tool_name_on_two_servers_stays_separated(tmp_path):
    """Beide Server tragen das Werkzeug getrennt als `server__tool`; kein Kollidieren."""
    service, record = _make(tmp_path)
    names = sorted(entry.external_name for entry in service.list_for_session(record))
    # Zwei Namen unterschiedlicher Paare; die Gleichheit mit der Paarliste weist
    # die trennende Form `server__tool` und damit die Nichtkollision nach.
    assert names == ["srv-a__t1", "srv-b__t1"]
    assert len(set(names)) == 2


def test_t39_routing_by_external_name_reaches_the_right_server(tmp_path):
    """Jeder externe Name führt zum richtigen Server-Werkzeug-Paar; Antworten laufen
    über die Kennung der Anforderung, nicht über den Namen."""
    executor = support.SpyExecutor()
    service, record = _make(tmp_path, executor=executor)
    result_a = service.call_tool(record, "srv-a__t1", {"path": "p1"})
    result_b = service.call_tool(record, "srv-b__t1", {"path": "p2"})
    assert result_a.ok and result_b.ok
    assert executor.calls == [(SERVER_A, "t1", {"path": "p1"}), (SERVER_B, "t1", {"path": "p2"})]


def test_t39_duplicate_external_name_refuses_the_start(tmp_path):
    """Ein doppelt vergebener Name bricht mit einer deutlichen deutschen Meldung ab."""
    try:
        support_proxy.build_name_table([("s-x", "t1"), ("s-x", "t1")])
    except ProxyConfigError as exc:
        assert exc.code == "config"
        assert "doppelt" in exc.message
        assert "s-x__t1" in exc.message
    else:
        raise AssertionError("Die doppelte Vergabe ist nicht abgebrochen.")
    assert issubclass(ProxyConfigError, ToolGateError)

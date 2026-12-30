"""T77 (R52, R66): beim Zeitlimit des Werkzeugaufrufs geht an den Client ein
Ergebnis mit `isError: true` und dem Text `tool_error: <Grund>`; die Zähler
bleiben gebucht."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import support
import support_proxy

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
]


def _make(tmp_path: Path, *, executor: Any = None):
    overrides: dict[str, Any] = {"tool_timeout_s": 0.05}
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA)}},
        policies_builder=lambda md: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md)]
        },
    )
    service, store, record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A,),
        session_scopes=("srv-a:t1",),
        executor=executor,
        config_overrides=overrides,
    )
    return service, store, record


def test_t77_timeout_yields_tool_error_wire_text(tmp_path):
    """Ein hängender Werkzeugaufruf endet am Zeitlimit mit tool_error-Text (T77, T54)."""
    executor = support.SpyExecutor(sleep_s=0.6)
    service, _store, record = _make(tmp_path, executor=executor)
    result = service.call_tool(record, "srv-a__t1", {"path": "x"})
    assert result.ok is False
    assert result.code == "tool_error"
    wire = support_proxy.wire_result(result)
    assert wire.is_error is True
    assert wire.content[0].text.startswith("tool_error: ")
    assert "Zeitüberschreitung" in wire.content[0].text


def test_t77_counters_stay_booked_after_the_timeout(tmp_path):
    """Die Zähler bleiben gebucht, auch wenn die Zeit endet (T54, R19)."""
    executor = support.SpyExecutor(sleep_s=0.6)
    service, store, record = _make(tmp_path, executor=executor)
    before = store.get_session(record.id).calls
    service.call_tool(record, "srv-a__t1", {"path": "x"})
    after = store.get_session(record.id).calls
    assert after == before + 1

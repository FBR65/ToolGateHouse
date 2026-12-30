"""T76 (R52, R63): der Proxy schreibt keine Protokollzeile; Schreiber jeder Zeile
der Kette ist der Kern."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import support
import support_proxy
from support import read_audit

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
]


def _make(tmp_path: Path, *, executor: Any = None):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA), "t9": ("Unbestätigt", SCHEMA)}},
        policies_builder=lambda md: {
            SERVER_A: [
                support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md),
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


def test_t76_rejected_call_leaves_exactly_the_core_denied_line(tmp_path):
    """Die Abweisung schreibt der Kern: Sitzungsstart und Verweiszeile, nichts Extra (T76)."""
    service, record = _make(tmp_path)
    service.call_tool(record, "srv-a__t9", {"path": "x"})
    lines = read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "denied"]
    assert lines[-1]["session"] == record.id


def test_t76_allowed_call_leaves_the_core_triple(tmp_path):
    """Der erlaubte Aufruf schreibt erlaubt, Werkzeugergebnis und Sitzungsstart —
    alles durch den Kern, nichts durch den Proxy (T76)."""
    executor = support.SpyExecutor()
    service, record = _make(tmp_path, executor=executor)
    service.call_tool(record, "srv-a__t1", {"path": "x"})
    lines = read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == [
        "session_start",
        "allowed",
        "tool_result",
        "evidence",
    ]


def test_t76_unknown_name_writes_no_line_at_all(tmp_path):
    """Der Verweisverweig-Aufruf auf einen fremden Namen hinterlässt keine Zeile (T68, T76)."""
    service, record = _make(tmp_path)
    service.call_tool(record, "fremd__tool", {})
    assert not (tmp_path / "audit.jsonl").exists() or read_audit(tmp_path / "audit.jsonl") == []

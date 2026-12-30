"""T68 (R54): ein tools/call auf eine Werkzeugschiene ausserhalb von
TGH_SERVERS_FILE wird nicht weitergeleitet und ergibt einen festen Fehler."""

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
    return service, record


def test_t68_unknown_server_is_not_forwarded(tmp_path):
    """Ein Name ausserhalb der Werkzeugtabelle ergibt not_allowlisted und läuft
    nicht in den Ausführer."""
    executor = support.SpyExecutor()
    service, record = _make(tmp_path, executor=executor)
    result = service.call_tool(record, "fremd__tool", {"a": 1})
    assert isinstance(result, CallResult)
    assert result.ok is False
    assert result.code == "not_allowlisted"
    assert "Werkzeugtabelle" in result.text
    assert executor.calls == []


def test_t68_bare_server_id_is_not_forwarded(tmp_path):
    """Auch die bloße Serverkennung statt eines externen Namens wird nicht weitergereicht."""
    executor = support.SpyExecutor()
    service, record = _make(tmp_path, executor=executor)
    result = service.call_tool(record, "srv-a", {})
    assert result.code == "not_allowlisted"
    assert executor.calls == []


def test_t68_wire_form_of_the_fixed_error(tmp_path):
    """Der Fehlertext in der Drahtform trägt Code und Grund (R52)."""
    service, record = _make(tmp_path)
    result = service.call_tool(record, "fremd__tool", {})
    wire = support_proxy.wire_result(result)
    assert wire.is_error is True
    assert wire.content[0].text.startswith("not_allowlisted: ")

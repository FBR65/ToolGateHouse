"""T37 (R51): tools/list führt nur bestätigte, aktuelle Werkzeuge mit passendem
Scope, als `server__tool` je Server (R53)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import support_proxy

SERVER_A = support_proxy.SERVER_A
SERVER_B = support_proxy.SERVER_B

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
    {"id": SERVER_B, "transport": "http", "url": "http://127.0.0.1:9102/mcp"},
]


def _policies_builder(*, stale: bool) -> Callable[[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    def _build(manifest_dict: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        return {
            SERVER_A: [
                support_proxy.confirmed_tool(
                    SERVER_A, "t1", manifest_dict=manifest_dict, tags=("external",)
                ),
                # t2 hält den Fremd-Scope; t3 und t4 halten den Sitzungsscope,
                # so dass nur Bestätigung bzw. Aktualität abscheiden.
                support_proxy.confirmed_tool(
                    SERVER_A, "t2", manifest_dict=manifest_dict, scope="srv-a:t2-anders"
                ),
                support_proxy.confirmed_tool(
                    SERVER_A, "t3", manifest_dict=manifest_dict, scope="srv-a:t1", confirmed=False
                ),
                support_proxy.confirmed_tool(
                    SERVER_A,
                    "t4",
                    manifest_dict=manifest_dict,
                    scope="srv-a:t1",
                    stale=stale,
                ),
            ],
            SERVER_B: [
                support_proxy.confirmed_tool(SERVER_B, "t1", manifest_dict=manifest_dict)
            ],
        }

    return _build


def _make(tmp_path: Path, *, scopes: tuple[str, ...], stale: bool = True):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={
            SERVER_A: {
                "t1": ("Lese eins", support_proxy.SCHEMA_PATH),
                "t2": ("Scope fehlt", support_proxy.SCHEMA_PATH),
                "t3": ("Unbestaetigt", support_proxy.SCHEMA_PATH),
                "t4": ("Veraltet", support_proxy.SCHEMA_PATH),
            },
            SERVER_B: {"t1": ("Lese eins", support_proxy.SCHEMA_PATH)},
        },
        policies_builder=_policies_builder(stale=stale),
    )
    service, _store, record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A, SERVER_B),
        session_scopes=scopes,
    )
    return service, record


def test_t37_listing_carries_only_confirmed_current_and_scoped(tmp_path):
    """Der Umfang der Auflistung: beide t1 erscheinen; unbestätigt, veraltet und
    ohne Scope fehlen."""
    service, record = _make(tmp_path, scopes=("srv-a:t1", "srv-b:t1"))
    names = sorted(entry.external_name for entry in service.list_for_session(record))
    assert names == ["srv-a__t1", "srv-b__t1"]


def test_t37_listing_entry_carries_manifest_definition(tmp_path):
    """Beschreibung und Schema der Auflistung kommen aus dem Manifest."""
    service, record = _make(tmp_path, scopes=("srv-a:t1", "srv-b:t1"))
    entries = {entry.external_name: entry for entry in service.list_for_session(record)}
    entry = entries["srv-a__t1"]
    assert entry.description == "Lese eins"
    assert entry.input_schema == support_proxy.SCHEMA_PATH
    assert dict(entry.annotations) == {}


def test_t37_unconfirmed_tool_is_missing_from_listing(tmp_path):
    """Ein Werkzeug mit leeren Bestätigungsfeldern fehlt in der Auflistung (R51)."""
    service, record = _make(tmp_path, scopes=("srv-a:t1", "srv-b:t1"))
    names = {entry.external_name for entry in service.list_for_session(record)}
    assert "srv-a__t3" not in names


def test_t37_stale_tool_is_missing_from_listing(tmp_path):
    """Ein Werkzeug mit abweichendem Bestätigungshash fehlt in der Auflistung (R51, R8)."""
    service, record = _make(tmp_path, scopes=("srv-a:t1", "srv-b:t1"))
    names = {entry.external_name for entry in service.list_for_session(record)}
    assert names == {"srv-a__t1", "srv-b__t1"}
    assert "srv-a__t4" not in names


def test_t37_scope_not_held_is_missing_from_listing(tmp_path):
    """Ohne den Scope der Policy fehlt das bestätigte Werkzeug in der Auflistung (R51, R12)."""
    service, record = _make(tmp_path, scopes=("srv-a:t1", "srv-b:t1"))
    names = {entry.external_name for entry in service.list_for_session(record)}
    assert "srv-a__t2" not in names


def test_t37_empty_scope_lists_nothing(tmp_path):
    """Eine Sitzung ohne jeden Scope bekommt eine leere Auflistung."""
    service, record = _make(tmp_path, scopes=())
    assert record.scopes == ()
    assert service.list_for_session(record) == []

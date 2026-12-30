"""T48 (R64): der Proxy startet nicht, wenn ein Server eine geänderte Werkzeug-
definition liefert oder ein Werkzeug fehlt, das im Manifest steht."""

from __future__ import annotations

import support_discover
import support_proxy

SERVER_A = support_proxy.SERVER_A
SERVER_B = support_proxy.SERVER_B
SCHEMA = support_proxy.SCHEMA_PATH


def _base_tools():
    return {
        SERVER_A: {"t1": ("Lese eins", SCHEMA)},
        SERVER_B: {"t1": ("Lese eins", SCHEMA), "zwei": ("Zweites", SCHEMA)},
    }


def _test_env(tmp_path, *, changed: bool = False, extra_tool: bool = False):
    tools = _base_tools()
    servers_entries = [
        {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
        {"id": SERVER_B, "transport": "http", "url": "http://127.0.0.1:9102/mcp"},
    ]
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=servers_entries,
        tools=tools,
        policies_builder=lambda md: ({}),
    )
    registry: dict[str, list] = {
        SERVER_A: [support_proxy.FakeListing("t1", "Lese eins", SCHEMA)],
        SERVER_B: [
            support_proxy.FakeListing(
                "t1", "Geaendert." if changed else "Lese eins", SCHEMA
            ),
            support_proxy.FakeListing("zwei", "Zweites", SCHEMA),
        ],
    }
    if extra_tool:
        registry[SERVER_B].append(support_proxy.FakeListing("drei", "Fremd", SCHEMA))
    return manifest_dict, servers_entries, registry


def test_t48_changed_definition_refuses_with_server_and_tool(tmp_path):
    """Die geänderte Definition bricht mit Server- und Werkzeugangabe ab (R64, T48)."""
    from toolgatehouse import discover as _discover
    from toolgatehouse import proxy as _proxy
    from toolgatehouse.core import Manifest
    from toolgatehouse.proxy import ProxyConfigError

    manifest_dict, servers_entries, registry = _test_env(tmp_path, changed=True)
    manifest = Manifest.from_dict(manifest_dict)
    entries = _discover.load_server_entries(support_discover.servers_file(
        tmp_path / "servers.yaml", servers_entries
    ))
    listener = support_discover.RecordingListener(registry)
    try:
        _proxy.check_upstream_manifest(entries, manifest, listener.listen)
    except ProxyConfigError as exc:
        assert SERVER_A in exc.message or SERVER_B in exc.message
        assert "t1" in exc.message
        assert "Manifest" in exc.message
    else:
        raise AssertionError("Die geänderte Definition ist nicht abgebrochen.")


def test_t48_tool_missing_from_manifest_refuses(tmp_path):
    """Ein Werkzeug, das im Manifest fehlt, verhindert den Start (R64)."""
    from toolgatehouse import discover as _discover
    from toolgatehouse import proxy as _proxy
    from toolgatehouse.core import Manifest
    from toolgatehouse.proxy import ProxyConfigError

    manifest_dict, servers_entries, registry = _test_env(tmp_path, extra_tool=True)
    manifest = Manifest.from_dict(manifest_dict)
    entries = _discover.load_server_entries(support_discover.servers_file(
        tmp_path / "servers.yaml", servers_entries
    ))
    listener = support_discover.RecordingListener(registry)
    try:
        _proxy.check_upstream_manifest(entries, manifest, listener.listen)
    except ProxyConfigError as exc:
        assert "drei" in exc.message
        assert SERVER_B in exc.message
    else:
        raise AssertionError("Das fehlende Werkzeug ist nicht abgebrochen.")


def test_t48_equal_definitions_pass_the_check(tmp_path):
    """Uneingeschränkt gleiche Definitionen lassen den Vergleich durch."""
    from toolgatehouse import discover as _discover
    from toolgatehouse import proxy as _proxy
    from toolgatehouse.core import Manifest

    manifest_dict, servers_entries, registry = _test_env(tmp_path)
    manifest = Manifest.from_dict(manifest_dict)
    entries = _discover.load_server_entries(support_discover.servers_file(
        tmp_path / "servers.yaml", servers_entries
    ))
    listener = support_discover.RecordingListener(registry)
    _proxy.check_upstream_manifest(entries, manifest, listener.listen)
    assert sorted(listener.requests) == [SERVER_A, SERVER_B]

"""T67 (R5): Die Erkennung spricht nur Server aus TGH_SERVERS_FILE an; ein
zusätzlich erreichbarer, nicht genannter Server wird nicht aufgerufen, und
es wird keine Protokollzeile geschrieben (kein Ankerziel nötig, R47).
"""

from pathlib import Path

import support
import support_discover

from toolgatehouse import discover as tgh_discover
from toolgatehouse.core import Manifest


def test_t67_discovery_calls_only_listed_servers(tmp_path: Path):
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener(
        {"srv1": [support_discover.simple_tool("t1")], "ghost": [support_discover.simple_tool("g1")]}
    )
    tgh_discover.run_discovery(config, listener=listener.listen)
    assert listener.requests == ["srv1"]
    manifest = Manifest.from_file(config.manifest_path)
    assert list(manifest.servers) == ["srv1"]
    assert manifest.definition_of("ghost", "g1") is None


def test_t67_discovery_writes_no_audit_line(tmp_path: Path):
    """Erkennung schreibt nichts ins Protokoll (R43: Schreiber ist der Kern)."""
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    tgh_discover.run_discovery(config, listener=listener.listen)
    assert not support_discover.paths_of(config).audit_path.exists()
    assert not (tmp_path / "anchor.jsonl").exists()


def test_t67_discovery_runs_without_any_anchor_target(tmp_path: Path):
    """Ohne gesetztes Ankerziel läut die Erkennung (R47, CLI-Liste)."""
    config = support.read_config(tmp_path, anchor_path="", anchor_url="")
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    result = tgh_discover.run_discovery(config, listener=listener.listen)
    assert result.tool_counts == {"srv1": 1}

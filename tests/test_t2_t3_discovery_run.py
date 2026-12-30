"""T2 und T3 (R3, R4, R10): Erkennung schreibt Manifest und Entwurf; ein zweiter
Lauf lässt die bestätigte Policy unverändert; ein neues Werkzeug erscheint im
Entwurf; der Entwurf trägt die vorgeschriebenen Werte und keine Kopie der
Schemaprüfungen.
"""

import json
from pathlib import Path

import support
import support_discover
import yaml
from support import ref_definition_sha256

from toolgatehouse import discover as tgh_discover
from toolgatehouse import policy as tgh_policy
from toolgatehouse.core import Manifest


def _run_discovery(tmp_path: Path, tools: list, server_id: str = "srv1"):
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry(server_id)])
    listener = support_discover.RecordingListener({server_id: list(tools)})
    result = tgh_discover.run_discovery(config, listener=listener.listen)
    paths = support_discover.paths_of(config)
    return paths, result


def test_t2_discovery_writes_manifest_and_draft(tmp_path: Path):
    paths, _result = _run_discovery(tmp_path, [support_discover.simple_tool("t1")])
    manifest = Manifest.from_file(paths.manifest_path)
    definition = manifest.definition_of("srv1", "t1")
    assert definition is not None
    assert definition.description == "Probes"
    assert definition.input_schema == {
        "type": "object",
        "properties": {"path": {"type": "string"}},
    }
    assert definition.definition_sha256 == ref_definition_sha256(
        "srv1", "t1", "Probes", definition.input_schema, definition.annotations
    )
    data = json.loads(paths.manifest_path.read_text(encoding="utf-8"))
    server_entry = data["servers"][0]
    assert server_entry["id"] == "srv1"
    assert server_entry["fetched_at"].endswith("Z")
    assert list(server_entry["tools"][0]) == [
        "name",
        "description",
        "input_schema",
        "annotations",
        "definition_sha256",
    ]

    draft_path = paths.policy_dir / "srv1.draft.yaml"
    assert draft_path.exists()
    doc = yaml.safe_load(draft_path.read_text(encoding="utf-8"))
    assert [tool["name"] for tool in doc["tools"]] == ["t1"]


def test_t2_second_run_leaves_confirmed_policy_unchanged(tmp_path: Path):
    paths, _result = _run_discovery(tmp_path, [support_discover.simple_tool("t1")])
    draft_path = paths.policy_dir / "srv1.draft.yaml"
    policy_path = paths.policy_dir / "srv1.yaml"
    policy_path.write_text(draft_path.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = Manifest.from_file(paths.manifest_path)
    tgh_policy.confirm_policy(manifest, str(paths.policy_dir), "srv1", "t1")
    confirmed = policy_path.read_bytes()

    # Zweiter Lauf mit derselben Werkzeugliste.
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    result = tgh_discover.run_discovery(
        support.read_config(tmp_path), listener=listener.listen
    )
    assert policy_path.read_bytes() == confirmed
    assert result.drafts == ()


def test_t2_new_tool_on_existing_policy_appears_in_draft(tmp_path: Path):
    paths, _result = _run_discovery(tmp_path, [support_discover.simple_tool("t1")])
    draft_path = paths.policy_dir / "srv1.draft.yaml"
    policy_path = paths.policy_dir / "srv1.yaml"
    policy_path.write_text(draft_path.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = Manifest.from_file(paths.manifest_path)
    tgh_policy.confirm_policy(manifest, str(paths.policy_dir), "srv1", "t1")
    confirmed = policy_path.read_bytes()

    listener = support_discover.RecordingListener(
        {"srv1": [support_discover.simple_tool("t1"), support_discover.simple_tool("t2")]}
    )
    result = tgh_discover.run_discovery(
        support.read_config(tmp_path), listener=listener.listen
    )
    assert policy_path.read_bytes() == confirmed
    doc = yaml.safe_load((paths.policy_dir / "srv1.draft.yaml").read_text(encoding="utf-8"))
    assert [tool["name"] for tool in doc["tools"]] == ["t2"]
    assert result.drafts == (str(draft_path),)


def test_t3_draft_carries_exact_values_and_no_schema_copy(tmp_path: Path):
    paths, _result = _run_discovery(
        tmp_path,
        [
            support_discover.simple_tool(
                "t1", annotations={"read_only_hint": True}
            )
        ],
    )
    draft_path = paths.policy_dir / "srv1.draft.yaml"
    doc = yaml.safe_load(draft_path.read_text(encoding="utf-8"))
    assert doc["mode"] == "enforce"
    assert len(doc["tools"]) == 1
    assert doc["tools"][0] == {
        "name": "t1",
        "scope": "srv1:t1",
        "tags": [],
        "approval": False,
        "cost": 0,
        "rules": {},
        "confirmed_sha256": "",
        "confirmed_by": "",
        "confirmed_at": "",
    }
    raw = draft_path.read_text(encoding="utf-8")
    assert "properties" not in raw
    for kind in ("path_within", "host_allow", "domain_allow"):
        assert kind not in raw


def test_t2_manifest_tool_order_is_stable(tmp_path: Path):
    """Werkzeuge stehen sortiert im Manifest: wiederholte Läufe sind diff-stabil."""
    tools = [support_discover.simple_tool(name) for name in ("b-tool", "a-tool", "c-tool")]
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener({"srv1": tools[::-1]})
    tgh_discover.run_discovery(config, listener=listener.listen)
    paths = support_discover.paths_of(config)
    first = json.loads(paths.manifest_path.read_text(encoding="utf-8"))
    names_a = [tool["name"] for tool in first["servers"][0]["tools"]]

    listener2 = support_discover.RecordingListener({"srv1": tools})
    tgh_discover.run_discovery(config, listener=listener2.listen)
    second = json.loads(paths.manifest_path.read_text(encoding="utf-8"))
    names_b = [tool["name"] for tool in second["servers"][0]["tools"]]

    assert names_a == names_b == ["a-tool", "b-tool", "c-tool"]


def test_cli_discover_prints_summary_and_needs_no_anchor(tmp_path, monkeypatch, capsys):
    """Der CLI-Weg: discover schreibt Manifest und Entwurf, Ausgabe deutsch."""
    from toolgatehouse import cli as tgh_cli

    config = support.read_config(tmp_path)
    paths = support_discover.paths_of(config)
    monkeypatch.setenv("TGH_SERVERS_FILE", str(config.servers_file))
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(config.manifest_path))
    monkeypatch.setenv("TGH_POLICY_DIR", str(config.policy_dir))
    monkeypatch.setenv("TGH_ANCHOR_PATH", "")  # kein Ankerziel nötig (R47)
    monkeypatch.setenv("TGH_ANCHOR_URL", "")
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    fake = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})

    import toolgatehouse.discover as _dis

    original = _dis.mcp_listener
    _dis.mcp_listener = lambda timeout_s=30.0: fake.listen
    try:
        code = tgh_cli.main(["discover"])
    finally:
        _dis.mcp_listener = original
    assert code == 0
    text = capsys.readouterr().out
    assert "srv1" in text and "1" in text
    assert paths.manifest_path.exists()
    assert (paths.policy_dir / "srv1.draft.yaml").exists()

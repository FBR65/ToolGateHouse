"""Validierungszweige der Serverliste und Normalisierung (R1, K4): unzulässige
Strukturen beenden die Erkennung mit deutscher Meldung; beide Drahtformen
(Feldnamen) werden normalisiert.
"""

from pathlib import Path

import pytest
import support
import support_discover
import yaml

from toolgatehouse import discover as tgh_discover
from toolgatehouse.core import ToolGateError


def _raw_config(tmp_path: Path):
    return support.read_config(tmp_path)


def _write(tmp_path: Path, document: object):
    config = _raw_config(tmp_path)
    from pathlib import Path as _P

    if isinstance(document, str):
        _P(config.servers_file).write_text(document, encoding="utf-8")
    else:
        support_discover.servers_file(config.servers_file, document)
    return config


def test_broken_yaml_in_servers_file_is_discoveryerror(tmp_path: Path):
    config = _write(tmp_path, "servers:\n  - [broken\n")
    with pytest.raises(tgh_discover.DiscoveryError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "liess sich nicht lesen" in excinfo.value.message


@pytest.mark.parametrize("document", [
    "[]\n",
    "{}\n",
    "kein-schluessel: []\n",
    "servers: {id: srv1}\n",
])
def test_list_shape_is_refused(tmp_path: Path, document: str):
    config = _write(tmp_path, document)
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "Zuordnung mit dem Schlüssel servers" in excinfo.value.message


def test_non_mapping_entry_refused(tmp_path: Path):
    config = _write(tmp_path, [ "srv1" ])
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "keine Zuordnung" in excinfo.value.message


def test_stdio_without_command_refused(tmp_path: Path):
    config = _write(tmp_path, [{"id": "srv1", "transport": "stdio"}])
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "Kommando" in excinfo.value.message


def test_stdio_with_bad_args_refused(tmp_path: Path):
    config = _write(
        tmp_path, [{"id": "srv1", "transport": "stdio", "command": "/bin/true", "args": [1]}]
    )
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "Zeichenketten" in excinfo.value.message


def test_http_without_url_refused(tmp_path: Path):
    config = _write(tmp_path, [{"id": "srv1", "transport": "http"}])
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "URL" in excinfo.value.message


def test_unknown_transport_refused(tmp_path: Path):
    config = _write(
        tmp_path, [{"id": "srv1", "transport": "sse", "url": "http://127.0.0.1:1"}]
    )
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "stdio und http" in excinfo.value.message


def test_mapping_tools_use_the_wire_field_names(tmp_path: Path):
    """Ein Werkzeug als Zuordnung mit Drahtform inputSchema wird normalisiert."""
    _write(
        tmp_path,
        [
            {
                "id": "srv1",
                "transport": "stdio",
                "command": "/bin/true",
                "args": [],
            }
        ],
    )
    spec = tgh_discover.tool_spec_of(
        {"name": "t1", "description": "Probes", "inputSchema": {"type": "object"}}
    )
    assert spec.name == "t1"
    assert spec.input_schema == {"type": "object"}
    # Fehlende Felder laufen auf die Vorgabe.
    empty = tgh_discover.tool_spec_of({"name": "t2"})
    assert empty.description == "" and empty.input_schema == {} and empty.annotations == {}


def test_attribute_tool_with_wire_alias_is_normalized():
    """Ein Werkzeugobjekt mit nur dem Attribut inputSchema (Fassung 1.x-Form) läuft."""
    from types import SimpleNamespace

    raw = SimpleNamespace(name="t9", description=None, inputSchema={"type": "object"}, annotations=None)
    spec = tgh_discover.tool_spec_of(raw)
    assert spec.name == "t9"
    assert spec.description == ""
    assert spec.input_schema == {"type": "object"}
    assert spec.annotations == {}


def test_valid_http_entry_loads(tmp_path: Path):
    """Ein gültiger http-Eintrag wird geladen (R1, K4)."""
    config = _write(
        tmp_path, [support_discover.http_entry("srv-http", url="http://127.0.0.1:9001/mcp")]
    )
    entries = tgh_discover.load_server_entries(str(config.servers_file))
    assert entries == [
        tgh_discover.ServerEntry(
            id="srv-http", transport="http", url="http://127.0.0.1:9001/mcp"
        )
    ]


def test_non_string_id_refused(tmp_path: Path):
    config = _write(tmp_path, [{"id": 123, "transport": "stdio", "command": "/bin/true"}])
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "123" in excinfo.value.message


def test_run_discovery_passes_listener_toolgateerror_through(tmp_path: Path):
    """Ein ToolGateError aus dem Nachlass bleibt der Fehlertext der Ursache (R1)."""
    config = _raw_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])

    class ToolGateFault:
        def listen(self, entry):
            raise tgh_discover.DiscoveryError("Der Server ist abgeschaltet.")

    with pytest.raises(tgh_discover.DiscoveryError) as excinfo:
        tgh_discover.run_discovery(config, listener=ToolGateFault().listen)
    assert "abgeschaltet" in excinfo.value.message


def test_policy_without_mode_and_without_tools(tmp_path: Path):
    """Ohne gültigen Modus gilt enforce; ohne Werkzeuge fehlt alles im Entwurf (R3)."""
    from pathlib import Path as _P

    config = _raw_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    policy_dir = _P(config.policy_dir)
    policy_dir.mkdir(parents=True, exist_ok=True)
    (policy_dir / "srv1.yaml").write_text("kein-modus: wahr\n", encoding="utf-8")
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    tgh_discover.run_discovery(config, listener=listener.listen)
    doc = yaml.safe_load((policy_dir / "srv1.draft.yaml").read_text(encoding="utf-8"))
    assert doc["mode"] == "enforce"
    assert [tool["name"] for tool in doc["tools"]] == ["t1"]


def test_unreadable_policy_file_stops_the_run(tmp_path: Path):
    """Eine kaputte Policy-Datei bricht die Erkennung ab (R1, R58): kein Stillschweigen."""
    from pathlib import Path as _P

    config = _raw_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    policy_dir = _P(config.policy_dir)
    policy_dir.mkdir(parents=True, exist_ok=True)
    (policy_dir / "srv1.yaml").write_text("mode: [enforce\n  kaputt\n", encoding="utf-8")
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    with pytest.raises(tgh_discover.DiscoveryError) as excinfo:
        tgh_discover.run_discovery(config, listener=listener.listen)
    assert "liess sich nicht lesen" in excinfo.value.message
    assert "srv1" in excinfo.value.message
    # Vor dem Fehler wurde nichts geschrieben.
    assert not _P(config.manifest_path).exists()


def test_run_discovery_refuses_when_a_server_is_unreachable(tmp_path: Path):
    """Ein Fehler an einem Server beendet den Lauf, ohne etwas zu schreiben (R1)."""
    config = _raw_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])

    class Broken:
        def listen(self, entry):
            raise RuntimeError("Verbindung fehlgeschlagen")

    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.run_discovery(config, listener=Broken().listen)
    assert "srv1" in excinfo.value.message
    assert not support_discover.paths_of(config).manifest_path.exists()


def test_draft_copies_the_existing_mode_of_the_policy(tmp_path: Path):
    """Besteht die Policy, trägt der Entwurf nach fehlendem Werkzeug ihren Modus."""
    config = _raw_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    policy_path = Path(config.policy_dir) / "srv1.yaml"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text(
        yaml.safe_dump(
            {
                "mode": "shadow",
                "tools": [
                    {
                        "name": "t-bekannt",
                        "scope": "srv1:t-bekannt",
                        "tags": [],
                        "approval": False,
                        "cost": 0,
                        "rules": {},
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t-neu")]})
    result = tgh_discover.run_discovery(config, listener=listener.listen)
    doc = yaml.safe_load((Path(config.policy_dir) / "srv1.draft.yaml").read_text(encoding="utf-8"))
    assert doc["mode"] == "shadow"
    assert [tool["name"] for tool in doc["tools"]] == ["t-neu"]
    assert result.tool_counts == {"srv1": 1}

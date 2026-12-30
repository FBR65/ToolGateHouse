"""T7 (R1, R58): Serverkennungen aus [a-z0-9-], 1 bis 32 Zeichen, nie __,
jede Kennung nur einmal in der Serverliste; Verstösse beenden die Erkennung
mit Exitcode 2 und deutscher Meldung (auch als echter CLI-Unterprozess).
"""

from pathlib import Path

import pytest
import support
import support_discover

from toolgatehouse import discover as tgh_discover
from toolgatehouse.core import ToolGateError


def _entries_file(tmp_path: Path, server_id: str):
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry(server_id)])
    return config


@pytest.mark.parametrize("server_id", [
    "..",
    "srv__1",
    "SRV",
    "a" * 33,
    "",
])
def test_t7_invalid_server_id_rejected(tmp_path: Path, server_id: str):
    config = _entries_file(tmp_path, server_id)
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert str(server_id) in excinfo.value.message
    assert excinfo.value.code == "config"
    if server_id == "srv__1":
        # Die __-Meldung nennt den Befund selbst (nicht nur den Filtertext).
        assert "enthält __" in excinfo.value.message
    else:
        assert "unzulässig" in excinfo.value.message


@pytest.mark.parametrize("server_id", [
    "..",
    "srv__1",
    "SRV",
    "a" * 33,
])
def test_t7_discovery_run_refuses_invalid_id(tmp_path: Path, server_id: str):
    """Der Gesamtlauf beendet sich mit demselben Fehler (Exitcode 2 über die CLI)."""
    config = _entries_file(tmp_path, server_id)
    with pytest.raises(ToolGateError):
        tgh_discover.run_discovery(
            config, listener=support_discover.RecordingListener().listen
        )
    # Keine Schreibtätigkeit vor dem Fehler: kein Manifest.
    assert not support_discover.paths_of(config).manifest_path.exists()


def test_t7_duplicate_id_rejected(tmp_path: Path):
    config = _entries_file(tmp_path, "srv1")
    from pathlib import Path

    import yaml

    document = {
        "servers": [
            {"id": "srv1", "transport": "stdio", "command": "/bin/true", "args": []},
            {"id": "srv1", "transport": "http", "url": "http://127.0.0.1:1/mcp"},
        ]
    }
    Path(config.servers_file).write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
    )
    with pytest.raises(ToolGateError) as excinfo:
        tgh_discover.load_server_entries(str(config.servers_file))
    assert "srv1" in excinfo.value.message
    assert "einmal" in excinfo.value.message


def test_t7_cli_discover_exits_two_on_bad_id(tmp_path: Path, monkeypatch, capsys):
    """Echter Unterprozessaufweg über cli.main: Exitcode 2, Meldung auf stderr."""
    config = _entries_file(tmp_path, "srv__Bad")
    monkeypatch.setenv("TGH_SERVERS_FILE", str(config.servers_file))
    from toolgatehouse import cli as tgh_cli

    code = tgh_cli.main(["discover"])
    out = capsys.readouterr()
    assert code == 2
    assert "srv__Bad" in out.err


def test_t7_valid_ids_accepted(tmp_path: Path):
    """Gültige Kennungen — auch mit Bindestrichen bis 32 Zeichen — gehen durch."""
    server_id = "srv-1" + "-x" * 12
    config = _entries_file(tmp_path, server_id)
    entries = tgh_discover.load_server_entries(str(config.servers_file))
    assert len(entries) == 1
    assert entries[0].id == server_id


def test_t7_missing_servers_file_names_the_path(tmp_path: Path):
    config = support.read_config(tmp_path)
    with pytest.raises(FileNotFoundError):
        tgh_discover.load_server_entries(str(config.servers_file))

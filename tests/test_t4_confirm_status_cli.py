"""T4 (R9, R10): policy confirm setzt Bestätigung, Betriebssystembenutzer und
Zeitpunkt; policy status meldet bestaetigt — als echte CLI-Aufrufen.
"""

import getpass
from pathlib import Path

import support
import support_discover
import yaml
from support import ref_confirmation_sha256

from toolgatehouse import cli as tgh_cli
from toolgatehouse import discover as tgh_discover
from toolgatehouse import policy as tgh_policy
from toolgatehouse.core import Manifest


def _confirmed_setup(tmp_path: Path):
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    tgh_discover.run_discovery(config, listener=listener.listen)
    paths = support_discover.paths_of(config)
    draft = paths.policy_dir / "srv1.draft.yaml"
    policy_path = paths.policy_dir / "srv1.yaml"
    policy_path.write_text(draft.read_text(encoding="utf-8"), encoding="utf-8")
    return config, policy_path


def test_t4_confirm_via_cli_sets_the_fields(tmp_path: Path, monkeypatch):
    config, policy_path = _confirmed_setup(tmp_path)
    monkeypatch.setenv("TGH_POLICY_DIR", str(config.policy_dir))
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(config.manifest_path))
    code = tgh_cli.main(["policy", "confirm", "srv1", "t1"])
    assert code == 0

    doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    entry = doc["tools"][0]
    assert len(entry["confirmed_sha256"]) == 64
    assert entry["confirmed_by"] == getpass.getuser()
    assert entry["confirmed_at"].endswith("Z")

    # Der Hash ist die Formel nach R8 aus Manifest und Datei (unabhängig gebaut).
    manifest = Manifest.from_file(config.manifest_path)
    definition = manifest.definition_of("srv1", "t1")
    assert definition is not None
    expected = ref_confirmation_sha256(
        definition.definition_sha256,
        entry["scope"],
        entry["tags"],
        entry["approval"],
        float(entry["cost"]),
        entry["rules"],
    )
    assert entry["confirmed_sha256"] == expected


def test_t4_status_via_cli_reports_bestaetigt(tmp_path: Path, monkeypatch, capsys):
    config, _policy_path = _confirmed_setup(tmp_path)
    manifest = Manifest.from_file(config.manifest_path)
    tgh_policy.confirm_policy(manifest, str(config.policy_dir), "srv1", "t1")

    monkeypatch.setenv("TGH_POLICY_DIR", str(config.policy_dir))
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(config.manifest_path))
    code = tgh_cli.main(["policy", "status", "srv1"])
    assert code == 0
    assert "t1: bestaetigt" in capsys.readouterr().out


def test_t4_status_before_confirm_reports_unbestaetigt(tmp_path: Path):
    config, _policy_path = _confirmed_setup(tmp_path)
    manifest = Manifest.from_file(config.manifest_path)
    rows = tgh_policy.policy_status(manifest, str(config.policy_dir), "srv1")
    assert rows == [("t1", "unbestaetigt", "nicht bestätigt")]

"""T8 (R9, R7, R11): policy confirm verweigert jede unzulässige Einstellung
und nimmt eine gültige Regel auf einem Schemafeld an — je Fall über die echte
CLI: Exitcode 2 mit deutscher Meldung, bzw. 0 mit gesetzter Bestätigung.
"""

from pathlib import Path

import pytest
import support
import support_discover
import yaml

from toolgatehouse import cli as tgh_cli
from toolgatehouse import discover as tgh_discover

GOOD = {
    "name": "t1",
    "scope": "srv1:t1",
    "tags": ["external"],
    "approval": False,
    "cost": 2,
    "rules": {},
}


def _setup(monkeypatch, tmp_path, mode: str, tools: list[dict], *, schema_field: str = "path") -> None:
    config = support.read_config(Path(tmp_path))
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener(
        {"srv1": [support_discover.simple_tool("t1", field_name=schema_field)]}
    )
    tgh_discover.run_discovery(config, listener=listener.listen)
    policy_path = Path(config.policy_dir) / "srv1.yaml"
    doc = {"mode": mode, "tools": tools}
    policy_path.write_text(
        yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    # Der In-Prozess-CLI-Weg liest die echte Umgebung (from_env).
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(config.manifest_path))
    monkeypatch.setenv("TGH_POLICY_DIR", str(config.policy_dir))


def without(key: str) -> list[dict]:
    return [{entry: value for entry, value in GOOD.items() if entry != key}]


_REFUSALS = [
    # (Name, Modusänderung oder Werkzeugliste, erwartetes Werkzeug, Textprobe, Schemafeld)
    ("pflicht-name", "enforce", without("name"), "t1", "name", "path"),
    ("pflicht-scope", "enforce", without("scope"), "t1", "scope", "path"),
    ("pflicht-tags", "enforce", without("tags"), "t1", "tags", "path"),
    ("pflicht-cost", "enforce", without("cost"), "t1", "cost", "path"),
    ("pflicht-rules", "enforce", without("rules"), "t1", "rules", "path"),
    (
        "fremdes-feld",
        "enforce",
        [{**GOOD, "rules": {"fremd": {"kind": "path_within", "value": "/d"}}}],
        "t1",
        "nicht im Schema",
        "path",
    ),
    (
        "token-feld",
        "enforce",
        [{**GOOD, "rules": {"auth_token": {"kind": "path_within", "value": "/d"}}}],
        "t1",
        "redigiert",
        "auth_token",
    ),
    (
        "unbekanntes-kind",
        "enforce",
        [{**GOOD, "rules": {"path": {"kind": "regex", "value": "a"}}}],
        "t1",
        "Regelart",
        "path",
    ),
    (
        "falscher-wertetyp",
        "enforce",
        [{**GOOD, "rules": {"path": {"kind": "host_allow", "value": "keine-liste"}}}],
        "t1",
        "host_allow",
        "path",
    ),
    ("tag-ausserhalb", "enforce", [{**GOOD, "tags": ["geheim"]}], "t1", "tags", "path"),
    (
        "approval-kein-wahrheitswert",
        "enforce",
        [{**GOOD, "approval": "ja"}],
        "t1",
        "Wahrheitswert",
        "path",
    ),
    ("cost-negativ", "enforce", [{**GOOD, "cost": -1}], "t1", "cost", "path"),
    ("mode-unbekannt", "ja", [dict(GOOD)], "t1", "Modus", "path"),
    ("write-mit-kosten-null", "enforce", [{**GOOD, "tags": ["write"], "cost": 0}], "t1", "Kosten", "path"),
    ("kein-manifest-eintrag", "enforce", [dict(GOOD)], "t-ohne-liste", "Manifest", "path"),
]


@pytest.mark.parametrize("label,mode,tools,tool_name,fragment,schema_field", _REFUSALS)
def test_t8_confirm_refuses_with_exit_two(
    monkeypatch, tmp_path, label, mode, tools, tool_name, fragment, schema_field, capsys
):
    _setup(monkeypatch, tmp_path, mode, tools, schema_field=schema_field)
    code = tgh_cli.main(["policy", "confirm", "srv1", tool_name])
    captured = capsys.readouterr()
    assert code == 2, label
    assert captured.out.strip() == "", label
    assert fragment in captured.err, (label, captured.err)
    assert captured.err.startswith("Die Policy-Datei ist fehlerhaft:"), (label, captured.err)


def test_t8_valid_rule_on_schema_field_is_accepted(tmp_path, monkeypatch, capsys):
    """Eine gültige Regel auf einem Schemafeld wird bestätigt (Königsweg)."""
    _setup(
        monkeypatch,
        tmp_path,
        "enforce",
        [{**GOOD, "rules": {"path": {"kind": "path_within", "value": "/data/workspace"}}}],
    )
    code = tgh_cli.main(["policy", "confirm", "srv1", "t1"])
    captured = capsys.readouterr()
    assert code == 0
    assert "bestätigt" in captured.out
    policy_path = (
        support_discover.paths_of(support.read_config(Path(tmp_path))).policy_dir
        / "srv1.yaml"
    )
    doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    entry = doc["tools"][0]
    assert len(entry["confirmed_sha256"]) == 64
    assert entry["confirmed_by"]
    assert entry["confirmed_at"].endswith("Z")
    assert entry["rules"] == {"path": {"kind": "path_within", "value": "/data/workspace"}}

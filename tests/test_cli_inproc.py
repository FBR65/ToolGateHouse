"""Abdeckungstests der Kommandozeile in Prozess (gleiche main()-Schnittstelle,
wie die Unterprozess-Runts in test_t72_t78): Exitcodes, Meldungen, Ausgaben."""

import hashlib
import sqlite3
import time
from pathlib import Path

import pytest
import support
import yaml
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    make_session,
    make_store,
    write_manifest_file,
    write_policy_yaml,
)

from toolgatehouse import cli as tgh_cli


@pytest.fixture
def tgh_env(tmp_path, monkeypatch):
    """CLI-Konfiguration über die echte Umgebungslesung (from_env)."""
    config = support.read_config(tmp_path)
    values = {
        "TGH_DB_PATH": config.db_path,
        "TGH_POLICY_DIR": config.policy_dir,
        "TGH_MANIFEST_PATH": config.manifest_path,
        "TGH_SERVERS_FILE": config.servers_file,
        "TGH_AUDIT_PATH": config.audit_path,
        "TGH_ANCHOR_PATH": config.anchor_path,
        "TGH_ANCHOR_URL": config.anchor_url,
        "TGH_SESSION_TTL_S": str(config.session_ttl_s),
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return config


def test_inproc_session_add_prints_session_and_token(tmp_path, tgh_env, capsys):
    code = tgh_cli.main(
        ["session", "add", "--subject", "bot", "--scopes", f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
         "--max-calls", "5", "--spend-limit", "10"]
    )
    assert code == 0
    out_lines = capsys.readouterr().out.strip().splitlines()
    token = out_lines[-1]
    assert len(token) == 64
    conn = sqlite3.connect(tgh_env.db_path)
    row = conn.execute(
        "SELECT token_sha256, subject, max_calls, spend_limit FROM sessions"
    ).fetchone()
    conn.close()
    assert row[0] == hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert row[1] == "bot" and row[2] == 5 and row[3] == 10.0


def test_inproc_session_revoke_prints_german_confirmation(tmp_path, tgh_env, capsys):
    store = make_store(tmp_path)
    _, session = make_session(store)
    code = tgh_cli.main(["session", "revoke", session.id])
    assert code == 0
    assert "widerrufen" in capsys.readouterr().out
    record = store.get_session(session.id)
    assert record is not None and record.expires_at < time.time()


def test_inproc_audit_verify_on_empty_file(tmp_path, tgh_env, capsys):
    (tmp_path / "audit.jsonl").touch()
    code = tgh_cli.main(["audit", "verify"])
    assert code == 0
    assert "gültig" in capsys.readouterr().out


def test_inproc_audit_verify_chain_and_anchor(tmp_path, tgh_env, capsys):
    """Kette erzeugen (Gateway), dann verify und verify --anchor über die CLI."""
    schema = support.simple_schema()
    write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("T", schema, {})}}),
    )
    gateway = support.make_gateway(tmp_path, manifest=support.make_manifest(schema=schema))
    _, session = make_session(make_store(tmp_path))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    code = tgh_cli.main(["audit", "verify"])
    assert code == 0
    assert "gültig" in capsys.readouterr().out
    code = tgh_cli.main(["audit", "verify", "--anchor"])
    assert code == 0
    assert "Anker deckt" in capsys.readouterr().out


def test_inproc_audit_verify_broken_chain_reports_false(tmp_path, tgh_env, capsys, monkeypatch):
    chain = tmp_path / "kaputt.jsonl"
    chain.write_text("kein json\n", encoding="utf-8")
    monkeypatch.setenv("TGH_AUDIT_PATH", str(chain))
    code = tgh_cli.main(["audit", "verify"])
    assert code == 1
    assert "lesen" in capsys.readouterr().err


def test_inproc_policy_confirm_then_status_round(tmp_path, tgh_env, capsys):
    schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
    write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("Lese Werkzeug", schema, {})}}),
    )
    write_policy_yaml(
        tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml", "enforce",
        [{"name": DEFAULT_TOOL, "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
          "tags": ["external"], "approval": False, "cost": 1, "rules": {}}],
    )
    assert tgh_cli.main(["policy", "confirm", DEFAULT_SERVER, DEFAULT_TOOL]) == 0
    doc = yaml.safe_load(
        (Path(tgh_env.policy_dir) / f"{DEFAULT_SERVER}.yaml").read_text(encoding="utf-8")
    )
    assert doc["tools"][0]["confirmed_sha256"]
    assert doc["tools"][0]["confirmed_by"]
    assert doc["tools"][0]["confirmed_at"].endswith("Z")
    assert tgh_cli.main(["policy", "status", DEFAULT_SERVER]) == 0
    assert "bestaetigt" in capsys.readouterr().out
    # Konfirmierte Regel ändern → veraltet (R10).
    policy_path = Path(tgh_env.policy_dir) / f"{DEFAULT_SERVER}.yaml"
    doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    doc["tools"][0]["rules"]["path"] = {"kind": "path_within", "value": "/data"}
    policy_path.write_text(
        yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    assert tgh_cli.main(["policy", "status", DEFAULT_SERVER]) == 0
    assert "veraltet" in capsys.readouterr().out


def test_inproc_policy_status_without_policy_lists_unbestaetigt(tmp_path, tgh_env, capsys):
    schema = {"type": "object", "properties": {}}
    write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("T", schema, {})}}),
    )
    assert tgh_cli.main(["policy", "status", DEFAULT_SERVER]) == 0
    out = capsys.readouterr().out
    assert "unbestaetigt" in out


def test_inproc_policy_confirm_missing_manifest_exits_2(tmp_path, tgh_env, capsys):
    write_policy_yaml(
        tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml", "enforce",
        [{"name": DEFAULT_TOOL, "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
          "tags": ["external"], "approval": False, "cost": 1, "rules": {}}],
    )
    code = tgh_cli.main(["policy", "confirm", DEFAULT_SERVER, DEFAULT_TOOL])
    assert code == 2
    err = capsys.readouterr().err
    assert "les" in err or "Manifest" in err
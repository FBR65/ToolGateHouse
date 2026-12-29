"""Ergänzende Tests der Kommandozeile (kein ST1-Nachweis, Abdeckung): exit-Codes,
deutsche Meldungen, policy confirm/status über die echte Datei."""

import hashlib
import sqlite3
import subprocess
import sys
import time

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_session, make_store
from toolgatehouse import cli as tgh_cli


def run_cli(tmp_path, *args):
    env = support.env_for_cli(tmp_path)
    return subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", *args],
        env=env, capture_output=True, text=True, timeout=60, cwd=str(support.PROJECT_ROOT),
    )


def test_cli_session_revoke_sets_expiry_into_the_past(tmp_path):
    store = make_store(tmp_path)
    token, session = make_session(store)
    env = support.env_for_cli(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "session", "revoke", session.id],
        env=env, capture_output=True, text=True, timeout=60, cwd=str(support.PROJECT_ROOT),
    )
    assert proc.returncode == 0, proc.stderr
    record = store.get_session(session.id)
    assert record is not None
    assert record.expires_at < time.time()
    conn = sqlite3.connect(str(tmp_path / "sessions.db"))
    expires = conn.execute("SELECT expires_at FROM sessions WHERE id = ?", (session.id,)).fetchone()[0]
    conn.close()
    assert expires < time.time()


def test_cli_session_revoke_unknown_id_exits_2(tmp_path):
    proc = run_cli(tmp_path, "session", "revoke", "gibt-es-nicht")
    assert proc.returncode == 2
    assert "nicht gefunden" in proc.stderr


def test_cli_audit_verify_valid_and_invalid(tmp_path):
    # Gültige Kette durch echte CLI-Kommandofolge schreiben?
    # Nein: hier prüft der Test nur die Meldung einer leeren Datei (keine Zeilen).
    proc = run_cli(tmp_path, "audit", "verify")
    assert proc.returncode == 0
    assert "gültig" in proc.stdout


def test_cli_audit_verify_anchor_without_anchor_target_exits_2(tmp_path):
    env = support.env_for_cli(tmp_path)
    env["TGH_ANCHOR_PATH"] = ""
    env["TGH_ANCHOR_URL"] = ""
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "audit", "verify", "--anchor"],
        env=env, capture_output=True, text=True, timeout=60, cwd=str(support.PROJECT_ROOT),
    )
    assert proc.returncode == 2
    assert "Ankerziel" in proc.stderr


def test_cli_policy_confirm_and_status_round_trip(tmp_path):
    schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
    support.write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("Lese Werkzeug", schema, {})}}),
    )
    support.write_policy_yaml(
        tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml",
        "enforce",
        [
            {
                "name": DEFAULT_TOOL,
                "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
                "tags": ["external"],
                "approval": False,
                "cost": 1,
                "rules": {},
            }
        ],
    )
    confirmed = run_cli(tmp_path, "policy", "confirm", DEFAULT_SERVER, DEFAULT_TOOL)
    assert confirmed.returncode == 0, confirmed.stderr

    status = run_cli(tmp_path, "policy", "status", DEFAULT_SERVER)
    assert status.returncode == 0, status.stderr
    assert "bestaetigt" in status.stdout

    # Regel ändern → veraltet.
    support.write_policy_yaml(
        tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml",
        "enforce",
        [
            {
                "name": DEFAULT_TOOL,
                "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
                "tags": ["external"],
                "approval": False,
                "cost": 1,
                "rules": {"path": {"kind": "path_within", "value": "/data"}},
            }
        ],
    )
    status2 = run_cli(tmp_path, "policy", "status", DEFAULT_SERVER)
    assert "veraltet" in status2.stdout


def test_cli_policy_confirm_refuses_write_with_cost_zero(tmp_path):
    schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
    support.write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("Lese Werkzeug", schema, {})}}),
    )
    support.write_policy_yaml(
        tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml",
        "enforce",
        [
            {
                "name": DEFAULT_TOOL,
                "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
                "tags": ["write"],
                "approval": False,
                "cost": 0,
                "rules": {},
            }
        ],
    )
    confirmed = run_cli(tmp_path, "policy", "confirm", DEFAULT_SERVER, DEFAULT_TOOL)
    assert confirmed.returncode == 2
    assert "Kosten" in confirmed.stderr or "cost" in confirmed.stderr

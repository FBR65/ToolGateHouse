"""T36 (R35): token add gibt das Token einmal aus; die Datei trägt nur den sha256."""

from __future__ import annotations

import os

from support_approval import run_cli, token_sha


def test_t36_token_add_prints_token_and_stores_only_hash(tmp_path):
    result = run_cli(tmp_path, "token", "add", "--subject", "frank", "--role", "approve")
    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    token = lines[-1]
    assert len(token) == 64
    assert int(token, 16) >= 0

    token_file = tmp_path / "approval-tokens.yaml"
    mode = os.stat(token_file).st_mode & 0o777
    assert mode == 0o600
    text = token_file.read_text(encoding="utf-8")
    assert token not in text  # das Klartext-Token steht nie in der Datei
    assert token_sha(token) in text
    assert "approve" in text
    assert "frank" in text


def test_t36_issued_token_is_accepted_and_other_is_not(tmp_path):
    """Das ausgegebene Token wird angenommen; ein anderes endet ohne Rolle (R35)."""
    result = run_cli(tmp_path, "token", "add", "--subject", "frank", "--role", "approve")
    token = result.stdout.splitlines()[-1]

    from toolgatehouse.approval import read_tokens, resolve_token

    tokens = read_tokens(str(tmp_path / "approval-tokens.yaml"))
    found = resolve_token(tokens, token)
    assert found == ("frank", "approve")
    assert resolve_token(tokens, "e" * 64) is None
    assert resolve_token(tokens, "") is None


def test_t36_wrong_role_and_bad_subject_are_refused(tmp_path):
    """Eine Rolle ausser der Aufzählung wird mit Exitcode 2 verweigert (R58)."""
    result = run_cli(tmp_path, "token", "add", "--subject", "x", "--role", "kaenzler")
    assert result.returncode == 2
    assert "Rolle" in result.stderr or "rolle" in result.stderr.lower()
    assert not (tmp_path / "approval-tokens.yaml").exists()


def test_t36_file_holds_all_roles_after_three_issued_tokens(tmp_path):
    for subject, role in [("a", "gateway"), ("b", "approve"), ("c", "read")]:
        assert run_cli(tmp_path, "token", "add", "--subject", subject, "--role", role).returncode == 0
    from toolgatehouse.approval import read_tokens

    tokens = read_tokens(str(tmp_path / "approval-tokens.yaml"))
    roles = {entry["role"] for entry in tokens}
    subjects = {entry["subject"] for entry in tokens}
    assert roles == {"gateway", "approve", "read"}
    assert subjects == {"a", "b", "c"}
    mode = os.stat(tmp_path / "approval-tokens.yaml").st_mode & 0o777
    assert mode == 0o600

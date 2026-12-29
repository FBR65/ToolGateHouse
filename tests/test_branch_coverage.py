"""Abdeckungstests verbleibender Zweige: Schatten-Budget, Freigabe-Störung beim
Verbrauch, CLI-Fehlerpfade (Exitcode 2) und Anker-Mehrsegnemente-Zweige."""


import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    FakeApprovals,
    make_gateway,
    make_session,
    make_store,
    simple_policy,
)

from toolgatehouse import cli as tgh_cli


def test_shadow_budget_when_call_limit_exhausted(tmp_path):
    """R18, R26: der ausgeführte Schattenaufruf bucht den Zähler; kein Treffer ergibt budget."""
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", approval=True, cost=1.0)}
    gateway = make_gateway(tmp_path, policies=policies, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=1, spend_limit=10.0)
    first = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert first.code == "shadow_denied"
    second = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert second.code == "budget"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    denied = [line for line in lines if line["decision"] == "denied"]
    assert denied[-1]["reason"] == "budget"


def test_shadow_denied_budget_when_spend_exhausted_and_expired_rejects(tmp_path):
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", approval=True, cost=2.0)}
    gateway = make_gateway(tmp_path, policies=policies, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=10, spend_limit=2.0)
    first = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert first.code == "shadow_denied"
    second = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert second.code == "budget"
    # Abgelaufene Sitzung: session_expired ist eine nicht ausgeführte Klasse.
    import time as _time

    store.revoke_session(session.id, _time.time())
    record = store.get_session(session.id)
    assert record is not None
    result = gateway.call(record, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "session_expired"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    denied = [line for line in lines if line["decision"] == "denied"]
    assert denied[-1]["reason"] == "session_expired"


def test_approval_unreachable_at_consume(tmp_path):
    """R49: scheitert der Verbrauch, endet der Aufruf ohne Ausführung."""
    class FlakyClient(FakeApprovals):
        def consume(self, request_id: str) -> str:
            raise support.tgh_core.ApprovalUnreachable("Dienst brach beim Verbrauch")

    client = FlakyClient(initial_state="granted")
    policies = {DEFAULT_SERVER: simple_policy(approval=True, cost=1.0)}
    gateway = make_gateway(
        tmp_path, policies=policies, approvals=client, executor=support.SpyExecutor()
    )
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=10.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "approval_unreachable"
    assert not [line for line in support.read_audit(tmp_path / "audit.jsonl")
                if line["decision"] == "allowed"]


def test_digest_mismatch_from_service_is_unreachable(tmp_path):
    approvals = FakeApprovals(digest_override="0" * 32)
    policies = {DEFAULT_SERVER: simple_policy(approval=True, cost=1.0)}
    gateway = make_gateway(
        tmp_path, policies=policies, approvals=approvals, executor=support.SpyExecutor()
    )
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=10.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "approval_unreachable"
    assert not [line for line in support.read_audit(tmp_path / "audit.jsonl")
                if line["decision"] == "allowed"]


def test_cli_broken_environment_exits_2(tmp_path, monkeypatch, capsys):
    support.read_config(tmp_path)
    monkeypatch.setenv("TGH_DB_PATH", str(tmp_path / "sessions.db"))
    monkeypatch.setenv("TGH_MAX_CALLS", "zwanzig")
    code = tgh_cli.main(["session", "add", "--subject", "b", "--scopes", "x"])
    assert code == 2
    assert "Zahl" in capsys.readouterr().err


def test_cli_confirm_without_policy_file_exits_2(tmp_path, monkeypatch, capsys):
    import json as _json

    (tmp_path / "manifest.json").write_text(
        _json.dumps({"servers": []}), encoding="utf-8"
    )
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(tmp_path / "manifest.json"))
    monkeypatch.setenv("TGH_POLICY_DIR", str(tmp_path / "policies"))
    code = tgh_cli.main(["policy", "confirm", DEFAULT_SERVER, DEFAULT_TOOL])
    assert code == 2
    assert "Policy-Datei" in capsys.readouterr().err


def test_cli_broken_yaml_names_line_and_exits_2(tmp_path, monkeypatch, capsys):
    import json as _json

    (tmp_path / "manifest.json").write_text(
        _json.dumps({"servers": []}), encoding="utf-8"
    )
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml").write_text(
        "mode: [kaputt\n", encoding="utf-8"
    )
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(tmp_path / "manifest.json"))
    monkeypatch.setenv("TGH_POLICY_DIR", str(tmp_path / "policies"))
    code = tgh_cli.main(["policy", "status", DEFAULT_SERVER])
    assert code == 2
    err = capsys.readouterr().err
    assert "YAML" in err and "line" in err  # die Meldung nennt die Stelle

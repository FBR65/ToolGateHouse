"""T9: Unbekanntes Werkzeug ergibt not_allowlisted, fehlende Policy policy_missing (R6, R13, R15)."""

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store


def test_t09_unknown_tool_not_allowlisted(tmp_path):
    gateway = make_gateway(tmp_path)
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, "fremd", {})
    assert result.ok is False
    assert result.code == "not_allowlisted"
    assert result.request_id == ""


def test_t09_policy_missing_for_unknown_server(tmp_path):
    gateway = make_gateway(tmp_path)
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, "fremd", DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "policy_missing"
    assert result.text  # deutscher Text vorhanden (R15)


def test_t09_denial_line_written_and_executor_never_called(tmp_path):
    executor = support.SpyExecutor()
    gateway = make_gateway(tmp_path, executor=executor)
    _, session = make_session(make_store(tmp_path))
    gateway.call(session, DEFAULT_SERVER, "fremd", {})
    assert executor.calls == []
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "denied"]
    denied = lines[-1]
    assert denied["reason"] == "not_allowlisted"
    assert denied["server"] == DEFAULT_SERVER
    assert denied["tool"] == "fremd"
    assert denied["result"] == ""

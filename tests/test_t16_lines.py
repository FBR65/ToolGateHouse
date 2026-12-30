"""T16, T17, T61: Audit-Zeilen, Werkzeugfehler und Kern schreibt tool_result (R14, R19, R49)."""

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store


def test_t16_allowed_call_writes_allowed_and_tool_result(tmp_path):
    gateway = make_gateway(tmp_path, executor=support.SpyExecutor(result={"x": 1}))
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is True
    lines = support.read_audit(tmp_path / "audit.jsonl")
    # Erster Aufruf der Sitzung: session_start kommt hinzu.
    assert [line["decision"] for line in lines] == [
        "session_start", "allowed", "tool_result", "evidence"
    ]
    allowed = lines[1]
    assert allowed["server"] == DEFAULT_SERVER and allowed["tool"] == DEFAULT_TOOL
    tool_result = lines[2]
    assert tool_result["result"] == "ok"
    assert tool_result["session"] == session.id


def test_t16_second_call_has_no_session_start(tmp_path):
    gateway = make_gateway(tmp_path)
    _, session = make_session(make_store(tmp_path))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines].count("session_start") == 1


def test_t16_denied_call_writes_one_line_and_runs_nothing(tmp_path):
    executor = support.SpyExecutor()
    gateway = make_gateway(tmp_path, executor=executor)
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, "fremd", {})
    assert result.ok is False
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "denied"]
    assert executor.calls == []


def test_t17_tool_error_writes_result_line_and_books_counters(tmp_path):
    executor = support.SpyExecutor(error=RuntimeError("Werkzeug abgestürzt"))
    gateway = make_gateway(tmp_path, executor=executor)
    store = make_store(tmp_path)
    _, session = make_session(store)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "tool_error"
    assert "Werkzeug abgestürzt" in result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    tool_result = [line for line in lines if line["decision"] == "tool_result"][-1]
    assert tool_result["decision"] == "tool_result"
    assert "Werkzeug abgestürzt" in tool_result["result"]
    # Zähler sind gestiegen (R19).
    record = store.get_session(session.id)
    assert record is not None
    assert record.calls == 1


def test_t61_core_calls_executor_and_writes_tool_result_itself(tmp_path):
    """R63/R52: Kern ruft den übergebenen Ausführer; die tool_result-Zeile
    schreibt der Kern erst nach der Rückkehr des Ausführers."""
    observed: list[str] = []

    def during_execution(server: str, tool: str, args: dict) -> None:
        # Beim Ausführen steht die allowed-Zeile, doch noch keine tool_result-Zeile.
        decisions = [
            line["decision"] for line in support.read_audit(tmp_path / "audit.jsonl")
        ]
        assert "allowed" in decisions
        assert "tool_result" not in decisions
        observed.append("executed-after-allowed")

    executor = support.SpyExecutor(on_call=during_execution, result={"ok": True})
    gateway = make_gateway(tmp_path, executor=executor)
    _, session = make_session(make_store(tmp_path))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert executor.calls == [(DEFAULT_SERVER, DEFAULT_TOOL, {})]
    assert observed == ["executed-after-allowed"]
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines][-3:] == ["allowed", "tool_result", "evidence"]

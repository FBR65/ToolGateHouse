"""T54 und T56: Zeitlimit des Werkzeugaufrufs und Kürzung des Fehlertexts (R66, R43)."""

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store


def test_t54_timeout_is_tool_error_with_text_and_booked_counter(tmp_path):
    executor = support.SpyExecutor(sleep_s=0.5)
    gateway = make_gateway(
        tmp_path,
        config=support.read_config(tmp_path, tool_timeout_s=0.05),
        executor=executor,
    )
    store = make_store(tmp_path)
    _, session = make_session(store)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "tool_error"
    assert "Zeitüberschreitung" in result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    tool_result = [line for line in lines if line["decision"] == "tool_result"][-1]
    assert tool_result["decision"] == "tool_result"
    assert "Zeitüberschreitung" in tool_result["result"]
    record = store.get_session(session.id)
    assert record is not None
    assert record.calls == 1


def test_t56_long_error_text_truncated_in_tool_result_line(tmp_path):
    executor = support.SpyExecutor(error=RuntimeError("F" * 300))
    gateway = make_gateway(tmp_path, executor=executor)
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "tool_error"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    tool_result = [line for line in lines if line["decision"] == "tool_result"][-1]
    text = tool_result["result"]
    assert len(text) <= 240  # 200 Zeichen plus Hinweis (Entscheidung, siehe EVIDENCE)
    assert text.count("F") < 300
    assert text.startswith("tool_error: FFF")
    assert "gekürzt" in text
    assert "312" in text  # Hinweis nennt die Gesamtlänge inkl. Präfix

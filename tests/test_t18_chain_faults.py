"""T18 und T44: Schreibfehler der allowed- und der tool_result-Zeile (R48, R49)."""

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, FakeApprovals, FaultySink, make_gateway, make_session, make_session as _mk, make_store, simple_policy
from toolgatehouse import audit as tgh_audit
from toolgatehouse.core import LineWriteFailed


def _approval_setup(tmp_path, *, auditor):
    approvals = FakeApprovals(granted=True)
    policies = {DEFAULT_SERVER: simple_policy(approval=True, cost=1.0, tags=())}
    gateway = make_gateway(
        tmp_path, policies=policies, approvals=approvals, auditor=auditor,
        executor=support.SpyExecutor(result={"done": 1}),
    )
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=10.0)
    return gateway, session, approvals, store


def test_t18_allowed_line_write_fails_after_consume(tmp_path):
    sink = FaultySink(str(tmp_path / "audit.jsonl"), anchor_path=str(tmp_path / "anchor.jsonl"),
                      fail_lines=("allowed",))
    gateway, session, approvals, store = _approval_setup(tmp_path, auditor=sink)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "audit_failed"
    # Der Ausführer läuft nicht.
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert not [line for line in lines if line["decision"] in ("allowed", "tool_result")]
    # Die Freigabe ist verbraucht (R49).
    assert len(approvals.consumed) == 1
    record = store.get_session(session.id)
    assert record is not None
    assert record.calls == 1


def test_t44_tool_result_line_write_fails_chain_ends_without_partner(tmp_path):
    sink = FaultySink(str(tmp_path / "audit.jsonl"), anchor_path=str(tmp_path / "anchor.jsonl"),
                      fail_lines=("tool_result",))
    gateway = make_gateway(
        tmp_path, auditor=sink, executor=support.SpyExecutor(result={"done": 1})
    )
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    # Der Aufrufer erhält das Ergebnis des Ausführers (R49).
    assert result.ok is True
    assert result.value == {"done": 1}
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "allowed"]
    # audit verify meldet falsch: allowed ohne Partner (R48).
    ok, message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
    assert ok is False
    assert message

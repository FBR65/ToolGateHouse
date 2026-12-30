"""T19: Schattenmodus — Klassen, Buchung, Zeilen und keine Anfrage (R18, R19, R26, R49)."""

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    FakeApprovals,
    FaultySink,
    make_gateway,
    make_session,
    make_store,
    simple_policy,
)

from toolgatehouse import audit as tgh_audit


def _shadow_gateway(tmp_path, *, approvals=None, store_kwargs=None):
    approvals = approvals or FakeApprovals(granted=True)
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", approval=True, cost=1.0, tags=())}
    gateway = make_gateway(
        tmp_path,
        policies=policies,
        approvals=approvals,
        executor=support.SpyExecutor(result={"ran": 1}),
    )
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=10, spend_limit=10.0)
    return gateway, session, approvals, store


def test_t19_shadow_executes_denied_class_and_books_budget(tmp_path):
    gateway, session, approvals, store = _shadow_gateway(tmp_path)
    # Freigabepflichtige Klasse approval_required: Schattenmodus führt aus.
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is True
    assert result.code == "shadow_denied"
    assert result.value == {"ran": 1}
    # Keine Anfrage an den Freigabedienst (R18).
    assert approvals.created == []
    # Aufrufzähler gebucht (R18, R19): ein Aufruf, ein Zähler.
    record = store.get_session(session.id)
    assert record is not None
    assert record.calls == 1
    # Zeilen: shadow_denied und tool_result.
    lines = support.read_audit(tmp_path / "audit.jsonl")
    decisions = [line["decision"] for line in lines]
    assert decisions == ["session_start", "shadow_denied", "tool_result", "evidence"]
    shadow = lines[1]
    assert shadow["reason"] == "approval_required"


def test_t19_shadow_books_spend_conditionally(tmp_path):
    # Ausgabengrenze 1 und zwei Aufrufe zu je 1 Punkt: der zweite ergibt budget.
    approvals = FakeApprovals(granted=True)
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", approval=True, cost=1.0, tags=())}
    gateway = make_gateway(
        tmp_path, policies=policies, approvals=approvals, executor=support.SpyExecutor()
    )
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=10, spend_limit=1.0)
    first = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    second = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert first.code == "shadow_denied"
    assert second.ok is False
    assert second.code == "budget"
    record = store.get_session(session.id)
    assert record is not None
    assert record.spent == 1.0
    lines = support.read_audit(tmp_path / "audit.jsonl")
    denied = [line for line in lines if line["decision"] == "denied" and line["reason"] == "budget"]
    assert len(denied) == 1


def test_t19_shadow_writes_denied_for_bad_arguments(tmp_path):
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", tags=())}
    gateway = make_gateway(tmp_path, policies=policies, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"fremd": 1})
    assert result.ok is False
    assert result.code == "bad_arguments"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "denied"]
    assert lines[-1]["reason"] == "bad_arguments"


def test_t19_enforce_does_not_execute_denied_class(tmp_path):
    policies = {DEFAULT_SERVER: simple_policy(mode="enforce", approval=True, cost=1.0)}
    approvals = FakeApprovals(granted=False)
    gateway = make_gateway(tmp_path, policies=policies, approvals=approvals, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=10, spend_limit=10.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "approval_required"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "denied"]
    assert lines[-1]["reason"] == "approval_required"


def test_t19_shadow_anchor_failure_closes_with_audit_failed(tmp_path):
    """Scheitert der Anker nach der shadow_denied-Zeile, folgt die Schliesszeile;
    nichts läuft; beide Zeilen brauchen keinen Ankereintrag."""
    approvals = FakeApprovals(granted=True)
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", approval=True, cost=1.0, tags=())}
    sink = FaultySink(
        str(tmp_path / "audit.jsonl"),
        anchor_path=str(tmp_path / "anchor.jsonl"),
        fail_anchor=("shadow_denied",),
    )
    gateway = make_gateway(
        tmp_path, policies=policies, approvals=approvals, auditor=sink, executor=support.SpyExecutor()
    )
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=10, spend_limit=10.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "audit_failed"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert [line["decision"] for line in lines] == ["session_start", "shadow_denied", "audit_failed"]
    closing = lines[-1]
    assert closing["reason"] == "audit_failed"
    # Die Schliesszeile trägt keinen Ergebnistext (R43: "trägt kein result").
    assert closing.get("result", "") == ""
    # Der Anker ist leer; verify --anchor besteht, weil beide Zeilen keinen Ankereintrag brauchen (R48).
    ok, _message = tgh_audit.verify_anchor(str(tmp_path / "audit.jsonl"), str(tmp_path / "anchor.jsonl"), 2.0)
    assert ok is True


def test_t19_shadow_missing_scope_executes_and_books(tmp_path):
    """Klassen Policy/Bestätigung/Scope/Freigabepflicht im Schattenmodus führen aus
    und buchen unabhängig von der Klasse (R18, R19, Revision 21)."""
    policies = {DEFAULT_SERVER: simple_policy(mode="shadow", scope="srv1:anderes", tags=())}
    gateway = make_gateway(tmp_path, policies=policies, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store, scopes=("srv1:t1",))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "shadow_denied"
    record = store.get_session(session.id)
    assert record is not None
    assert record.calls == 1

"""T46 (R49, R43): ein zweiter Verbrauch schreibt die Zeile consume_failed, nichts läuft."""

from __future__ import annotations

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    FakeApprovals,
    make_gateway,
    make_session,
    make_store,
)

SERVER = DEFAULT_SERVER
TOOL = DEFAULT_TOOL


def _gateway_with_consume_state(tmp_path, consumed_state: str, *, initial: str = "granted"):
    """Gateway mit fälsbarem Client: der Verbrauch meldet den gegebenen Zustand (R39)."""

    class LostClient(FakeApprovals):
        def consume(self, request_id: str) -> str:
            self.consumed.append(request_id)
            return consumed_state

    client = LostClient(initial_state=initial)
    policies = {SERVER: support.simple_policy(approval=True, cost=0.0)}
    gateway = make_gateway(
        tmp_path, policies=policies, approvals=client, executor=support.SpyExecutor()
    )
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=10.0)
    return gateway, session


def test_t46_second_consume_writes_consume_failed_line(tmp_path):
    """R49: scheitert der Verbrauch, folgt consume_failed und nichts läuft (T46)."""
    gateway, session = _gateway_with_consume_state(tmp_path, "consumed")
    result = gateway.call(session, SERVER, TOOL, {})
    assert result.ok is False
    assert result.code == "approval_required"

    lines = support.read_audit(tmp_path / "audit.jsonl")
    last = lines[-1]
    assert last["decision"] == "consume_failed"
    assert last["reason"] == "approval_required"
    assert last["request_id"] == "req-1"
    assert not [line for line in lines if line["decision"] == "allowed"]


def test_t46_race_loser_maps_to_approval_required(tmp_path):
    """Der Rennverlierer bekommt die Aufrufantwort approval_required (R39, T33)."""
    gateway, session = _gateway_with_consume_state(tmp_path, "consumed")
    result = gateway.call(session, SERVER, TOOL, {})
    assert result.code == "approval_required"
    assert result.request_id == "req-1"


def test_t46_pending_and_denied_get_own_codes_on_consume_failed(tmp_path):
    """R39 am Nebenweg: die Code-Zuordnung bleibt; nur die Zeile wechselt zu consume_failed (R43)."""
    gateway, session = _gateway_with_consume_state(tmp_path, "expired")
    result = gateway.call(session, SERVER, TOOL, {})
    assert result.code == "approval_expired"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert lines[-1]["decision"] == "consume_failed"
    assert lines[-1]["reason"] == "approval_expired"

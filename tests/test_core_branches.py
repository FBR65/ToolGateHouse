"""Abdeckungstests weiterer Kernzweige: Nichtregel-Regeln, Freigabe-Zuordnung,
Schatten-Budget, Manifest-Sonderform, URL ohne Host (R7, R13, R18, R29, R58)."""

import pytest
import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    make_gateway,
    make_manifest,
    make_session,
    make_store,
    simple_policy,
)

from toolgatehouse import core as tgh


def test_rule_field_missing_from_args_is_bad_arguments(tmp_path):
    rules = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    policy = simple_policy(rules=rules)
    schema = support.simple_schema()
    gateway = support.make_gateway(
        tmp_path, manifest=support.make_manifest(schema=schema), policies={DEFAULT_SERVER: policy}
    )
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=5.0)
    # Schema und Regel kennen path; der Aufruf verzichtet darauf.
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "bad_arguments"
    assert "findet kein Argument" in result.text


def test_definition_missing_in_manifest_is_not_allowlisted(tmp_path):
    """Ein Werkzeug mit Regeln, aber ohne Manifest-Eintrag, ist nicht gelistet."""
    policy = simple_policy()
    gateway = support.make_gateway(
        tmp_path,
        manifest=support.make_manifest(server_id="anderes", tool=DEFAULT_TOOL),
        policies={DEFAULT_SERVER: policy},
    )
    store = make_store(tmp_path)
    _, session = make_session(store)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "not_allowlisted"


def test_schema_without_properties_rejects_any_args(tmp_path):
    schema = {"type": "object"}  # keine Aufzählung unter properties (R13, A1)
    gateway = support.make_gateway(
        tmp_path, manifest=support.make_manifest(schema=schema)
    )
    store = make_store(tmp_path)
    _, session = make_session(store)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"x": 1})
    assert result.code == "bad_arguments"
    ok = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert ok.ok is True


def test_approval_consume_states_map_to_codes(tmp_path):
    """R39-Zuordnung: pending/consumed → approval_required, denied → approval_denied,
    expired → approval_expired."""
    for consumed, expected in [
        ("pending", "approval_required"),
        ("consumed", "approval_required"),
        ("denied", "approval_denied"),
        ("expired", "approval_expired"),
    ]:
        fresh = tmp_path / consumed
        fresh.mkdir()
        class _Client(support.FakeApprovals):
            def consume(self, request_id: str) -> str:
                self.consumed.append(request_id)
                return consumed  # noqa: B023 — frische Klasse je Schleifendurchlauf
        client = _Client(initial_state="granted")
        policies = {DEFAULT_SERVER: simple_policy(approval=True, cost=1.0)}
        gateway = make_gateway(
            fresh, policies=policies, approvals=client, executor=support.SpyExecutor()
        )
        store = make_store(fresh)
        _, session = make_session(store, spend_limit=10.0)
        result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
        assert result.code == expected, consumed


def test_approval_denied_at_create_is_not_executed(tmp_path):
    approvals = support.FakeApprovals(initial_state="denied")
    policies = {DEFAULT_SERVER: simple_policy(approval=True, cost=1.0)}
    gateway = make_gateway(tmp_path, policies=policies, approvals=approvals, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=10.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "approval_denied"


def test_approval_unreachable_maps_to_code_and_denied_line(tmp_path):
    approvals = support.FakeApprovals(unreachable=True)
    policies = {DEFAULT_SERVER: simple_policy(approval=True, cost=1.0)}
    gateway = make_gateway(tmp_path, policies=policies, approvals=approvals, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=10.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "approval_unreachable"
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert lines[-1]["reason"] == "approval_unreachable"


def test_policy_invalid_marker_denies_calls(tmp_path):
    from toolgatehouse.core import PolicyError

    policies = {DEFAULT_SERVER: PolicyError(server_id=DEFAULT_SERVER, message="Zeile 2: kaputt.")}
    gateway = make_gateway(tmp_path, policies=policies)
    store = make_store(tmp_path)
    _, session = make_session(store)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "policy_invalid"


def test_url_without_host_is_rejected(tmp_path):
    with pytest.raises(tgh.ToolGateError) as exc:
        tgh._url_host("mailto:/nur-ein-pfad")
    assert "Host" in exc.value.message


def test_no_tool_argument_in_rule_reports_missing(tmp_path):
    rules = {"to": {"kind": "domain_allow", "value": ["example.com"]}}
    policy = simple_policy(rules=rules)
    schema = support.simple_schema()
    gateway = support.make_gateway(
        tmp_path, manifest=make_manifest(schema=schema), policies={DEFAULT_SERVER: policy}
    )
    store = make_store(tmp_path)
    _, session = make_session(store, spend_limit=5.0)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "bad_arguments"

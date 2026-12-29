"""T20: Trifecta-Meldung in der session_start-Zeile (R20)."""

import support
from support import (
    DEFAULT_SCOPE,
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    make_gateway,
    make_session,
    make_store,
    simple_policy,
)

from toolgatehouse.core import PolicyServer

TOOL2 = "t2"
SCOPE2 = f"{DEFAULT_SERVER}:{TOOL2}"
TOOL3 = "t3"
SCOPE3 = f"{DEFAULT_SERVER}:{TOOL3}"


def _policies(tools: dict) -> dict:
    return {DEFAULT_SERVER: PolicyServer(server_id=DEFAULT_SERVER, mode="enforce", tools=tools)}


def _session(tmp_path, *, scopes):
    store = make_store(tmp_path)
    _, session = make_session(store, scopes=scopes)
    return session


def test_t20_three_tags_raise_trifecta(tmp_path):
    tools = {
        DEFAULT_TOOL: simple_policy(tags=("private",), scope=DEFAULT_SCOPE).tools[DEFAULT_TOOL],
        TOOL2: simple_policy(tags=("untrusted",), scope=SCOPE2).tools[DEFAULT_TOOL],
        TOOL3: simple_policy(tags=("external",), scope=SCOPE3).tools[DEFAULT_TOOL],
    }
    manifest = support.make_manifest_multi(
        DEFAULT_SERVER, {DEFAULT_TOOL: support.simple_schema(), TOOL2: support.simple_schema(), TOOL3: support.simple_schema()}
    )
    gateway = make_gateway(tmp_path, manifest=manifest, policies=_policies(tools))
    session = _session(tmp_path, scopes=(DEFAULT_SCOPE, SCOPE2, SCOPE3))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    lines = support.read_audit(tmp_path / "audit.jsonl")
    first = lines[0]
    assert first["decision"] == "session_start"
    assert first["reason"] == "trifecta: true"
    assert first["server"] == ""
    assert first["tool"] == ""


def test_t20_two_tags_no_trifecta(tmp_path):
    tools = {
        DEFAULT_TOOL: simple_policy(tags=("private",), scope=DEFAULT_SCOPE).tools[DEFAULT_TOOL],
        TOOL2: simple_policy(tags=("untrusted",), scope=SCOPE2).tools[DEFAULT_TOOL],
    }
    manifest = support.make_manifest_multi(
        DEFAULT_SERVER, {DEFAULT_TOOL: support.simple_schema(), TOOL2: support.simple_schema()}
    )
    gateway = make_gateway(tmp_path, manifest=manifest, policies=_policies(tools))
    session = _session(tmp_path, scopes=(DEFAULT_SCOPE, SCOPE2, SCOPE3))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert lines[0]["decision"] == "session_start"
    assert lines[0]["reason"] == "trifecta: false"


def test_t20_unreachable_tools_do_not_count(tmp_path):
    tools = {
        DEFAULT_TOOL: simple_policy(tags=("untrusted",), scope=DEFAULT_SCOPE).tools[DEFAULT_TOOL],
        TOOL2: simple_policy(
            tags=("external", "private"), scope="srv1:fremd"
        ).tools[DEFAULT_TOOL],
    }
    manifest = support.make_manifest_multi(
        DEFAULT_SERVER, {DEFAULT_TOOL: support.simple_schema(), TOOL2: support.simple_schema()}
    )
    gateway = make_gateway(tmp_path, manifest=manifest, policies=_policies(tools))
    session = _session(tmp_path, scopes=(DEFAULT_SCOPE,))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert lines[0]["reason"] == "trifecta: false"

"""T10: Unbestätigtes Werkzeug, fehlender Scope, Stern im Scope (R12, R13)."""

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    DEFAULT_SCOPE,
    make_gateway,
    make_session,
    make_store,
    simple_policy,
)


def test_t10_unconfirmed_tool_is_refused(tmp_path):
    gateway = make_gateway(tmp_path, policies={DEFAULT_SERVER: simple_policy(confirmed=False)})
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "unconfirmed"


def test_t10_missing_scope_is_missing_scope(tmp_path):
    gateway = make_gateway(tmp_path)
    _, session = make_session(make_store(tmp_path), scopes=("anders:tool",))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "missing_scope"


def test_t10_star_in_session_scope_matches_nothing(tmp_path):
    gateway = make_gateway(tmp_path)
    _, session = make_session(make_store(tmp_path), scopes=("*",))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "missing_scope"


def test_t10_scope_match_by_exact_string(tmp_path):
    """Negativabgrenzung: exakte Gleichheit, kein Muster."""
    gateway = make_gateway(
        tmp_path,
        policies={DEFAULT_SERVER: simple_policy(scope="srv1:lese:*")},
    )
    _, session = make_session(make_store(tmp_path), scopes=("srv1:lese:*",))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    # Der Scope ist exakt gleich; ohne Treffer wäre der Code missing_scope.
    assert result.code != "missing_scope"


def test_t10_stale_confirmation_is_policy_stale(tmp_path):
    policy = simple_policy()
    stale = support.simple_policy(definition_sha256="0" * 64)  # anderer Hash als Manifest "d"*64
    gateway = make_gateway(tmp_path, policies={DEFAULT_SERVER: stale})
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.code == "policy_stale"

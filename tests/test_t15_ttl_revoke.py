"""T15 und T74: Sitzungsfrist und Widerruf (R24, R67)."""

import time

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store


def _setup(tmp_path):
    gateway = make_gateway(tmp_path, executor=support.SpyExecutor())
    store = make_store(tmp_path)
    return gateway, store


def test_t15_call_after_ttl_is_session_expired(tmp_path):
    gateway, store = _setup(tmp_path)
    _, session = make_session(store, ttl_s=0.05)
    time.sleep(0.15)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "session_expired"


def test_t15_session_still_valid_after_short_wait(tmp_path):
    gateway, store = _setup(tmp_path)
    _, session = make_session(store, ttl_s=3600.0)
    time.sleep(0.05)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is True


def test_t74_after_revoke_every_call_is_expired(tmp_path):
    gateway, store = _setup(tmp_path)
    token, session = make_session(store)
    assert store.revoke_session(session.id, time.time())
    fresh = store.get_session(session.id)
    assert fresh is not None and fresh.expires_at < time.time()
    result = gateway.call(fresh, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "session_expired"

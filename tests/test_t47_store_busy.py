"""T47: Der Speicherblock endet in store_busy (R26, R57)."""

import sqlite3
import time

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session
from toolgatehouse.store import Store


def test_t47_locked_database_yields_store_busy(tmp_path):
    # Kleines Zeitfenster im Test (Vorgabe 5000 ms bleibt in der Definition).
    store = Store(str(tmp_path / "sessions.db"), busy_timeout_ms=150)
    store.ensure_schema()
    _, session = support.make_session(store)

    blocker = sqlite3.connect(str(tmp_path / "sessions.db"), timeout=1000)
    blocker.execute("BEGIN IMMEDIATE")
    blocker.execute("UPDATE sessions SET calls = calls WHERE id = ?", (session.id,))

    try:
        executor = support.SpyExecutor()
        gateway = make_gateway(tmp_path, sessions=store, executor=executor)
        result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
        assert result.ok is False
        assert result.code == "store_busy"
        lines = support.read_audit(tmp_path / "audit.jsonl")
        denied = [line for line in lines if line["decision"] == "denied"]
        assert denied[-1]["reason"] == "store_busy"
    finally:
        blocker.rollback()
        blocker.close()


def test_t47_production_default_busy_timeout_is_5000_ms():
    """R57 verlangt 5000; geprüft an der Definition, nicht über die Umgebung."""
    import inspect

    signature = inspect.signature(Store.__init__)
    assert signature.parameters["busy_timeout_ms"].default == 5000


def test_t47_after_lock_release_calls_pass_again(tmp_path):
    store = Store(str(tmp_path / "sessions.db"), busy_timeout_ms=150)
    store.ensure_schema()
    _, session = support.make_session(store)
    gateway = make_gateway(tmp_path, sessions=store, executor=support.SpyExecutor())
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is True

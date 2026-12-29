"""Ergänzende Tests der Ablage (kein ST1-Nachweis): Persistenz, Schema, Freigaben-Tabelle."""

import sqlite3
import time

import support
from support import make_store


class FakeSession:
    pass


def store_table_names(tmp_path) -> set[str]:
    make_store(tmp_path)
    conn = sqlite3.connect(str(tmp_path / "sessions.db"))
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    return names


def test_store_has_sessions_and_approvals(tmp_path) -> None:
    names = store_table_names(tmp_path)
    assert "sessions" in names
    assert "approvals" in names


def test_wal_is_switched_on(tmp_path):
    make_store(tmp_path)
    conn = sqlite3.connect(str(tmp_path / "sessions.db"))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()
    assert mode.lower() == "wal"


def test_sessions_survive_a_reconnect(tmp_path):
    store = make_store(tmp_path)
    token_sha = "a" * 64
    session_id = store.create_session(
        subject="bot",
        scopes=("srv1:t1",),
        max_calls=5,
        spend_limit=3.5,
        token_sha256=token_sha,
        ttl_s=600.0,
        now=time.time() - 10,
    )
    fresh = support.tgh_store.Store(str(tmp_path / "sessions.db"))
    record = fresh.get_session(session_id)
    assert record is not None
    assert record.subject == "bot"
    assert record.scopes == ("srv1:t1",)
    assert record.calls == 0 and record.spent == 0.0
    assert record.token_sha256 == token_sha


def test_book_call_respects_expiry_and_limit(tmp_path):
    store = make_store(tmp_path)
    now = time.time()
    session_id = store.create_session(
        subject="b",
        scopes=(),
        max_calls=1,
        spend_limit=0.0,
        token_sha256="b" * 64,
        ttl_s=100.0,
        now=now,
    )
    assert store.book_call(session_id, now) is True
    assert store.book_call(session_id, now + 1) is False  # Zähler voll
    session_id2 = store.create_session(
        subject="c", scopes=(), max_calls=5, spend_limit=0.0, token_sha256="c" * 64,
        ttl_s=1.0, now=now,
    )
    assert store.book_call(session_id2, now + 2) is False  # Frist abgelaufen


def test_book_call_at_exact_expiry_is_no_hit(tmp_path):
    """R26: die bedingte Transaktion verlangt expires_at > now streng; gleich
    abgelaufende Fristen zählen nicht mehr."""
    store = make_store(tmp_path)
    now = time.time()
    session_id = store.create_session(
        subject="b",
        scopes=(),
        max_calls=5,
        spend_limit=0.0,
        token_sha256="e" * 64,
        ttl_s=0.0,
        now=now,
    )
    assert store.book_call(session_id, now) is False


def test_book_spend_conditional(tmp_path):
    store = make_store(tmp_path)
    now = time.time()
    session_id = store.create_session(
        subject="b", scopes=(), max_calls=4, spend_limit=10.0, token_sha256="d" * 64,
        ttl_s=100.0, now=now,
    )
    assert store.book_spend(session_id, 6.0) is True
    assert store.read_spent(session_id) == 6.0
    assert store.book_spend(session_id, 6.0) is False  # 6+6 > 10
    assert store.book_spend(session_id, 4.0) is True
    assert store.read_spent(session_id) == 10.0

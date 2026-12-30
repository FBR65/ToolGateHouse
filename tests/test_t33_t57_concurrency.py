"""T33, T57 (R29, R31, R39, SP2): genau ein Verbrauch, genau eine offene Anfrage je Digest."""

from __future__ import annotations

from support import DEFAULT_SERVER, DEFAULT_TOOL
from support_approval import make_parallel_store, make_runtime, run_threads

SERVER = DEFAULT_SERVER
TOOL = DEFAULT_TOOL


def _now_iso_now() -> str:
    from toolgatehouse.approval import iso_now

    return iso_now()


def _request_for(digest: str) -> dict[str, str]:
    return {
        "digest": digest,
        "subject": "bot",
        "server": SERVER,
        "tool": TOOL,
        "args_redacted": "{}",
        "args_sha256": "y" * 64,
        "request_reason": "Server srv1, Werkzeug t1, Scope der Sitzung",
    }


def test_t33_two_concurrent_consumes_exactly_one_wins(tmp_path):
    """Zwei getrennte Verwalten zur selben Datei: genau ein bedingtes UPDATE gewinnt (R31, SP2)."""
    runtime = make_runtime(tmp_path)
    store = runtime.store
    now = _now_iso_now()
    record, created = store.create_or_get_request(now_iso=now, **_request_for("x" * 32))
    assert created is True
    assert (
        store.decide_request(
            record.id,
            decision="granted",
            decided_by="frank",
            decided_at=now,
            decision_reason="",
            expires_at="9999-12-31T23:59:59.000000Z",
        )
        is True
    )

    competitor = make_parallel_store(runtime.config)
    outcomes = run_threads(
        [
            lambda: store.consume_request(record.id, _now_iso_now()),
            lambda: competitor.consume_request(record.id, _now_iso_now()),
        ]
    )
    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 1
    competitor.close()


def test_t33_consume_of_pending_and_expired_fails_in_the_race(tmp_path):
    """Nur ein gültiges granted gewinnt; pending und expired liefern kein Treffen (R31, R33)."""
    runtime = make_runtime(tmp_path)
    now = _now_iso_now()
    record, _created = runtime.store.create_or_get_request(now_iso=now, **_request_for("x" * 32))
    assert runtime.store.consume_request(record.id, now) is False

    record2, _created2 = runtime.store.create_or_get_request(now_iso=now, **_request_for("z" * 32))
    runtime.store.decide_request(
        record2.id, decision="granted", decided_by="frank", decided_at=now,
        decision_reason="", expires_at="2000-01-01T00:00:00.000000Z",
    )
    assert runtime.store.consume_request(record2.id, _now_iso_now()) is False


def test_decide_request_binds_only_from_pending(tmp_path):
    """R32 auf der Ablageebene: eine zweite Entscheidung trifft nicht (auch nicht SQL)."""
    runtime = make_runtime(tmp_path)
    now = _now_iso_now()
    store = runtime.store
    record, created = store.create_or_get_request(now_iso=now, **_request_for("p" * 32))
    assert created is True
    assert (
        store.decide_request(
            record.id, decision="denied", decided_by="frank", decided_at=now,
            decision_reason="Nein.",
        )
        is True
    )
    decided = store.get_request(record.id)
    assert decided is not None
    assert decided.state == "denied"
    assert decided.decision_reason == "Nein."
    assert decided.expires_at == ""
    # Die zweite Entscheidung (und jede weitere) trifft nicht mehr (R32).
    assert (
        store.decide_request(
            record.id, decision="granted", decided_by="frank", decided_at=now,
            decision_reason="", expires_at="9999-01-01T00:00:00.000000Z",
        )
        is False
    )
    again = store.get_request(record.id)
    assert again is not None
    assert again.state == "denied"


def test_t57_two_concurrent_creates_share_one_id(tmp_path):
    """Zwei gleichzeitige Anleger mit gleichem Digest: genau eine Kennung (R29, T57)."""
    runtime = make_runtime(tmp_path)
    store = runtime.store
    competitor = make_parallel_store(runtime.config)
    entry = _request_for("x" * 32)

    def create(store_obj):
        record, created = store_obj.create_or_get_request(now_iso=_now_iso_now(), **entry)
        return record.id, created

    results = run_threads([lambda: create(store), lambda: create(competitor)])
    ids = [result[0] for result in results]
    created_flags = [result[1] for result in results]
    assert ids[0] == ids[1]
    assert sorted(created_flags) == [False, True]
    rows = support_approval_rows(runtime)
    assert len(rows) == 1
    competitor.close()


def support_approval_rows(runtime) -> list[tuple]:
    from support_approval import sqlite_state

    return sqlite_state(str(runtime.config.db_path), "SELECT id, state FROM approvals")

"""T12 bis T14, SP2: Aufruf-, Ausgabengrenze und bedingte Transaktionen (R23, R26)."""

import subprocess
import sys
import threading

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    FakeApprovals,
    make_gateway,
    make_session,
    make_store,
    simple_policy,
)


def _limit_setup(tmp_path, *, max_calls: int, spend_limit: float = 0.0, cost: float = 0.0, granted=True):
    approvals = FakeApprovals(granted=granted)
    policies = {
        DEFAULT_SERVER: simple_policy(approval=cost > 0, cost=cost, tags=())
    }
    gateway = make_gateway(
        tmp_path,
        policies=policies,
        approvals=approvals,
        executor=support.SpyExecutor(result={"done": 1}),
    )
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=max_calls, spend_limit=spend_limit)
    return gateway, session, store, approvals


def test_t12_call_limit_three_pass_fourth_budget(tmp_path):
    gateway, session, _store, _ = _limit_setup(tmp_path, max_calls=3)
    codes = [
        gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {}).code
        for _ in range(4)
    ]
    assert codes == ["allowed", "allowed", "allowed", "budget"]


def test_t13_spend_limit_fourth_denied_with_denied_line(tmp_path):
    gateway, session, store, approvals = _limit_setup(
        tmp_path, max_calls=10, spend_limit=60.0, cost=20.0, granted=True
    )
    results = [
        gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {}) for _ in range(4)
    ]
    codes = [r.code for r in results]
    assert codes == ["allowed", "allowed", "allowed", "budget"]
    lines = support.read_audit(tmp_path / "audit.jsonl")
    allowed = [line for line in lines if line["decision"] == "allowed"]
    assert len(allowed) == 3
    denied_budget = [
        line
        for line in lines
        if line["decision"] == "denied" and line["reason"] == "budget"
    ]
    assert len(denied_budget) == 1
    # Die Freigabe bleibt unverbraucht: keine Anfrage für den vierten Aufruf.
    assert len(approvals.created) == 3
    assert len(approvals.consumed) == 3
    assert store.read_spent(session.id) == 60.0


def test_t14_concurrent_calls_at_the_limit(tmp_path):
    gateway, session, _store, _ = _limit_setup(tmp_path, max_calls=1)
    barrier = threading.Barrier(2)
    codes: list[str] = []

    def run() -> None:
        barrier.wait()
        codes.append(gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {}).code)

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert codes.count("allowed") == 1
    assert codes.count("budget") == 1


SP2_WORKER = """
import sys, hashlib, os
sys.path.insert(0, {project!r} + "/src")
from toolgatehouse.store import Store
store = Store(os.environ["TGH_DB_PATH"], busy_timeout_ms=int(os.environ.get("TGH_BUSY_MS", "5000")))
store.ensure_schema()
ok = store.book_call(os.environ["TGH_SESSION_ID"], float(os.environ["TGH_NOW"]))
print("WIN" if ok else "LOSE")
"""


def test_sp2_two_processes_two_conditional_updates(tmp_path):
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=2, ttl_s=3600.0)
    code = SP2_WORKER.format(project=str(support.PROJECT_ROOT))
    import os
    import time

    procs = []
    for _ in range(4):
        env = dict(os.environ)
        env.update(
            TGH_DB_PATH=str(tmp_path / "sessions.db"),
            TGH_SESSION_ID=session.id,
            TGH_NOW=str(time.time()),
        )
        procs.append(
            subprocess.run(
                [sys.executable, "-c", code], env=env, capture_output=True, text=True,
                timeout=60, check=False,
            )
        )
    outs = [p.stdout.strip() for p in procs]
    assert outs.count("WIN") == 2, outs
    assert outs.count("LOSE") == 2, outs

"""T72 und T78: Sitzungstoken nur als Hash; gestaffeltes Anfügen je Prozess (R21, R68)."""

import hashlib
import sqlite3
import subprocess
import sys
import threading

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store

from toolgatehouse import audit as tgh_audit
from toolgatehouse.store import Store


def test_t72_session_add_stores_only_the_token_hash_and_prints_token(tmp_path):
    """Echte CLI-Ausführung als Unterprozess: `toolgatehouse session add` (R21)."""
    db = tmp_path / "sessions.db"
    env = support.env_for_cli(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "session", "add",
         "--subject", "bot", "--scopes", f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
         "--max-calls", "5", "--spend-limit", "10"],
        env=env, capture_output=True, text=True, timeout=60,
        cwd=str(support.PROJECT_ROOT), check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    token = lines[-1]
    assert len(token) == 64 and token == token.lower()
    raw = db.read_bytes()
    assert token.encode() not in raw, "Das Hex-Token darf nie in der Datei stehen"
    digest = hashlib.sha256(token.encode()).hexdigest()
    conn = sqlite3.connect(str(db))
    row = conn.execute(
        "SELECT token_sha256, subject, max_calls, spend_limit FROM sessions"
    ).fetchone()
    conn.close()
    assert row[0] == digest
    assert row[1] == "bot"
    assert row[2] == 5
    assert row[3] == 10.0


def test_t72_unknown_token_resolves_to_no_session(tmp_path):
    store = Store(str(tmp_path / "sessions.db"))
    store.ensure_schema()
    token, _record = make_session(store)
    assert store.get_session_by_token_sha(
        hashlib.sha256(token.encode()).hexdigest()
    ) is not None
    assert store.get_session_by_token_sha(hashlib.sha256(b"falsch").hexdigest()) is None


def test_t78_two_concurrent_allowed_calls_build_a_valid_chain(tmp_path):
    gateway = make_gateway(tmp_path, executor=support.SpyExecutor(result={"x": 1}))
    _, session = make_session(make_store(tmp_path))
    barrier = threading.Barrier(2)

    def run():
        barrier.wait()
        gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = support.read_audit(tmp_path / "audit.jsonl")
    prevs = [line["prev"] for line in lines if line["decision"] == "allowed"]
    assert len(prevs) == 2
    assert prevs[0] != prevs[1]
    ok, message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
    assert ok is True, message
    ok2, message2 = tgh_audit.verify_anchor(
        str(tmp_path / "audit.jsonl"), str(tmp_path / "anchor.jsonl"), 2.0
    )
    assert ok2 is True, message2


def test_t78_second_process_on_same_paths_also_chains(tmp_path):
    """Zwei Unterprozesse schreiben dieselbe Kette; die Staffelung über flock
    erzeugt keine doppelten prev-Werte (R68)."""
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.jsonl"
    script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, {src!r})\n"
        "from toolgatehouse import audit\n"
        "sink = audit.AuditChain({audit!r}, anchor_path={anchor!r})\n"
        "for i in range(3):\n"
        "    time.sleep(0.01)\n"
        "    sink.write({{\n"
        "        'subject': 'p', 'session': 's', 'server': 'srv1', 'tool': 't1',\n"
        "        'request_id': '', 'args_redacted': {{}}, 'result': '',\n"
        "        'decision': 'denied', 'reason': 'missing_scope'\n"
        "    }})\n"
        "print('done')\n"
    ).format(src=str(support.PROJECT_ROOT / "src"), audit=str(audit_path), anchor=str(anchor_path))
    procs = [
        subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
            check=False,
        )
        for _ in range(2)
    ]
    for proc in procs:
        assert proc.returncode == 0, proc.stderr
    lines = support.read_audit(audit_path)
    assert len(lines) == 6
    assert [line["seq"] for line in lines] == list(range(1, 7))
    assert len({line["prev"] for line in lines}) == 6
    ok, message = tgh_audit.verify_chain(str(audit_path))
    assert ok is True, message

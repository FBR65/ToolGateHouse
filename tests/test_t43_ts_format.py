"""T25-Erweiterung (R43): ts trägt sechs Nachkommastellen und steigt streigend an.

Die Formatprobe läuft gegen echte Kettenschreibvorgänge; die Bump-Probe
setzt die Uhr fest (Grenze), damit zwei Zeilen dieselbe Mikrosekunde zeigen.
"""

from __future__ import annotations

import itertools
import json
import re
from pathlib import Path

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store

from toolgatehouse import audit as tgh_audit

_TS_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")


def test_t43_ts_carries_six_fraction_digits_in_every_line(tmp_path: Path):
    """R43: `YYYY-MM-DDTHH:MM:SS.ffffffZ` — sechs Stellen nach dem Punkt."""
    gateway = make_gateway(tmp_path, executor=support.SpyExecutor(result={"x": 1}))
    _, session = make_session(make_store(tmp_path))
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert lines, "Die Kette blieb leer."
    assert len(lines) >= 3  # session_start, allowed, tool_result
    for line in lines:
        assert _TS_PATTERN.match(line["ts"]), line["ts"]


def test_t43_ts_rises_strictly_across_rapid_writes(tmp_path: Path):
    """Zwei Zeilen derselben Uhrzeit sind eindeutig geordnet (R43, R48)."""
    chain = tgh_audit.AuditChain(
        str(tmp_path / "audit.jsonl"), anchor_path=str(tmp_path / "anchor.jsonl")
    )
    basis = {
        "subject": "b",
        "session": "s",
        "server": "srv1",
        "tool": "t1",
        "request_id": "",
        "args_redacted": {},
        "result": "",
        "decision": "denied",
        "reason": "missing_scope",
    }
    for _ in range(25):
        chain.write(dict(basis))
    stamps = [line["ts"] for line in support.read_audit(tmp_path / "audit.jsonl")]
    assert len(stamps) == 25
    for vorher, nachher in itertools.pairwise(stamps):
        assert nachher > vorher, (vorher, nachher)


def test_t43_same_microsecond_is_bumped_by_one(tmp_path: Path, monkeypatch):
    """Bei derselben Uhrzeit wächst ts mindestens um eine Mikrosekunde (R43)."""
    fixed = "2030-01-01T10:00:00.000000Z"
    monkeypatch.setattr(tgh_audit, "now_ts", lambda: fixed)
    chain = tgh_audit.AuditChain(
        str(tmp_path / "audit.jsonl"), anchor_path=str(tmp_path / "anchor.jsonl")
    )
    basis = {
        "subject": "b",
        "session": "s",
        "server": "srv1",
        "tool": "t1",
        "request_id": "",
        "args_redacted": {},
        "result": "",
        "decision": "denied",
        "reason": "missing_scope",
    }
    chain.write(dict(basis))
    chain.write(dict(basis))
    stamps = [line["ts"] for line in support.read_audit(tmp_path / "audit.jsonl")]
    assert stamps[0] == "2030-01-01T10:00:00.000000Z"
    assert stamps[1] == "2030-01-01T10:00:00.000001Z"
    assert stamps[1] > stamps[0]


def test_t43_verify_chain_rejects_equal_timestamps(tmp_path: Path):
    """R48: die Kette ist falsch, wenn ts von Zeile zu Zeile nicht streigt."""
    path = tmp_path / "audit.jsonl"
    chain = tgh_audit.AuditChain(
        str(path), anchor_path=str(tmp_path / "anchor.jsonl")
    )
    basis = {
        "subject": "b",
        "session": "s",
        "server": "srv1",
        "tool": "t1",
        "request_id": "",
        "args_redacted": {},
        "result": "",
        "decision": "denied",
        "reason": "missing_scope",
    }
    chain.write(dict(basis))
    chain.write(dict(basis))
    raw = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    second = json.loads(raw[1])
    second["ts"] = json.loads(raw[0])["ts"]  # gleiches ts wie Zeile 1
    second.pop("entry_hash")
    second["entry_hash"] = tgh_audit.entry_hash_of(second)
    raw[1] = json.dumps(second, ensure_ascii=False, sort_keys=True)
    path.write_text("\n".join(raw) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_chain(str(path))
    assert ok is False
    assert "steigt" in message, message

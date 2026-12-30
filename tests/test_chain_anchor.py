"""T21, T22, T49, T53, T58: Kette und Ankerprüfung (R44, R46, R48)."""

import hashlib
import json

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store

from toolgatehouse import audit as tgh_audit


def _two_calls(tmp_path):
    gateway = make_gateway(tmp_path, executor=support.SpyExecutor(result={"x": 1}))
    _, session = make_session(make_store(tmp_path))
    for _ in range(2):
        gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    return gateway, session


def test_t21_first_line_prev_is_zeros_chain_verifies(tmp_path):
    _two_calls(tmp_path)
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert lines[0]["prev"] == "0" * 64
    ok, message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
    assert ok is True, message


def test_t21_changed_middle_line_is_detected(tmp_path):
    _two_calls(tmp_path)
    path = tmp_path / "audit.jsonl"
    raw = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    middle = json.loads(raw[len(raw) // 2])
    middle["tool"] = DEFAULT_TOOL + "geaendert"
    raw[len(raw) // 2] = json.dumps(middle, ensure_ascii=False, sort_keys=True)
    path.write_text("\n".join(raw) + "\n", encoding="utf-8")
    ok, _message = tgh_audit.verify_chain(str(path))
    assert ok is False


def test_t21_entry_hash_recomputes_from_line_without_entry_hash(tmp_path):
    """R44: entry_hash ist sha256 über kanonisches JSON der Zeile ohne entry_hash."""
    _two_calls(tmp_path)
    lines = support.read_audit(tmp_path / "audit.jsonl")
    for line in lines:
        copy = dict(line)
        entry_hash = copy.pop("entry_hash")
        expected = hashlib.sha256(support.canon(copy).encode("utf-8")).hexdigest()
        assert entry_hash == expected


def test_t22_deleted_last_line_falls_with_anchor_check(tmp_path):
    _two_calls(tmp_path)
    path = tmp_path / "audit.jsonl"
    raw = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    path.write_text("\n".join(raw[:-1]) + "\n", encoding="utf-8")
    ok, _message = tgh_audit.verify_anchor(
        str(path), str(tmp_path / "anchor.jsonl"), 2.0
    )
    assert ok is False


def test_t49_anchor_gap_in_the_middle_stays_visible(tmp_path):
    anchor_path = tmp_path / "anchor.jsonl"
    gateway, session = _two_calls(tmp_path)
    entries = [
        line for line in anchor_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    seqs = {json.loads(entry)["seq"] for entry in entries}
    assert max(seqs) >= 5
    gap = 3  # tool_result-Zeile des ersten Aufrufs
    kept = [line for line in entries if json.loads(line)["seq"] != gap]
    anchor_path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    # Spätere Ankereinträge (weiterer Aufruf) füllen die Lücke nicht.
    gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    ok, _message = tgh_audit.verify_anchor(str(tmp_path / "audit.jsonl"), str(anchor_path), 2.0)
    assert ok is False


def test_t53_rotation_with_both_segments_verifies(tmp_path):
    """R48: Einträge beider Segmente; die alten sind älter als die erste Zeile der
    aktuellen Kette. Der zweite Lauf beginnt wieder bei seq 1."""
    anchor_a = tmp_path / "anchor-a.jsonl"
    chain_a = tmp_path / "chain-a.jsonl"
    gateway_a = make_gateway(
        tmp_path,
        audit_path=chain_a,
        anchor_path=anchor_a,
        executor=support.SpyExecutor(error=ValueError("segment-a")),
    )
    _, session_a = make_session(make_store(tmp_path))
    gateway_a.call(session_a, DEFAULT_SERVER, DEFAULT_TOOL, {})
    # 0 Pause: die Rotation passiert bewusst in derselben Sekunde; das ts nach
    # R43 trägt Mikrosekunden, damit beide Segmente geordnet bleiben (T53).

    anchor_b = tmp_path / "anchor-b.jsonl"
    chain_b = tmp_path / "chain-b.jsonl"
    gateway_b = make_gateway(
        tmp_path,
        audit_path=chain_b,
        anchor_path=anchor_b,
        executor=support.SpyExecutor(error=ValueError("segment-b")),
    )
    gateway_b.call(session_a, DEFAULT_SERVER, DEFAULT_TOOL, {})

    merged = tmp_path / "anchor-merged.jsonl"
    out = [line for line in anchor_a.read_text(encoding="utf-8").splitlines() if line.strip()]
    out += [line for line in anchor_b.read_text(encoding="utf-8").splitlines() if line.strip()]
    merged.write_text("\n".join(out) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_anchor(str(chain_b), str(merged), 2.0)
    assert ok is True, message


def test_t58_added_fresh_entries_after_rewrite_fail(tmp_path):
    """Angreifer schreibt eine Zeile um und fügt für die alte seq einen frischen
    Ankereintrag hinzu; die Prüfung bleibt falsch (R48)."""
    _two_calls(tmp_path)
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.jsonl"
    raw = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    idx = len(raw) // 2
    entry = json.loads(raw[idx])
    seq = entry["seq"]
    entry.pop("entry_hash")
    entry["tool"] = DEFAULT_TOOL + "x"
    forged = hashlib.sha256(support.canon(entry).encode("utf-8")).hexdigest()
    raw[idx] = json.dumps({**entry, "entry_hash": forged}, ensure_ascii=False, sort_keys=True)
    path.write_text("\n".join(raw) + "\n", encoding="utf-8")

    entries = [
        line for line in anchor_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    ts_last = json.loads(entries[-1])["ts"]
    entries.append(json.dumps({"seq": seq, "entry_hash": forged, "ts": ts_last}, ensure_ascii=False))
    anchor_path.write_text("\n".join(entries) + "\n", encoding="utf-8")
    ok, _message = tgh_audit.verify_anchor(str(path), str(anchor_path), 2.0)
    assert ok is False

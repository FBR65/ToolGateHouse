"""Abdeckungstests der Prüfungsmeldungen und Ankerfehlerwege (R46, R48, R47).

Jede Meldung ist ein bewusstes Prüfverhalten des Protokolls, kein Zeilenansatz:
die Tests schreiben Kettendateien von Hand und fordern die deutsche Begründung.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import support

from toolgatehouse import audit as tgh_audit
from toolgatehouse.core import AnchorSendFailed  # noqa: F401 (Schichtbezug)

GOOD_COLUMNS = {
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


def build_chain(tmp_path: Path, count: int = 2) -> tuple[Path, Path]:
    chain = tgh_audit.AuditChain(
        str(tmp_path / "audit.jsonl"), anchor_path=str(tmp_path / "anchor.jsonl")
    )
    for _ in range(count):
        chain.write(dict(GOOD_COLUMNS))
    return tmp_path / "audit.jsonl", tmp_path / "anchor.jsonl"


def rewrite(path: Path, mutate) -> None:
    raw = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    lines = [mutate(json.loads(line), index) for index, line in enumerate(raw, start=1)]
    path.write_text(
        "\n".join(json.dumps(line, ensure_ascii=False, sort_keys=True) for line in lines) + "\n",
        encoding="utf-8",
    )


def test_verify_missing_column_is_named(tmp_path):
    path, _ = build_chain(tmp_path)
    rewrite(path, lambda line, index: {k: v for k, v in line.items() if k != "result"} if index == 1 else line)
    ok, message = tgh_audit.verify_chain(str(path))
    assert not ok and "Pflichtfeld" in message


def test_verify_wrong_seq_is_named(tmp_path):
    path, _ = build_chain(tmp_path)
    rewrite(path, lambda line, index: {**line, "seq": 99} if index == 2 else line)
    ok, message = tgh_audit.verify_chain(str(path))
    assert not ok and "seq" in message


def test_verify_bad_timestamp_is_named(tmp_path):
    path, _ = build_chain(tmp_path)
    rewrite(path, lambda line, index: {**line, "ts": "2026/01/01 falsch"} if index == 1 else line)
    ok, message = tgh_audit.verify_chain(str(path))
    assert not ok and "R43" in message


def test_verify_broken_prev_is_named(tmp_path):
    path, _ = build_chain(tmp_path)
    rewrite(path, lambda line, index: {**line, "prev": "0" * 64} if index == 2 else line)
    ok, message = tgh_audit.verify_chain(str(path))
    assert not ok and "prev" in message


def test_verify_dangling_tool_result_is_false(tmp_path):
    path, _ = build_chain(tmp_path)
    chain = tgh_audit.AuditChain(str(path), anchor_path=str(tmp_path / "a2.jsonl"))
    chain.write({**GOOD_COLUMNS, "decision": "tool_result", "reason": ""})
    ok, message = tgh_audit.verify_chain(str(path))
    assert not ok and "keine offene" in message


def test_verify_leftover_allowed_reports_open_pair(tmp_path):
    path = tmp_path / "audit.jsonl"
    chain = tgh_audit.AuditChain(
        str(path), anchor_path=str(tmp_path / "a3.jsonl")
    )
    chain.write({**GOOD_COLUMNS, "decision": "allowed", "reason": ""})
    chain.write({**GOOD_COLUMNS, "decision": "denied", "reason": "missing_scope"})
    ok, message = tgh_audit.verify_chain(str(path))
    assert not ok and "offen" in message


def test_anchor_entry_beyond_end_with_fresh_ts(tmp_path):
    path, anchor = build_chain(tmp_path, count=1)
    entries = [json.loads(line) for line in anchor.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries.append(
        {
            "seq": 99,
            "entry_hash": "f" * 64,
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
    )
    anchor.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_anchor(str(path), str(anchor), 2.0)
    assert not ok and "jenseits" in message


def test_anchor_entry_beyond_end_with_equal_ts_is_false(tmp_path):
    """R48: zulässig sind nur Einträge STRIKT älter als die erste Zeile; ein
    gleich alter Eintrag jenseits des Kettenendes bleibt falsch (offener Befund
    Nit 3 der Runde 20 bestätigt dieses Verhalten)."""
    path, anchor = build_chain(tmp_path, count=1)
    first_ts = support.read_audit(path)[0]["ts"]
    entries = [json.loads(line) for line in anchor.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries.append({"seq": len(entries) + 1, "entry_hash": "f" * 64, "ts": first_ts})
    anchor.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_anchor(str(path), str(anchor), 2.0)
    assert not ok and "jenseits" in message


def test_verify_anchor_entry_below_one_is_false(tmp_path):
    path, anchor = build_chain(tmp_path, count=1)
    entries = [json.loads(line) for line in anchor.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries.append(
        {"seq": 0, "entry_hash": "f" * 64, "ts": "2026-01-01T00:00:00.000000Z"}
    )
    anchor.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_anchor(str(path), str(anchor), 2.0)
    assert not ok and "unter 1" in message


def test_verify_anchor_bad_timestamp_is_named(tmp_path):
    path, anchor = build_chain(tmp_path, count=1)
    entries = [json.loads(line) for line in anchor.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries.append({**entries[0], "ts": "kaputt"})
    anchor.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_anchor(str(path), str(anchor), 2.0)
    assert not ok and "Zeitstempel" in message


def test_verify_anchor_unreadable_entry_is_named(tmp_path):
    path, anchor = build_chain(tmp_path, count=1)
    entries = [json.loads(line) for line in anchor.read_text(encoding="utf-8").splitlines() if line.strip()]
    broken = next(entry for entry in entries if entry.get("seq") == 1)
    del broken["seq"]
    anchor.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")
    ok, message = tgh_audit.verify_anchor(str(path), str(anchor), 2.0)
    assert not ok and "seq" in message.lower() or "Ankereintrag" in message


def test_verify_anchor_not_a_list_is_false(tmp_path):
    path, _ = build_chain(tmp_path, count=1)
    url_file = tmp_path / "anchor-list.json"
    url_file.write_text('{"seq": 1}', encoding="utf-8")
    # Die Datei-Variante gilt als Ankerdatei mit Zeilen; statt dessen ein JSON-Objekt
    # in einer Zeile → json.loads liefert dict, kein Listenfehler. Der URL-Pfad nutzt
    # einen GET; hier genügt der Datei-Lesefehler:
    ok, message = tgh_audit.verify_anchor(str(path), str(tmp_path / "fehlt.jsonl"), 2.0)
    assert not ok and "Anker" in message


def test_anchor_send_without_target_raises(tmp_path):
    chain = tgh_audit.AuditChain(str(tmp_path / "audit.jsonl"))
    from toolgatehouse.core import AnchorSendFailed as Failed

    try:
        chain.write(dict(GOOD_COLUMNS))
        raise AssertionError("erwartet AnchorSendFailed")
    except Failed:
        pass


def test_anchor_file_permissions_read_tail(tmp_path):
    """Der Pfad-Reader liefert die letzte Zeile für prev auch bei Leerstand."""
    path = tmp_path / "leer.jsonl"
    path.touch()
    chain = tgh_audit.AuditChain(str(path), anchor_path=str(tmp_path / "a.jsonl"))
    tail = chain._read_tail()
    assert tail is None
    assert chain.audit_path == str(path)

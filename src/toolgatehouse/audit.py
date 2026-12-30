"""Protokoll: JSON-Zeilen mit Hash-Kette, Anker und Prüfung (R43 bis R49).

Einziger Schreiber der Kette (R63). Zeilen kommen als Wörterbücher ohne
seq, prev und entry_hash herein; dieses Modul füllt all das allein.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import threading
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from .core import AnchorSendFailed, LineWriteFailed, canonical_json, sha256_text

_EMPTY_PREV = "0" * 64
_TS_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")

# Feldnamen der Zeile nach R43.
_COLUMNS = (
    "seq",
    "ts",
    "subject",
    "session",
    "server",
    "tool",
    "request_id",
    "args_redacted",
    "result",
    "decision",
    "reason",
    "prev",
    "entry_hash",
)

# Prozessweite Staffelung je Protokollpfad (R68): zwei Ketten auf demselben Pfad
# im selben Prozess dürfen sich nicht gegenseitig spreizen.
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _path_lock(audit_path: str) -> threading.Lock:
    resolved = str(Path(audit_path).resolve())
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[resolved] = lock
        return lock


_TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def now_ts() -> str:
    """UTC-Zeitstempel im Format YYYY-MM-DDTHH:MM:SS.ffffffZ mit sechs Stellen (R43)."""
    return datetime.now(UTC).strftime(_TS_FORMAT)


def _parse_ts(ts: str) -> datetime | None:
    """Zeitstempel strikt nach R43 oder None."""
    if not isinstance(ts, str) or not _TS_PATTERN.match(ts):
        return None
    return datetime.strptime(ts, _TS_FORMAT).replace(tzinfo=UTC)


def entry_without_hash(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Die Zeile ohne entry_hash — die Einheit des entry_hash nach R44."""
    return {key: entry[key] for key in entry if key != "entry_hash"}


def entry_hash_of(entry: Mapping[str, Any]) -> str:
    """sha256 über kanonisches JSON der Zeile ohne entry_hash (R44)."""
    import hashlib

    return hashlib.sha256(canonical_json(entry_without_hash(entry)).encode("utf-8")).hexdigest()


class AuditChain:
    """Schreibstelle für die Protokollkette samt Anker (R47, R68).

    Gelesen, prev gesetzt und geschrieben wird in einer Sperre je Prozess
    (flock auf der Protokolldatei); zwei gleichzeitige Aufrufe erzeugen
    keine doppelten prev-Werte (R68).
    """

    def __init__(
        self,
        audit_path: str,
        anchor_path: str = "",
        anchor_url: str = "",
        timeout_s: float = 2.0,
    ) -> None:
        self._audit_path = audit_path
        self._anchor_path = anchor_path
        self._anchor_url = anchor_url
        self._timeout_s = timeout_s

    @property
    def audit_path(self) -> str:
        return self._audit_path

    # ------------------------------------------------------------------
    # Schreiben
    # ------------------------------------------------------------------

    def write(self, entry: dict[str, Any]) -> None:
        """Hängt eine Zeile an und setzt den Anker (R47).

        Löst LineWriteFailed aus, wenn die Zeile nicht entstehen kann; danach
        AnchorSendFailed, wenn die Zeile steht, aber der Anker scheitert.
        """
        lock = _path_lock(self._audit_path)
        with lock:
            fd = self._flock()
            try:
                candidate = self._append_locked(entry)
            finally:
                self._unflock(fd)
        # Der Anker läuft nach dem Freigeben der Kettensperre (R68).
        self._send_anchor(candidate["seq"], candidate["entry_hash"], candidate["ts"])

    def _flock(self) -> int:
        fd = os.open(self._audit_path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    @staticmethod
    def _unflock(fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _read_tail(self) -> dict[str, Any] | None:
        try:
            with open(self._audit_path, "r", encoding="utf-8") as handle:
                lines = [line for line in handle.read().splitlines() if line.strip()]
        except FileNotFoundError:
            return None
        if not lines:
            return None
        last: dict[str, Any] = json.loads(lines[-1])
        return last

    def _append_locked(self, entry: dict[str, Any]) -> dict[str, Any]:
        """liest, setzt prev und schreibt — unter flock (R68)."""
        last = self._read_tail()
        seq = 1 if last is None else int(last["seq"]) + 1
        prev = _EMPTY_PREV if last is None else str(last["entry_hash"])
        candidate: dict[str, Any] = dict(entry)
        candidate["seq"] = seq
        candidate["ts"] = self._stamp_after(last)
        candidate["prev"] = prev
        candidate["entry_hash"] = entry_hash_of(candidate)
        line = json.dumps(candidate, ensure_ascii=False, sort_keys=True)
        try:
            with open(self._audit_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise LineWriteFailed(
                f"Das Protokoll liess sich nicht schreiben: {exc}"
            ) from exc
        return candidate

    def _stamp_after(self, last: dict[str, Any] | None) -> str:
        """`ts` je Zeile: jetzt, aber mindestens eine Mikrosekunde später als
        die vorige Zeile, damit ts streigend bleibt (R43, R48)."""
        stamp = _parse_ts(now_ts())
        # now_ts() liefert stets das Format von R43; ein Bruch ist ein Fehler.
        assert stamp is not None, "now_ts() lieferte kein Zeitformat nach R43."
        last_ts = _parse_ts(str(last["ts"])) if last is not None else None
        if last_ts is not None and last_ts >= stamp:
            stamp = last_ts + timedelta(microseconds=1)
        return stamp.strftime(_TS_FORMAT)

    def _send_anchor(self, seq: int, entry_hash: str, ts: str) -> None:
        """Übermittelt {seq, entry_hash, ts} (R47)."""
        entry = {"seq": seq, "entry_hash": entry_hash, "ts": ts}
        try:
            if self._anchor_path:
                lock = _path_lock(self._anchor_path)
                with lock, open(self._anchor_path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                return
            if self._anchor_url:
                response = httpx.post(self._anchor_url, json=entry, timeout=self._timeout_s)
                if not 200 <= response.status_code < 300:
                    raise RuntimeError(f"Der Ankerdienst antwortet {response.status_code}.")
                return
            raise RuntimeError("Es ist kein Ankerziel gesetzt.")
        except Exception as exc:  # jede Störung des Ankers zählt bewusst
            raise AnchorSendFailed(
                f"Der Anker wurde nicht gesetzt ({type(exc).__name__}: {exc})."
            ) from exc


# ---------------------------------------------------------------------------
# Prüfung (R46, R48)
# ---------------------------------------------------------------------------


def _read_lines(path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                out.append(json.loads(line))
    return out


def _read_anchor_entries(target: str, timeout_s: float) -> list[dict[str, Any]]:
    """Liest Ankerdatei oder Anker-URL (R47; ein Lesefehler gilt als falsche Prüfung)."""
    if target.startswith(("http://", "https://")):
        response = httpx.get(target, timeout=timeout_s)
        if not 200 <= response.status_code < 300:
            raise RuntimeError(f"Der Ankerdienst antwortet {response.status_code}.")
        payload = response.json()
        if not isinstance(payload, list):
            raise ValueError("Der Ankerdienst liefert keine Liste.")
        return payload
    if not Path(target).exists():
        raise FileNotFoundError(target)
    return [
        json.loads(line)
        for line in Path(target).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def verify_chain(audit_path: str) -> tuple[bool, str]:
    """Prüft die Kette samt Paarung (R46, R48)."""
    try:
        lines = _read_lines(audit_path)
    except (OSError, ValueError) as exc:
        return False, f"Das Protokoll liess sich nicht lesen: {exc}"
    if not lines:
        return True, "Das Protokoll ist leer; die Kette gilt als gültig."

    prev: str = _EMPTY_PREV
    previous_ts: datetime | None = None
    queues: dict[tuple[str, str, str], list[tuple[int, dict[str, Any]]]] = {}
    beleg_offen: dict[tuple[str, str, str], int] = {}
    for index, line in enumerate(lines, start=1):
        if any(column not in line for column in _COLUMNS):
            return False, f"Zeile {index}: es fehlt ein Pflichtfeld."
        if line["seq"] != index:
            return False, f"Zeile {index}: die seq ist {line['seq']}."
        stamp = _parse_ts(line["ts"])
        if stamp is None:
            return False, f"Zeile {index}: der Zeitstempel folgt nicht dem Format von R43."
        if previous_ts is not None and stamp <= previous_ts:
            return False, (
                f"Zeile {index}: der Zeitstempel steigt von Zeile zu Zeile nicht"
                " streigend an (R43)."
            )
        previous_ts = stamp
        if line["prev"] != prev:
            return False, f"Zeile {index}: prev passt nicht zur vorigen Zeile."
        if entry_hash_of(line) != line["entry_hash"]:
            return False, f"Zeile {index}: der entry_hash passt nicht zur Zeile."
        prev = line["entry_hash"]

        key = (str(line["session"]), str(line["server"]), str(line["tool"]))
        queue = queues.setdefault(key, [])
        if line["decision"] in ("allowed", "shadow_denied"):
            if beleg_offen.get(key, 0):
                return False, (
                    f"Zeile {index}: der Belegzeile fehlt der Abschluss, bevor eine neue"
                    " Zeile allowed derselben Sitzung und desselben Werkzeugs beginnt (R14)."
                )
            queue.append((index, line))
        elif line["decision"] in ("tool_result", "audit_failed"):
            if not queue:
                return False, (
                    f"Zeile {index}: keine offene Zeile allowed oder shadow_denied"
                    " derselben Sitzung und desselben Werkzeugs."
                ).strip()
            queue.pop(0)
            if line["decision"] == "tool_result":
                beleg_offen[key] = beleg_offen.get(key, 0) + 1
        elif line["decision"] == "evidence":
            if beleg_offen.get(key, 0) <= 0:
                return False, (
                    f"Zeile {index}: eine Belegzeile ohne tool_result derselben Sitzung"
                    " und desselben Werkzeugs (R14)."
                )
            detail = str(line.get("detail", ""))
            beleg_hash = str(line.get("beleg_sha256", "") or "")
            if not beleg_hash:
                return False, f"Zeile {index}: die Belegzeile trägt keinen beleg_sha256."
            if detail != "[zu gross]" and sha256_text(detail) != beleg_hash:
                return False, f"Zeile {index}: beleg_sha256 passt nicht zu detail (R14)."
            beleg_offen[key] -= 1
        elif beleg_offen.get(key, 0):
            return False, (
                f"Zeile {index}: auf die Zeile tool_result folgt vor der Belegzeile eine"
                " andere Zeile derselben Sitzung und desselben Werkzeugs (R14)."
            )
        # denied, session_start und consume_failed stehen in keiner Paarung (R48).

    for (session, server, tool), queue in queues.items():
        if queue:
            return False, (
                f"Zeile {queue[0][0]}: die Paarung bleibt offen"
                f" (Sitzung {session}, Server {server}, Werkzeug {tool})."
            )
    for (session, server, tool), anzahl in beleg_offen.items():
        if anzahl > 0:
            return False, (
                f"Sitzung {session}, Server {server}, Werkzeug {tool}:"
                " es fehlt die Belegzeile nach tool_result (R14)."
            )
    return True, f"Die Kette ist gültig ({len(lines)} Zeilen)."


def verify_anchor(audit_path: str, anchor_target: str, timeout_s: float) -> tuple[bool, str]:
    """Prüft Kette, Paarung und volle Deckung des Ankers (R48)."""
    ok, message = verify_chain(audit_path)
    if not ok:
        return False, message
    try:
        lines = _read_lines(audit_path)
        entries = _read_anchor_entries(anchor_target, timeout_s)
    except (OSError, ValueError, RuntimeError, httpx.HTTPError) as exc:
        return False, f"Der Anker liess sich nicht lesen: {exc}"

    n = len(lines)
    first_ts = _parse_ts(lines[0]["ts"])
    assert first_ts is not None

    # Zeilen mit Ankereintrag-Pflicht (R48): audit_failed genügt; die Zeile unmittelbar
    # vor einer Schliesszeile audit_failed derselben Paarung genügt ebenfalls.
    needed: set[int] = set()
    for index, line in enumerate(lines, start=1):
        if line["decision"] == "audit_failed":
            continue
        if line["decision"] in ("allowed", "shadow_denied") and index < n:
            nxt = lines[index]
            if nxt["decision"] == "audit_failed" and _pair_key(nxt) == _pair_key(line):
                continue
        needed.add(index)

    matching: set[int] = set()
    for entry in entries:
        try:
            seq = int(entry["seq"])
        except (KeyError, TypeError, ValueError):
            return False, "Ein Ankereintrag trägt keine lesbares seq."
        entry_ts = _parse_ts(str(entry.get("ts", "")))
        if entry_ts is None:
            return False, "Ein Ankereintrag trägt keinen gültigen Zeitstempel."
        if seq > n:
            if entry_ts < first_ts:
                continue  # Eintrag eines älteren Segments (R48, T53)
            return False, f"Ein Ankereintrag mit seq {seq} liegt jenseits des Kettenendes."
        if seq < 1:
            return False, "Ein Ankereintrag trägt ein seq unter 1."
        if entry.get("entry_hash") == lines[seq - 1]["entry_hash"]:
            matching.add(seq)
            continue
        if entry_ts < first_ts:
            continue  # Eintrag eines älteren Segments
        return False, (
            f"Ein Ankereintrag mit seq {seq} passt nicht zur Kettenzeile und ist"
            " nicht älter als die erste Zeile der Kette."
        )

    for seq in sorted(needed):
        if seq not in matching:
            return False, f"seq {seq}: der Anker trägt keinen zutreffenden Eintrag."
    return True, f"Die Kette ist gültig und der Anker deckt sie ({n} Zeilen)."


def _pair_key(line: dict[str, Any]) -> tuple[str, str, str]:
    return (str(line["session"]), str(line["server"]), str(line["tool"]))

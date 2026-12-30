"""Ablage: Sitzungen und Freigaben in SQLite mit WAL und busy_timeout (R25, R57).

Zeiten liegen als Unix-Epochen (float), damit die bedingten Transaktionen aus
R26 exakt vergleichen können. Die Protokollzeit im audit.py bleibt im Format
aus R43.
"""

from __future__ import annotations

import sqlite3
import threading
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, NoReturn

from .core import SessionRecord, StoreBusy, ToolGateError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    scopes TEXT NOT NULL,
    max_calls INTEGER NOT NULL,
    spend_limit REAL NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0,
    spent REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    token_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    digest TEXT NOT NULL,
    subject TEXT NOT NULL,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_redacted TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    decided_by TEXT,
    decided_at TEXT,
    request_reason TEXT NOT NULL,
    decision_reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_digest
    ON approvals (digest, state);
-- R29: höchstens eine offene Anfrage je Digest, gesichert als Teilindex.
CREATE UNIQUE INDEX IF NOT EXISTS idx_approvals_pending_digest
    ON approvals (digest) WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS idx_sessions_token
    ON sessions (token_sha256);
"""


@dataclass(frozen=True)
class ApprovalRecord:
    """Zeile der Tabelle approvals (DM4). Zeiten als Vergleichstext im festen ISO-Format.

    `state` ist der rohe Zustand der Zeile; der effektive Zustand nach R33
    (abgelaufenes granted erscheint als expired) liest der Freigabedienst.
    """

    id: str
    digest: str
    subject: str
    server: str
    tool: str
    args_redacted: str
    args_sha256: str
    state: str
    created_at: str
    expires_at: str
    decided_by: str
    decided_at: str
    request_reason: str
    decision_reason: str


class Store:
    """Sitzungs- und Freigabeablage; der Kern ruft die bedingten Transaktionen (R26)."""

    def __init__(self, path: str, busy_timeout_ms: int = 5000) -> None:
        self._path = path
        self._busy_timeout_ms = busy_timeout_ms
        self._conn = self._new_connection()
        self._write_lock = threading.Lock()

    @property
    def path(self) -> str:
        return self._path

    @property
    def busy_timeout_ms(self) -> int:
        return self._busy_timeout_ms

    def _new_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self._path, timeout=self._busy_timeout_ms / 1000.0, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")  # R57
        conn.execute(f"PRAGMA busy_timeout={int(self._busy_timeout_ms)}")  # R57
        return conn

    def close(self) -> None:
        self._conn.close()

    def ensure_schema(self) -> None:
        self._executescript(_SCHEMA)
        self._commit()

    # ------------------------------------------------------------------
    # Gemeinsame Laufbahn
    # ------------------------------------------------------------------

    def _executescript(self, script: str) -> None:
        try:
            with self._write_lock:
                self._conn.executescript(script)
            self._commit()
        except sqlite3.OperationalError as exc:
            self._conn.rollback()
            self._raise_busy(exc)

    def _commit(self) -> None:
        try:
            with self._write_lock:
                self._conn.commit()
        except sqlite3.OperationalError as exc:
            self._conn.rollback()
            self._raise_busy(exc)

    @staticmethod
    def _raise_busy(exc: sqlite3.OperationalError) -> NoReturn:
        text = str(exc).lower()
        if "locked" in text or "busy" in text:
            raise StoreBusy(
                "Die Datenbank ist gesperrt; die Buchung endet nach busy_timeout."
            ) from exc
        raise ToolGateError("store", f"Die Datenbank meldet einen Fehler: {exc}") from exc

    def _work(self, sql: str, params: Sequence[Any]) -> int:
        """Schreibt und liefert betroffene Zeilen; Sperrfehler werden StoreBusy (R26)."""
        try:
            with self._write_lock:
                cursor = self._conn.execute(sql, tuple(params))
                self._conn.commit()
            return max(0, int(cursor.rowcount))
        except sqlite3.OperationalError as exc:
            self._conn.rollback()
            self._raise_busy(exc)

    def _fetch_one(self, sql: str, params: Sequence[Any]) -> sqlite3.Row | None:
        try:
            with self._write_lock:
                row = self._conn.execute(sql, tuple(params)).fetchone()
        except sqlite3.OperationalError as exc:  # _raise_busy endet immer (NoReturn)
            self._raise_busy(exc)
        if isinstance(row, sqlite3.Row):
            return row
        return None

    # ------------------------------------------------------------------
    # Sitzungen (R21, R25, R26, R67)
    # ------------------------------------------------------------------

    def create_session(
        self,
        *,
        subject: str,
        scopes: tuple[str, ...],
        max_calls: int,
        spend_limit: float,
        token_sha256: str,
        ttl_s: float,
        now: float,
    ) -> str:
        session_id = uuid.uuid4().hex
        self._work(
            "INSERT INTO sessions"
            " (id, subject, scopes, max_calls, spend_limit, calls, spent,"
            "  created_at, expires_at, token_sha256)"
            " VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?)",
            (
                session_id,
                subject,
                ",".join(scopes),
                int(max_calls),
                float(spend_limit),
                float(now),
                float(now + ttl_s),
                token_sha256,
            ),
        )
        return session_id

    def get_session(self, session_id: str) -> SessionRecord | None:
        row = self._fetch_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
        return self._to_record(row)

    def get_session_by_token_sha(self, token_sha256: str) -> SessionRecord | None:
        """Findet die Sitzung zum sha256 des Tokens (R22); sonst None."""
        row = self._fetch_one(
            "SELECT * FROM sessions WHERE token_sha256 = ? ORDER BY created_at DESC LIMIT 1",
            (token_sha256,),
        )
        return self._to_record(row)

    def revoke_session(self, session_id: str, now: float) -> bool:
        """Setzt expires_at in die Vergangenheit (R67)."""
        rows = self._work(
            "UPDATE sessions SET expires_at = ? WHERE id = ?",
            (float(now) - 1.0, session_id),
        )
        return rows > 0

    # ------------------------------------------------------------------
    # Bedingte Transaktionen aus R26
    # ------------------------------------------------------------------

    def book_call(self, session_id: str, now: float) -> bool:
        """UPDATE aus R26: nur bei gültiger Frist und freiem Zähler."""
        rows = self._work(
            "UPDATE sessions SET calls = calls + 1"
            " WHERE id = ? AND expires_at > ? AND calls < max_calls",
            (session_id, float(now)),
        )
        return rows > 0

    def read_spent(self, session_id: str) -> float:
        """Liest die gebuchten Ausgaben (R23, R49)."""
        row = self._fetch_one("SELECT spent FROM sessions WHERE id = ?", (session_id,))
        if row is None:
            return 0.0
        return float(row["spent"])

    def book_spend(self, session_id: str, amount: float) -> bool:
        """Bedingte Ausgabenbuchung aus R26."""
        rows = self._work(
            "UPDATE sessions SET spent = spent + ?"
            " WHERE id = ? AND spent + ? <= spend_limit",
            (float(amount), session_id, float(amount)),
        )
        return rows > 0

    # ------------------------------------------------------------------
    # Zeilenabbild
    # ------------------------------------------------------------------

    @staticmethod
    def _to_record(row: sqlite3.Row | None) -> SessionRecord | None:
        if row is None:
            return None
        scopes = tuple(name for name in str(row["scopes"]).split(",") if name)
        return SessionRecord(
            id=row["id"],
            subject=row["subject"],
            scopes=scopes,
            max_calls=int(row["max_calls"]),
            spend_limit=float(row["spend_limit"]),
            calls=int(row["calls"]),
            spent=float(row["spent"]),
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
            token_sha256=row["token_sha256"],
        )

    # ------------------------------------------------------------------
    # Freigaben (R28 bis R32, R62)
    # ------------------------------------------------------------------

    def create_or_get_request(
        self,
        *,
        digest: str,
        subject: str,
        server: str,
        tool: str,
        args_redacted: str,
        args_sha256: str,
        request_reason: str,
        now_iso: str,
    ) -> tuple[ApprovalRecord, bool]:
        """Legt eine Anfrage an oder liefert die neueste lebende (R29).

        Lebend sind `pending`, ein gültiges `granted` (Frist in der Zukunft) und
        `denied`. Verbrauchte und abgelaufene Freigaben erzeugen eine neue Anfrage.
        „Die neueste" ist die mit dem grössten `created_at`, bei Gleichstand die
        mit der grössten `id`. Der Teilindex hält je Digest genau eine Zeile in
        `pending`; ein zweiter gleichzeitiger Anleger bekommt dieselbe Zeile.
        Rückgabe: (Anfrage, neu angelegt).
        """
        with self._write_lock:
            for _attempt in range(4):
                row = self._conn.execute(
                    "SELECT * FROM approvals WHERE digest = ?"
                    " ORDER BY created_at DESC, id DESC LIMIT 1",
                    (digest,),
                ).fetchone()
                reuse = self._to_approval(row)
                if reuse is not None and self._living_state_of(reuse, now_iso) is not None:
                    return reuse, False
                request_id = uuid.uuid4().hex
                try:
                    self._conn.execute(
                        "INSERT INTO approvals"
                        " (id, digest, subject, server, tool, args_redacted, args_sha256,"
                        "  state, created_at, expires_at, decided_by, decided_at,"
                        "  request_reason, decision_reason)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, '', '', '', ?, '')",
                        (
                            request_id,
                            digest,
                            subject,
                            server,
                            tool,
                            args_redacted,
                            args_sha256,
                            now_iso,
                            request_reason,
                        ),
                    )
                    self._conn.commit()
                    fresh = self._to_approval(
                        self._conn.execute(
                            "SELECT * FROM approvals WHERE id = ?", (request_id,)
                        ).fetchone()
                    )
                    if fresh is None:
                        raise ToolGateError(
                            "store", "Die neue Anfrage liess sich nicht lesen."
                        )
                    return fresh, True
                except sqlite3.IntegrityError:
                    # Der Teilindex schlägt an: ein zweiter Schreiber war schneller.
                    self._conn.rollback()
                    winner = self._conn.execute(
                        "SELECT * FROM approvals WHERE digest = ? AND state = 'pending'"
                        " ORDER BY created_at DESC, id DESC LIMIT 1",
                        (digest,),
                    ).fetchone()
                    found = self._to_approval(winner)
                    if found is not None:
                        return found, False
                    # Kein Treffer in der Ablage: den Anlageversuch erneut lesen.
                except sqlite3.OperationalError as exc:
                    self._conn.rollback()
                    self._raise_busy(exc)
        raise ToolGateError(
            "store", "Die Anfrage liess sich weder lesen noch anlegen."
        )

    @staticmethod
    def _living_state_of(record: ApprovalRecord, now_iso: str) -> str | None:
        """Lebend für die Wiederverwendung nach R29: pending, gültiges granted, denied."""
        if record.state == "pending":
            return "pending"
        if record.state == "denied":
            return "denied"
        if record.state == "granted" and record.expires_at > now_iso:
            return "granted"
        return None

    def decide_request(
        self,
        request_id: str,
        *,
        decision: str,
        decided_by: str,
        decided_at: str,
        decision_reason: str,
        expires_at: str = "",
    ) -> bool:
        """R32: Grant oder Deny, nur aus `pending`; sonst False (nach aussen 409)."""
        rows = self._work(
            "UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?,"
            " decision_reason = ?, expires_at = ?"
            " WHERE id = ? AND state = 'pending'",
            (decision, decided_by, decided_at, decision_reason, expires_at, request_id),
        )
        return rows > 0

    def consume_request(self, request_id: str, now_iso: str) -> bool:
        """R31: UPDATE auf `consumed`, nur bei `granted` und Frist in der Zukunft."""
        rows = self._work(
            "UPDATE approvals SET state = 'consumed'"
            " WHERE id = ? AND state = 'granted' AND expires_at > ?",
            (request_id, now_iso),
        )
        return rows > 0

    def drop_request(self, request_id: str) -> bool:
        """R62: hebt jede Anfrage des Betreibers auf (Zustand `expired`)."""
        rows = self._work(
            "UPDATE approvals SET state = 'expired' WHERE id = ?", (request_id,)
        )
        return rows > 0

    def get_request(self, request_id: str) -> ApprovalRecord | None:
        """Eine Anfrage nach Kennung; sonst None (API6)."""
        row = self._fetch_one("SELECT * FROM approvals WHERE id = ?", (request_id,))
        return self._to_approval(row)

    def list_requests(self, state: str | None = None) -> list[ApprovalRecord]:
        """Liste der Anfragen, älteste zuerst; optional nach Zustand gefiltert (R34)."""
        if state is None:
            sql = "SELECT * FROM approvals ORDER BY created_at, id"
            rows = self._fetch_all(sql, ())
        else:
            sql = "SELECT * FROM approvals WHERE state = ? ORDER BY created_at, id"
            rows = self._fetch_all(sql, (state,))
        return [record for record in (self._to_approval(row) for row in rows) if record]

    def _fetch_all(self, sql: str, params: Sequence[Any]) -> list[sqlite3.Row]:
        try:
            with self._write_lock:
                return list(self._conn.execute(sql, tuple(params)).fetchall())
        except sqlite3.OperationalError as exc:  # _raise_busy endet immer (NoReturn)
            self._raise_busy(exc)

    @staticmethod
    def _to_approval(row: sqlite3.Row | None) -> ApprovalRecord | None:
        """Zeile der Tabelle approvals als ApprovalRecord (DM4)."""
        if row is None:
            return None
        return ApprovalRecord(
            id=row["id"],
            digest=row["digest"],
            subject=row["subject"],
            server=row["server"],
            tool=row["tool"],
            args_redacted=row["args_redacted"],
            args_sha256=row["args_sha256"],
            state=row["state"],
            created_at=row["created_at"],
            expires_at=row["expires_at"] or "",
            decided_by=row["decided_by"] or "",
            decided_at=row["decided_at"] or "",
            request_reason=row["request_reason"],
            decision_reason=row["decision_reason"] or "",
        )

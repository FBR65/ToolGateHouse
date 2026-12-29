"""Ablage: Sitzungen und Freigaben in SQLite mit WAL und busy_timeout (R57)."""

from __future__ import annotations


class Store:
    def __init__(self, path: str, busy_timeout_ms: int = 5000) -> None:
        raise NotImplementedError("ST1: Ablage")

    def ensure_schema(self) -> None:
        raise NotImplementedError("ST1: Ablage")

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
        raise NotImplementedError("ST1: Ablage")

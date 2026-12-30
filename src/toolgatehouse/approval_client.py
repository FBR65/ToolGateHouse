"""Freigabe-Client: HTTP an den Freigabedienst, dem Kern übergeben (R29, R31, R38, R39, R63).

Der Kern kennt nur dieses Protokoll (ApprovalService); der Client nutzt httpx
und sendet das Token aus TGH_APPROVAL_TOKEN als Bearer (R37). Jede Antwort des
Dienstes ausser HTTP 200 und HTTP 409 — auch 401, 403, 422 und 5xx — erzeugt
ApprovalUnreachable; das Zeitlimit kommt aus TGH_APPROVAL_TIMEOUT_S (R38).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from .core import ApprovalResponse, ApprovalUnreachable  # noqa: F401 — Protokoll


class ApprovalHttpClient:
    """Client für Anfrage und Verbrauch; dem Kern übergeben (R63)."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        timeout_s: float,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._token = token
        self._timeout_s = timeout_s
        self._client = httpx.Client(
            base_url=base_url, timeout=timeout_s, transport=transport
        )

    def create_or_get(
        self,
        *,
        subject: str,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        digest: str,
        request_reason: str,
    ) -> ApprovalResponse:
        """API1 (R29, R37)."""
        raise NotImplementedError("ST2 GREEN: create_or_get")

    def consume(self, request_id: str) -> str:
        """API2 (R31, R39): HTTP 409 liefert den Zustand, sonst `granted`."""
        raise NotImplementedError("ST2 GREEN: consume")

    def close(self) -> None:
        """Schliesst die verbleibenden Verbindungen."""
        self._client.close()

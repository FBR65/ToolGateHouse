"""Freigabe-Client: HTTP an den Freigabedienst, dem Kern übergeben (R29, R31, R38, R39, R63).

Der Kern kennt nur dieses Protokoll (ApprovalService); der Client nutzt httpx
und sendet das Token aus TGH_APPROVAL_TOKEN als Bearer (R37). Jede Antwort des
Dienstes ausser HTTP 200 und HTTP 409 — auch 401, 403, 422 und 5xx — erzeugt
ApprovalUnreachable; das Zeitlimit kommt aus TGH_APPROVAL_TIMEOUT_S (R38).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

import httpx

from .core import ApprovalResponse, ApprovalUnreachable


class ApprovalHttpClient:
    """Client für Anfrage und Verbrauch; antwortet mit ApprovalResponse an den Kern (R63)."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        timeout_s: float,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Das Token aus TGH_APPROVAL_TOKEN läuft als Bearer-Kopf mit (R37)."""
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
        terms: Sequence[Mapping[str, Any]] = (),
    ) -> ApprovalResponse:
        """API1 (R29): Anfrage anlegen oder die neueste lebende abholen."""
        koerper: dict[str, Any] = {
            "subject": subject,
            "server": server,
            "tool": tool,
            "args": dict(args),
            "request_reason": request_reason,
        }
        if terms:
            koerper["terms"] = [dict(item) for item in terms]
        response = self._post("/v1/requests", koerper)
        if response.status_code not in (200, 409):
            raise ApprovalUnreachable(
                f"Der Freigabedienst antwortet {response.status_code} (R38)."
            )
        data = self._payload(response)
        return ApprovalResponse(
            id=str(data["id"]),
            digest=str(data["digest"]),
            state=str(data["state"]),
            request_reason=str(data.get("request_reason", "")),
            decision_reason=str(data.get("decision_reason", "")),
        )

    def consume(self, request_id: str) -> str:
        """API2 (R31, R39): HTTP 200 → `granted`; 409 → der Zustand aus dem Körper."""
        response = self._post(f"/v1/requests/{quote(request_id, safe='')}/consume", {})
        if response.status_code == 200:
            # Ein gültiger Termin wurde gerade verbraucht; der Kern führt aus (R49).
            return "granted"
        if response.status_code == 409:
            data = self._payload(response)
            state = str(data.get("state", ""))
            if state in ("pending", "consumed", "denied", "expired"):
                return state
            raise ApprovalUnreachable(
                "Der Freigabedienst meldet einen fremden Zustand (R38)."
            )
        raise ApprovalUnreachable(
            f"Der Freigabedienst antwortet {response.status_code} (R38)."
        )

    def _post(self, path: str, body: dict[str, Any]) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self._token}"}  # R37
        try:
            return self._client.post(path, json=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ApprovalUnreachable(
                f"Der Freigabedienst antwortet nicht ({type(exc).__name__}: {exc})."
            ) from exc

    @staticmethod
    def _payload(response: httpx.Response) -> dict[str, Any]:
        """JSON-Körper der Dienstantwort; ohne JSON zählt die Antwort als falsch (R38)."""
        try:
            data = response.json()
        except ValueError as exc:
            raise ApprovalUnreachable("Der Freigabedienst meldet kein JSON (R38).") from exc
        if not isinstance(data, dict):
            raise ApprovalUnreachable(
                "Der Freigabedienst meldet keinen Datensatz (R38)."
            )
        return data

    def close(self) -> None:
        """Schliesst die verbleibenden Verbindungen."""
        self._client.close()

"""T29 (R29, R33, R39): eine Freigabe gilt nach der Frist als expired."""

from __future__ import annotations

import time
from datetime import UTC, datetime

import support
from support_approval import (
    APPROVE_HEADERS,
    GATEWAY_TOKEN,
    approve_route,
    auth,
    get_detail,
    post_request,
    real_service_gateway,
    service,
)

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL

_TEXT = "%Y-%m-%dT%H:%M:%S.%fZ"


def test_t29_expired_grant_creates_new_request_on_next_call(tmp_path):
    """Abgelaufene Freigabe: der erneute Aufruf endet mit approval_required und neuer Anfrage."""
    env = real_service_gateway(tmp_path, approval_ttl_s=1)
    first = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert first.code == "approval_required"
    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    assert len(listing) == 1
    old_id = listing[0]["id"]

    assert approve_route(env.page, old_id).status_code == 200
    time.sleep(1.1)

    second = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert second.ok is False
    assert second.code == "approval_required"
    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    pending = [row for row in listing if row["state"] == "pending"]
    assert len(pending) == 1
    assert pending[0]["id"] != old_id
    # Die abgelaufene Zeile steht unverändert als expired (R33) und nichts lief.
    expired = get_detail(env.page, old_id, APPROVE_HEADERS)
    assert expired["state"] == "expired"
    assert expired["expires_at"] != ""
    assert env.executor.calls == []


def test_t29_consume_after_expiry_returns_409_with_expired(tmp_path):
    """Verbrauch einer abgelaufenen Freigabe im Rennen: HTTP 409 mit dem Zustand (R31, R39)."""
    env = real_service_gateway(tmp_path, approval_ttl_s=1)
    request_id = post_request(env.page, args={"x": 1}).json()["id"]
    assert approve_route(env.page, request_id).status_code == 200
    time.sleep(1.1)
    response = env.page.post(
        f"/v1/requests/{request_id}/consume", headers=auth(GATEWAY_TOKEN)
    )
    assert response.status_code == 409
    assert response.json() == {"state": "expired"}


def test_t29_created_without_grant_keeps_empty_expires(tmp_path):
    """Eine offene Anfrage trägt keine Frist; grant erst mit der Entscheidung (R32)."""
    with service(tmp_path) as (_app, client):
        body = post_request(client, args={"x": 1}).json()
        detail = get_detail(client, body["id"], APPROVE_HEADERS)
        assert detail["state"] == "pending"
        assert detail["expires_at"] == ""
        # Die Frist beginnt erst mit der Freigabe (R32, R33).
        created = datetime.strptime(detail["created_at"], _TEXT).replace(tzinfo=UTC)
        assert created is not None

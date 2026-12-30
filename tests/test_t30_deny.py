"""T30 (R32, R29, R39, RIS14): Ablehnen ergibt approval_denied und bleibt stehen."""

from __future__ import annotations

import support
from support_approval import (
    APPROVE_HEADERS,
    deny_route,
    get_detail,
    post_request,
    real_service_gateway,
    service,
)

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


def test_t30_deny_sets_denied_with_reason_and_empty_expires(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]

        response = deny_route(client, request_id, "Vertraut dem Ziel nicht.")
        assert response.status_code == 200
        assert response.json() == {"state": "denied"}

        detail = get_detail(client, request_id, APPROVE_HEADERS)
        assert detail["state"] == "denied"
        assert detail["decision_reason"] == "Vertraut dem Ziel nicht."
        assert detail["expires_at"] == ""
        assert detail["decided_by"] == "frank"


def test_t30_gateway_call_stays_denied_and_request_is_not_reset(tmp_path):
    """Ein erneuter Aufruf bleibt abgelehnt; die Anfrage wird nie zurückgesetzt (R29, R39)."""
    env = real_service_gateway(tmp_path)
    assert env.gateway.call(env.session, SERVER, TOOL, {"x": 1}).code == "approval_required"
    request_id = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()[0]["id"]
    assert deny_route(env.page, request_id, "Nein, zu riskant.").status_code == 200

    for _attempt in range(3):
        assert env.gateway.call(env.session, SERVER, TOOL, {"x": 1}).code == "approval_denied"
    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    assert listing == [get_detail(env.page, request_id, APPROVE_HEADERS)]
    # Der Zustand der Zeile bleibt unverändert denied (R29).
    assert listing[0]["state"] == "denied"
    assert env.executor.calls == []


def test_t30_deny_without_reason_is_422(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]
        response = deny_route(client, request_id, "")
        assert response.status_code == 422
        assert detail_state(client, request_id) == "pending"


def detail_state(client, request_id: str) -> str:
    from support_approval import GATEWAY_TOKEN, auth

    return get_detail(client, request_id, auth(GATEWAY_TOKEN))["state"]

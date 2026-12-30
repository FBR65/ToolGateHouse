"""T32 (R22, R35, R36): Rollen sind getrennt; unbekanntes oder fehlendes Token 401."""

from __future__ import annotations

from support_approval import (
    APPROVE_HEADERS,
    GATEWAY_HEADERS,
    READ_HEADERS,
    approve_route,
    deny_route,
    post_request,
    service,
)

CREATE_BODY = {
    "subject": "bot",
    "server": "srv1",
    "tool": "t1",
    "args": {"x": 1},
    "request_reason": "Server srv1, Werkzeug t1, Scope der Sitzung",
}


def test_t32_gateway_token_cannot_approve_deny_or_read(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]
        approve = client.post(
            f"/v1/requests/{request_id}/approve",
            json={"decision_reason": ""},
            headers=GATEWAY_HEADERS,
        )
        assert approve.status_code == 403
        deny = client.post(
            f"/v1/requests/{request_id}/deny",
            json={"decision_reason": "Grund"},
            headers=GATEWAY_HEADERS,
        )
        assert deny.status_code == 403
        listing = client.get("/v1/requests", headers=GATEWAY_HEADERS)
        assert listing.status_code == 403


def test_t32_approve_token_cannot_create_or_consume(tmp_path):
    with service(tmp_path) as (_app, client):
        response = client.post("/v1/requests", json=CREATE_BODY, headers=APPROVE_HEADERS)
        assert response.status_code == 403
        request_id = post_request(client, args={"x": 1}).json()["id"]
        assert approve_route(client, request_id).status_code == 200
        consume = client.post(f"/v1/requests/{request_id}/consume", headers=APPROVE_HEADERS)
        assert consume.status_code == 403


def test_t32_read_token_reads_list_and_detail_only(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]
        assert client.get("/v1/requests", headers=READ_HEADERS).status_code == 200
        detail = client.get(f"/v1/requests/{request_id}", headers=READ_HEADERS)
        assert detail.status_code == 200
        assert detail.json()["id"] == request_id
        create = client.post("/v1/requests", json=CREATE_BODY, headers=READ_HEADERS)
        assert create.status_code == 403
        consume = client.post(f"/v1/requests/{request_id}/consume", headers=READ_HEADERS)
        assert consume.status_code == 403
        deny = client.post(
            f"/v1/requests/{request_id}/deny",
            json={"decision_reason": "Grund"},
            headers=READ_HEADERS,
        )
        assert deny.status_code == 403


def test_t32_missing_unknown_and_broken_tokens_are_401(tmp_path):
    with service(tmp_path) as (_app, client):
        unknown = {"Authorization": "Bearer unbekanntes-token"}
        absent = {}
        malformed = {"Authorization": "Basic nichteinbearer"}
        for header in (unknown, absent, malformed):
            created = client.post("/v1/requests", json=CREATE_BODY, headers=header)
            assert created.status_code == 401
            listing = client.get("/v1/requests", headers=header)
            assert listing.status_code == 401
        request_id = post_request(client, args={"x": 1}).json()["id"]
        for header in (unknown, absent, malformed):
            consumed = client.post(f"/v1/requests/{request_id}/consume", headers=header)
            assert consumed.status_code == 401


def test_t32_gateway_consumes_after_grant(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]
        assert approve_route(client, request_id).status_code == 200
        consumed = client.post(f"/v1/requests/{request_id}/consume", headers=GATEWAY_HEADERS)
        assert consumed.status_code == 200
        assert consumed.json() == {"state": "consumed"}


def test_t32_deny_helper_kept_for_the_page_flow(tmp_path):
    """deny aus der Rolle approve bleibt API4 (R32)."""
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 2}).json()["id"]
        assert deny_route(client, request_id, "Sorgfalt zuerst.").status_code == 200
        assert post_request(client, args={"x": 1}).status_code == 200

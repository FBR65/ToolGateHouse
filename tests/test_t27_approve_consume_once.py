"""T27 (R31, R32): Freigeben und Verbrauchen führt genau einmal aus."""

from __future__ import annotations

from datetime import UTC, datetime

from support_approval import APPROVE_TOKEN, GATEWAY_TOKEN, auth, post_request, service

_TEXT = "%Y-%m-%dT%H:%M:%S.%fZ"


def test_t27_approve_then_consume_exactly_once(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"n": 1}).json()["id"]

        granted = client.post(
            f"/v1/requests/{request_id}/approve",
            json={"decision_reason": "Freigegeben für den Test."},
            headers=auth(APPROVE_TOKEN),
        )
        assert granted.status_code == 200
        grant_body = granted.json()
        assert grant_body["state"] == "granted"
        assert grant_body["expires_at"] != ""

        consumed = client.post(
            f"/v1/requests/{request_id}/consume", headers=auth(GATEWAY_TOKEN)
        )
        assert consumed.status_code == 200
        assert consumed.json() == {"state": "consumed"}

        second_consume = client.post(
            f"/v1/requests/{request_id}/consume", headers=auth(GATEWAY_TOKEN)
        )
        assert second_consume.status_code == 409
        assert second_consume.json() == {"state": "consumed"}


def test_t27_approve_again_after_decision_is_409(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"n": 2}).json()["id"]
        client.post(
            f"/v1/requests/{request_id}/approve",
            json={"decision_reason": ""},
            headers=auth(APPROVE_TOKEN),
        )
        again = client.post(
            f"/v1/requests/{request_id}/approve",
            json={"decision_reason": ""},
            headers=auth(APPROVE_TOKEN),
        )
        assert again.status_code == 409
        assert again.json() == {"state": "granted"}


def test_t27_approve_sets_expires_at_within_ttl(tmp_path):
    """R32: expires_at = jetzt + TGH_APPROVAL_TTL_S (im Test 123 s)."""
    with service(tmp_path, approval_ttl_s=123) as (_app, client):
        request_id = post_request(client, args={"n": 3}).json()["id"]
        body = client.post(
            f"/v1/requests/{request_id}/approve",
            json={"decision_reason": ""},
            headers=auth(APPROVE_TOKEN),
        ).json()
        detail = client.get(f"/v1/requests/{request_id}", headers=auth(APPROVE_TOKEN)).json()
        created = datetime.strptime(detail["created_at"], _TEXT).replace(tzinfo=UTC)
        granted = datetime.strptime(body["expires_at"], _TEXT).replace(tzinfo=UTC)
        delta = (granted - created).total_seconds()  # Entscheidung liegt Millisekunden später
        assert 122.0 <= delta <= 123.2, delta
        assert detail["decided_by"] == "frank"
        assert detail["decided_at"] != ""

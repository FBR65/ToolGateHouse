"""Client-Grundlagen (R37 bis R39): Bearer, Zustandskette 409, falsche Antworten."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from toolgatehouse.approval_client import ApprovalHttpClient, ApprovalUnreachable


def make_client(handler: Any) -> ApprovalHttpClient:
    """Client mit festgesetzter Antwortstelle (R63)."""
    return ApprovalHttpClient(
        base_url="http://approval.test",
        token="gateway-token",
        timeout_s=2.0,
        transport=httpx.MockTransport(handler),
    )


def test_r37_client_sends_bearer_and_body():
    """R37: das Token läuft als Bearer; der Körper trägt die API-Felder (R29)."""
    seen: dict[str, Any] = {}

    def spy(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("authorization")
        seen["body"] = json_of(request.content)
        seen["path"] = request.url.path
        return httpx.Response(
            200,
            json={
                "id": "req-1", "digest": "a" * 32, "state": "pending",
                "request_reason": "r", "decision_reason": "",
            },
        )

    def json_of(content: bytes) -> Any:
        import json

        return json.loads(content.decode("utf-8"))

    response = make_client(spy).create_or_get(
        subject="bot", server="srv1", tool="t1",
        args={"x": 1}, digest="a" * 32, request_reason="r",
    )
    assert seen["authorization"] == "Bearer gateway-token"
    assert seen["path"] == "/v1/requests"
    assert seen["body"] == {
        "subject": "bot", "server": "srv1", "tool": "t1",
        "args": {"x": 1}, "request_reason": "r",
    }
    assert response.id == "req-1"
    assert response.state == "pending"
    assert response.digest == "a" * 32


def test_r39_consume_409_carries_the_state():
    """R39: HTTP 409 mit Zustand; der Aufrufer mappingt weiter (T33 am echten Client)."""
    for state in ("pending", "consumed", "denied", "expired"):
        client = make_client(
            lambda request, state=state: httpx.Response(409, json={"state": state})
        )
        assert client.consume("req-1") == state


def test_r31_consume_200_returns_granted():
    """R31: HTTP 200 bedeutet, ein gültiger Termin wurde verbraucht."""
    client = make_client(lambda request: httpx.Response(200, json={"state": "consumed"}))
    assert client.consume("req-1") == "granted"


def test_r38_wrong_status_is_unreachable():
    """R38: auch 401, 403, 422 und 5xx ergeben ApprovalUnreachable."""
    for status in (401, 403, 422, 500, 503):
        client = make_client(lambda request, status=status: httpx.Response(status))
        with pytest.raises(ApprovalUnreachable):
            client.consume("req-1")
        with pytest.raises(ApprovalUnreachable):
            client.create_or_get(
                subject="bot", server="srv1", tool="t1", args={},
                digest="a" * 32, request_reason="r",
            )


def test_r38_broken_json_is_unreachable():
    """R38: kein JSON oder kein Datensatz zählt wie eine falsche Antwort."""
    client = make_client(lambda request: httpx.Response(200, content=b"kein json"))
    with pytest.raises(ApprovalUnreachable):
        client.create_or_get(
            subject="bot", server="srv1", tool="t1", args={},
            digest="a" * 32, request_reason="r",
        )
    list_answer = make_client(
        lambda request: httpx.Response(200, json=[{"id": "x"}])
    )
    with pytest.raises(ApprovalUnreachable):
        list_answer.create_or_get(
            subject="bot", server="srv1", tool="t1", args={},
            digest="a" * 32, request_reason="r",
        )
    broken_consume = make_client(
        lambda request: httpx.Response(409, content=b"kein json")
    )
    with pytest.raises(ApprovalUnreachable):
        broken_consume.consume("req-1")


def test_r38_409_without_usable_state_is_unreachable():
    """R38, R39: ein 409 ohne bekannten Zustand kommt nicht durch."""
    client = make_client(lambda request: httpx.Response(409, json={"state": "wunder"}))
    with pytest.raises(ApprovalUnreachable):
        client.consume("req-1")


def test_r38_create_409_is_not_unreachable():
    """R38-Fussnote: HTTP 409 ist keine unerreichbare Antwort (R39-Leseform)."""
    client = make_client(
        lambda request: httpx.Response(
            409,
            json={
                "id": "req-9", "digest": "b" * 32, "state": "denied",
                "request_reason": "r", "decision_reason": "Nein.",
            },
        )
    )
    response = client.create_or_get(
        subject="bot", server="srv1", tool="t1", args={}, digest="b" * 32,
        request_reason="r",
    )
    assert response.state == "denied"
    assert response.decision_reason == "Nein."

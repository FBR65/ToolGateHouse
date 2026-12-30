"""Fehlwege der Aktionspfade und Entscheidungsendpunkte (API3, API4, API10, API11)."""

from __future__ import annotations

import support
from starlette.testclient import TestClient
from support_approval import (
    APPROVE_HEADERS,
    APPROVE_TOKEN,
    READ_TOKEN,
    approve_route,
    cookie_login,
    deny_route,
    make_app,
    make_runtime,
    post_request,
    service,
    token_sha,
)

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


def setup_runtime(tmp_path):
    app = make_app(make_runtime(tmp_path))
    page = TestClient(app, follow_redirects=False)
    return app, page


def test_api3_and_api4_unknown_request_are_404(tmp_path):
    _app, page = setup_runtime(tmp_path)
    assert approve_route(page, "fehlt").status_code == 404
    assert deny_route(page, "fehlt", "Grund").status_code == 404


def test_api4_deny_after_decision_is_409_with_state(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]
        assert approve_route(client, request_id).status_code == 200
        twice = deny_route(client, request_id, "Zu spät.")
        assert twice.status_code == 409
        assert twice.json() == {"state": "granted"}


def test_api10_and_11_reject_without_or_with_wrong_cookie(tmp_path):
    app, page = setup_runtime(tmp_path)
    post_request(page, args={"x": 1})
    request_id = page.get(
        "/v1/requests", headers={"Authorization": f"Bearer {READ_TOKEN}"}
    ).json()[0]["id"]

    invalid_cookie = "0" * 64
    for path in (f"/ui/requests/{request_id}/approve", f"/ui/requests/{request_id}/deny"):
        for jar, expected in [(None, 401), ({"tgh_approve": invalid_cookie}, 401)]:
            probe = TestClient(app, cookies=jar, follow_redirects=False)
            answer = probe.post(path)
            assert answer.status_code == expected, (path, jar)
            # Die Fehlseite trägt die Köpfe von R41.
            assert answer.headers["X-Frame-Options"] == "DENY"
    # Cookie der Rolle read: 403 (R40, API10/11).
    wrong_role = TestClient(app, follow_redirects=False)
    cookie_login(wrong_role, token_sha(READ_TOKEN))
    assert wrong_role.post(f"/ui/requests/{request_id}/approve").status_code == 403
    assert wrong_role.post(
        f"/ui/requests/{request_id}/deny", data={"reason": "etwas"}
    ).status_code == 403
    # Der Zustand der Anfrage bleibt von alledem unberührt (R41).
    detail = page.get(f"/v1/requests/{request_id}", headers=APPROVE_HEADERS)
    assert detail.json()["state"] == "pending"


def test_api10_decided_request_is_409_page(tmp_path):
    _app, page = setup_runtime(tmp_path)
    request_id = post_request(page, args={"x": 1}).json()["id"]
    assert approve_route(page, request_id).status_code == 200
    cookie_login(page, token_sha(APPROVE_TOKEN))
    second = page.post(f"/ui/requests/{request_id}/approve")
    assert second.status_code == 409
    assert second.headers["X-Frame-Options"] == "DENY"
    assert "nicht mehr offen (Zustand granted)" in second.text


def test_page_renders_nested_and_list_values_escaped(tmp_path):
    """R34, R65: verschachtelte Werte erscheinen als Text; die Seite maskiert (R41)."""
    args = {"meta": {"note": "bitte <prüfen>", "liste": ["a", "b"]}}
    with service(tmp_path) as (_app, client):
        post_request(client, args=args)
        cookie_login(client, token_sha(APPROVE_TOKEN))
        markup = client.get("/").text
        assert "bitte &lt;prüfen&gt;" in markup
        assert "liste: [a, b]" in markup
        assert "<prüfen>" not in markup
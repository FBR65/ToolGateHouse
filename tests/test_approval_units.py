"""Grundlagen ST2: Router eingehängt, Tokens gelesen, Anzeigeformeln, Secure-Cookie."""

from __future__ import annotations

import support
from fastapi import FastAPI
from starlette.testclient import TestClient
from support_approval import (
    APPROVE_TOKEN,
    GATEWAY_TOKEN,
    READ_TOKEN,
    STRANGER_TOKEN,
    approve_route,
    make_app,
    make_runtime,
    post_request,
    service,
    token_sha,
    write_tokens_file,
)

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


def test_r27_module_app_is_a_mountable_fastapi_instance():
    """toolgatehouse.approval:app existiert und der Router hängt in fremde Apps ein (R27)."""
    from toolgatehouse.approval import app as module_app

    assert module_app.title == "ToolGateHouse Freigabedienst"

    other = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    other.include_router(module_app.router)
    client = TestClient(other)
    assert client.get("/healthz").json() == {"ok": True}


def test_r27_healthz_without_auth(tmp_path):
    with service(tmp_path) as (_app, client):
        assert client.get("/healthz").json() == {"ok": True}
        # /healthz braucht kein Token (API7).
        assert client.get("/healthz", headers={"Authorization": "Bearer fremd"}).json() == {"ok": True}


def test_api6_unknown_request_is_404(tmp_path):
    with service(tmp_path) as (_app, client):
        response = client.get("/v1/requests/fehlt", headers={"Authorization": f"Bearer {READ_TOKEN}"})
        assert response.status_code == 404
        consume = client.post(
            "/v1/requests/fehlt/consume", headers={"Authorization": f"Bearer {GATEWAY_TOKEN}"}
        )
        assert consume.status_code == 404


def test_api5_state_filter_and_422_on_unknown_filter(tmp_path):
    with service(tmp_path) as (_app, client):
        post_request(client, args={"x": 1})
        listing = client.get(
            "/v1/requests", params={"state": "pending"}, headers={"Authorization": f"Bearer {READ_TOKEN}"}
        )
        assert listing.status_code == 200
        assert len(listing.json()) == 1
        bad = client.get(
            "/v1/requests", params={"state": "kaenzler"}, headers={"Authorization": f"Bearer {READ_TOKEN}"}
        )
        assert bad.status_code == 422
        missing = client.get(
            "/v1/requests", params={"state": "denied"}, headers={"Authorization": f"Bearer {READ_TOKEN}"}
        )
        assert missing.status_code == 200 and missing.json() == []


def test_r33_expired_grant_shows_expired_in_listing(tmp_path):
    """R33: abgelaufenes granted erscheint beim Zugriff als expired, nicht als granted."""
    import time

    with service(tmp_path, approval_ttl_s=1) as (_app, client):
        body = post_request(client, args={"x": 1}).json()
        assert approve_route(client, body["id"]).status_code == 200
        time.sleep(1.05)
        detail = client.get(
            f"/v1/requests/{body['id']}", headers={"Authorization": f"Bearer {READ_TOKEN}"}
        ).json()
        assert detail["state"] == "expired"


def test_r40_secure_cookie_when_binding_outside_loopback(tmp_path):
    """R61, RIS8: ausserhalb von Loopback trägt das Cookie Secure."""
    runtime = make_runtime(tmp_path, approval_host="0.0.0.0")
    app = make_app(runtime)
    client = TestClient(app, follow_redirects=False)
    cookie = client.post("/login", data={"token": APPROVE_TOKEN}).headers["set-cookie"]
    assert "Secure" in cookie


def test_r35_tokens_reader_fails_closed_on_broken_file(tmp_path):
    from toolgatehouse.approval import read_tokens, resolve_token

    path = tmp_path / "kaputt.yaml"
    path.write_text("- {sha256: abc\n", encoding="utf-8")
    tokens = read_tokens(str(path))
    assert tokens == []
    assert resolve_token(tokens, STRANGER_TOKEN) is None
    assert resolve_token(read_tokens(str(tmp_path / "gibtesnicht.yaml")), APPROVE_TOKEN) is None


def test_r35_roles_restrained_to_the_enumeration(tmp_path):
    """Ein Eintrag mit unbekannter Rolle wird beim Lesen beiseite gelegt (R35)."""
    from toolgatehouse.approval import read_tokens, resolve_token

    path = write_tokens_file(tmp_path / "t.yaml", extra=[("fremd", "fremd", "kaenzler")])
    tokens = read_tokens(str(path))
    assert all(entry["role"] in {"gateway", "read", "approve"} for entry in tokens)
    assert resolve_token(tokens, "fremd") is None
    assert resolve_token(tokens, APPROVE_TOKEN) == ("frank", "approve")


def test_r35_reader_fails_closed_against_broken_shapes(tmp_path):
    """Auch eine Wurzel ausserhalb der Liste und fremde Zeilentypen schlagen leer zu (R35)."""
    import yaml

    from toolgatehouse.approval import read_tokens, resolve_token

    mapping_root = tmp_path / "wurzel.yaml"
    mapping_root.write_text("subject: frank\n", encoding="utf-8")
    assert read_tokens(str(mapping_root)) == []

    mixed = tmp_path / "gemischt.yaml"
    mixed.write_text(
        yaml.safe_dump(
            [
                "nur text",
                {"sha256": token_sha(APPROVE_TOKEN), "subject": "frank", "role": "approve"},
                {"sha256": token_sha(GATEWAY_TOKEN), "subject": "bot", "role": "kaenzler"},
            ]
        ),
        encoding="utf-8",
    )
    tokens = read_tokens(str(mixed))
    assert tokens == [
        {"sha256": token_sha(APPROVE_TOKEN), "subject": "frank", "role": "approve"}
    ]
    assert resolve_token(tokens, APPROVE_TOKEN) == ("frank", "approve")
    assert resolve_token(tokens, GATEWAY_TOKEN) is None

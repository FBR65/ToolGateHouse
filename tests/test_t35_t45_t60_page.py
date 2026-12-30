"""T35, T45, T60 (R40 bis R42, R34, R45, R65): die Freigabeseite."""

from __future__ import annotations

from support_approval import (
    APPROVE_HEADERS,
    APPROVE_TOKEN,
    READ_TOKEN,
    cookie_login,
    post_request,
    service,
    token_sha,
)

CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"


# ---------------------------------------------------------------------------
# T35 — Anmeldung und Liste (R40, R41, AK9)
# ---------------------------------------------------------------------------

MARKUP = "<img src=x onerror=alert(1)>"


def test_t35_without_cookie_shows_login_form_with_200(tmp_path):
    with service(tmp_path) as (_app, client):
        response = client.get("/")
        assert response.status_code == 200
        assert 'action="/login"' in response.text
        assert 'name="token"' in response.text
        assert response.headers["Content-Security-Policy"] == CSP
        assert response.headers["X-Frame-Options"] == "DENY"


def test_t35_invalid_token_is_401_wrong_role_is_403(tmp_path):
    with service(tmp_path) as (_app, client):
        invalid = client.post("/login", data={"token": "nichtdaspasswort"})
        assert invalid.status_code == 401
        wrong_role = client.post("/login", data={"token": READ_TOKEN})
        assert wrong_role.status_code == 403


def test_t35_login_sets_cookie_with_ttl_and_redirect(tmp_path):
    with service(tmp_path, cookie_ttl_s=1234) as (_app, client):
        response = client.post("/login", data={"token": APPROVE_TOKEN})
        assert response.status_code == 303
        assert response.headers["Location"] == "/"
        cookie = response.headers["set-cookie"]
        assert cookie.startswith("tgh_approve=")
        assert token_sha(APPROVE_TOKEN) in cookie
        assert "HttpOnly" in cookie
        assert "SameSite=Strict" in cookie
        assert "Max-Age=1234" in cookie


def test_t35_after_login_lists_pending_with_reasons(tmp_path):
    with service(tmp_path) as (_app, client):
        denied_id = post_request(client, args={"x": 1}).json()["id"]
        client.post(
            f"/v1/requests/{denied_id}/deny",
            json={"decision_reason": "War zu breit geladen."},
            headers=APPROVE_HEADERS,
        )
        pending_id = post_request(client, args={"x": 2}).json()["id"]
        cookie_login(client, token_sha(APPROVE_TOKEN))

        page = client.get("/")
        assert page.status_code == 200
        markup = page.text
        assert pending_id in markup
        assert denied_id not in markup  # nur offene Anfragen (R41)
        assert "Anlagegrund" in markup
        assert "Entscheidungsgrund" in markup
        assert f'action="/ui/requests/{pending_id}/approve"' in markup
        assert f'action="/ui/requests/{pending_id}/deny"' in markup
        assert 'name="reason"' in markup
        assert "<script" not in markup.lower()
        assert 'method="post"' in markup
        assert response_csp_ok(page)


def test_t35_ui_approve_grants_and_deny_requires_reason(tmp_path):
    with service(tmp_path) as (_app, client):
        first_id = post_request(client, args={"x": 1}).json()["id"]
        second_id = post_request(client, args={"x": 2}).json()["id"]
        cookie_login(client, token_sha(APPROVE_TOKEN))

        approve = client.post(f"/ui/requests/{first_id}/approve")
        assert approve.status_code == 303
        assert get_request_detail(client, first_id)["state"] == "granted"

        deny_missing = client.post(f"/ui/requests/{second_id}/deny", data={"reason": ""})
        assert deny_missing.status_code == 422
        assert deny_missing.headers["X-Frame-Options"] == "DENY"
        deny = client.post(f"/ui/requests/{second_id}/deny", data={"reason": "Nein, zu breit."})
        assert deny.status_code == 303
        assert get_request_detail(client, second_id)["state"] == "denied"


def test_t35_get_on_action_paths_changes_nothing(tmp_path):
    with service(tmp_path) as (_app, client):
        request_id = post_request(client, args={"x": 1}).json()["id"]
        cookie_login(client, token_sha(APPROVE_TOKEN))
        for path in (f"/ui/requests/{request_id}/approve", f"/ui/requests/{request_id}/deny"):
            probe = client.get(path)
            assert probe.status_code == 303
            assert get_request_detail(client, request_id)["state"] == "pending"


def get_request_detail(client, request_id):
    response = client.get(f"/v1/requests/{request_id}", headers=APPROVE_HEADERS)
    assert response.status_code == 200
    return response.json()


def response_csp_ok(response) -> bool:
    return response.headers.get("Content-Security-Policy", "") == CSP


# ---------------------------------------------------------------------------
# T45 — Maskierung und Köpfe (R41)
# ---------------------------------------------------------------------------


def test_t45_markup_argument_appears_as_text_only(tmp_path):
    with service(tmp_path) as (_app, client):
        body = post_request(client, args={"pfad": MARKUP}, subject="Agent <b>Hans</b>").json()
        cookie_login(client, token_sha(APPROVE_TOKEN))
        page = client.get("/")
        assert page.status_code == 200
        markup = page.text
        assert MARKUP not in markup  # unverändertes Markup kommt nicht durch
        assert "&lt;img src=x onerror=alert(1)&gt;" in markup
        assert "Agent &lt;b&gt;Hans&lt;/b&gt;" in markup
        assert response_csp_ok(page)
        assert page.headers["Content-Security-Policy"].endswith("frame-ancestors 'none'")
        assert page.headers["X-Frame-Options"] == "DENY"
        assert body  # die Anfrage liegt vor


def test_t45_markup_in_request_reason_is_escaped(tmp_path):
    with service(tmp_path) as (_app, client):
        post_request(client, args={"x": 1}, reason="Freigabe für <blink>Aufruf</blink> nötig.")
        cookie_login(client, token_sha(APPROVE_TOKEN))
        markup = client.get("/").text
        assert "<blink>" not in markup
        assert "&lt;blink&gt;" in markup


# ---------------------------------------------------------------------------
# T60 — Gesamtlänge und Fingerabdruck (R34, R45, R65)
# ---------------------------------------------------------------------------


def test_t60_view_names_length_and_fingerprint_for_redacted_value(tmp_path):
    with service(tmp_path) as (_app, client):
        body = post_request(client, args={"api_key": "1234567890123", "pfad": "/data"}).json()
        detail = client.get(f"/v1/requests/{body['id']}", headers=APPROVE_HEADERS).json()
        display = detail["args_redacted"]
        assert display["api_key"]["value"] == "[redacted]"
        assert display["api_key"]["redacted"] is True
        assert display["api_key"]["length"] == len("1234567890123")
        assert display["api_key"]["hash8"] == hash8("1234567890123")
        assert display["pfad"] == "/data"


def hash8(value: str) -> str:
    """sha256 des vollen Einzelwertes, erste acht Hexzeichen (R34)."""
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def test_t60_view_names_length_and_fingerprint_for_truncated_value(tmp_path):
    long_value = "X" * 250
    with service(tmp_path) as (_app, client):
        body = post_request(client, args={"pfad": long_value}).json()
        detail = client.get(f"/v1/requests/{body['id']}", headers=APPROVE_HEADERS).json()
        display = detail["args_redacted"]["pfad"]
        assert display["length"] == 250
        assert display["hash8"] == hash8(long_value)
        assert display["value"] == "X" * 200 + "[gekürzt, gesamt 250 Zeichen]"

    # Auch die Seite nennt Gesamtlänge und Fingerabdruck (R34, RIS13).
    with service(tmp_path) as (_app, client):
        post_request(client, args={"pfad": long_value})
        cookie_login(client, token_sha(APPROVE_TOKEN))
        markup = client.get("/").text
        assert "Gesamtlänge 250" in markup
        assert hash8(long_value) in markup


def test_t60_redacted_value_hides_secret_from_view(tmp_path):
    """Der Wert selbst steht nie in der Ansicht (R45, RIS13)."""
    with service(tmp_path) as (_app, client):
        post_request(client, args={"api_key": "supergeheimer-wert"})
        cookie_login(client, token_sha(APPROVE_TOKEN))
        markup = client.get("/").text
        assert "supergeheimer-wert" not in markup
        assert "Gesamtlänge 18" in markup
        assert hash8("supergeheimer-wert") in markup

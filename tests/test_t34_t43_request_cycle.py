"""T34, T43 (R29, R62): nach Verbrauch entsteht eine neue Anfrage; drop hebt die Sperre."""

from __future__ import annotations

import support
from support_approval import (
    APPROVE_HEADERS,
    approve_route,
    deny_route,
    get_detail,
    real_service_gateway,
    run_cli,
)

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


def test_t34_new_request_after_consume_is_pending_new_id(tmp_path):
    """Nach einem Verbrauch entsteht beim nächsten Aufruf eine neue Anfrage (R29, T34)."""
    env = real_service_gateway(tmp_path)
    first = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert first.code == "approval_required"
    old_id = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()[0]["id"]

    assert approve_route(env.page, old_id).status_code == 200
    executed = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert executed.ok is True
    detail = env.page.get(f"/v1/requests/{old_id}", headers=APPROVE_HEADERS).json()
    assert detail["state"] == "consumed"

    third = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert third.ok is False
    assert third.code == "approval_required"
    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    pending = [row for row in listing if row["state"] == "pending"]
    assert len(pending) == 1
    assert pending[0]["id"] != old_id
    assert env.executor.calls == [(SERVER, TOOL, {"x": 1})]


def test_t43_drop_releases_a_denied_request(tmp_path):
    """approval drop setzt die abgelehnte Anfrage auf expired; danach neue Freigabe (R62)."""
    env = real_service_gateway(tmp_path)
    assert env.gateway.call(env.session, SERVER, TOOL, {"x": 1}).code == "approval_required"
    request_id = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()[0]["id"]
    assert deny_route(env.page, request_id, "Nein, zu riskant.").status_code == 200
    assert env.gateway.call(env.session, SERVER, TOOL, {"x": 1}).code == "approval_denied"

    drop = run_cli(tmp_path, "approval", "drop", request_id)
    assert drop.returncode == 0, drop.stderr
    assert "aufgehoben" in drop.stdout
    assert get_detail(env.page, request_id, APPROVE_HEADERS)["state"] == "expired"

    fourth = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert fourth.code == "approval_required"
    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    pending = [row for row in listing if row["state"] == "pending"]
    assert len(pending) == 1
    new_id = pending[0]["id"]
    assert new_id != request_id

    assert approve_route(env.page, new_id).status_code == 200
    executed = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert executed.ok is True


def test_t43_drop_of_unknown_request_exits_2(tmp_path):
    env = real_service_gateway(tmp_path)
    missing = run_cli(tmp_path, "approval", "drop", "nirgendwo")
    assert missing.returncode == 2
    assert "nicht gefunden" in missing.stderr

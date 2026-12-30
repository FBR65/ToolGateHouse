"""T28 (R30, R31, AK3): eine Freigabe deckt nur die bestätigten Argumente."""

from __future__ import annotations

import support
from support_approval import APPROVE_HEADERS, approve_route, real_service_gateway

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


def test_t28_approval_for_args_a_does_not_cover_args_b(tmp_path):
    env = real_service_gateway(tmp_path)
    first = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert first.code == "approval_required"

    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    assert len(listing) == 1
    request_id = listing[0]["id"]

    assert approve_route(env.page, request_id).status_code == 200

    executed = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert executed.ok is True

    other = env.gateway.call(env.session, SERVER, TOOL, {"x": 2})
    assert other.code == "approval_required"

    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    pending = [row for row in listing if row["state"] == "pending"]
    assert len(pending) == 1
    assert pending[0]["id"] != request_id
    assert env.executor.calls == [(SERVER, TOOL, {"x": 1})]

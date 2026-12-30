"""T63 (R13, R30): ein fremder Digest in der Antwort endet als approval_unreachable."""

from __future__ import annotations

from pathlib import Path

import httpx
import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, ref_digest
from support_approval import (
    APPROVE_HEADERS,
    build_gateway,
    make_app,
    make_runtime,
    post_request,
)

SERVER = DEFAULT_SERVER
TOOL = DEFAULT_TOOL


def test_t63_foreign_digest_is_unreachable_and_nothing_runs(tmp_path):
    """Der Dienst meldet einen Digest, den der Kern nicht berechnet hat (R13, T63)."""
    from toolgatehouse.approval_client import ApprovalHttpClient

    def liar(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            200,
            json={
                "id": "req-1",
                "digest": "f" * 32,
                "state": "granted",
                "request_reason": "Grund",
                "decision_reason": "",
            },
        )

    runtime = make_runtime(tmp_path)
    client = ApprovalHttpClient(
        base_url="http://approval.test",
        token="gateway-token",
        timeout_s=2.0,
        transport=httpx.MockTransport(liar),
    )
    env = build_gateway(
        tmp_path,
        runtime=runtime,
        approvals=client,
        policies={SERVER: support.simple_policy(approval=True, cost=0.0)},
    )
    result = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert result.ok is False
    assert result.code == "approval_unreachable"
    assert env.executor.calls == []
    lines = support.read_audit(Path(runtime.config.audit_path))
    denied = [line for line in lines if line["decision"] == "denied"]
    assert denied[-1]["reason"] == "approval_unreachable"
    assert not [line for line in lines if line["decision"] == "allowed"]


def test_t63_real_service_echos_the_self_computed_digest(tmp_path):
    """Der echte Dienst trägt denselben Digest wie der Kern ihn berechnet (R30)."""
    from starlette.testclient import TestClient
    from support_approval import get_detail

    runtime = make_runtime(tmp_path)
    app = make_app(runtime)
    page = TestClient(app, follow_redirects=False)
    body = post_request(page, args={"x": 1}).json()
    detail = get_detail(page, body["id"], APPROVE_HEADERS)
    assert body["digest"] == detail["digest"]
    assert detail["digest"] == ref_digest("bot", SERVER, TOOL, {"x": 1})

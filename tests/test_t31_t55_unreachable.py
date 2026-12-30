"""T31, T55 (R37, R38): nicht erreichbar, falsche Antwort oder zu spät — approval_unreachable."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import support
from support_approval import build_gateway, make_runtime

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


class _StatusService(BaseHTTPRequestHandler):
    """Antwortet mit einer einstellbaren Nummer und einem JSON-Körper."""

    code = 403

    def do_POST(self) -> None:  # noqa: N802 — http.server verlangt die Schreibweise
        body = b'{"id":"req-1","digest":"' + b"0" * 32 + b'","state":"granted"}'
        self.send_response(self.code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:  # stille Serverzeilen
        return


class _SlowService(BaseHTTPRequestHandler):
    """Antwortet erst nach 0.4 s — später als das Testzeitlimit (R38)."""

    delay_s = 0.4

    def do_POST(self) -> None:  # noqa: N802
        import time

        time.sleep(self.delay_s)
        body = b'{"id":"req-1","digest":"x","state":"pending"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        return


def _serve(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _assert_unreachable(env, result) -> None:
    assert result.ok is False
    assert result.code == "approval_unreachable", result.code
    assert result.value is None
    assert env.executor.calls == []
    lines = support.read_audit(env.runtime.config.audit_path)
    assert not [line for line in lines if line["decision"] == "allowed"]


def test_t31_closed_service_is_approval_unreachable_and_nothing_runs(tmp_path):
    """Kein Listener auf dem Zielport (R38, RIS4)."""
    from toolgatehouse.approval_client import ApprovalHttpClient

    env = build_gateway(
        tmp_path,
        approvals=ApprovalHttpClient(
            base_url="http://127.0.0.1:1", token="gateway-token", timeout_s=0.2
        ),
    )
    result = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    _assert_unreachable(env, result)
    lines = support.read_audit(env.runtime.config.audit_path)
    denied = [line for line in lines if line["decision"] == "denied"]
    assert denied[-1]["reason"] == "approval_unreachable"
    env.runtime.store.close()


def test_t31_http_403_and_401_are_unreachable(tmp_path):
    """Jede Antwort ausser 200 und 409 wird gleich behandelt (R38)."""
    from toolgatehouse.approval_client import ApprovalHttpClient

    for status in (403, 401):
        handler = type(f"Responder{status}", (_StatusService,), {"code": status})
        server, url = _serve(handler)
        try:
            env = build_gateway(
                tmp_path,
                approvals=ApprovalHttpClient(
                    base_url=url, token="gateway-token", timeout_s=2.0
                ),
            )
            result = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
            _assert_unreachable(env, result)
            env.runtime.store.close()
        finally:
            server.shutdown()
            server.server_close()


def test_t55_slow_service_is_unreachable_after_timeout(tmp_path):
    """Der Dienst antwortet später als TGH_APPROVAL_TIMEOUT_S (R38, K25, T55)."""
    from toolgatehouse.approval_client import ApprovalHttpClient

    server, url = _serve(_SlowService)
    try:
        env = build_gateway(
            tmp_path,
            approvals=ApprovalHttpClient(
                base_url=url, token="gateway-token", timeout_s=0.05
            ),
        )
        result = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
        _assert_unreachable(env, result)
        env.runtime.store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_t31_client_raises_unreachable_on_status(tmp_path):
    """Der Client wirft ApprovalUnreachable mit deutschem Text (R37, R38)."""
    import pytest
    from toolgatehouse.approval_client import ApprovalHttpClient, ApprovalUnreachable

    handler = type("Responder403", (_StatusService,), {"code": 403})
    server, url = _serve(handler)
    try:
        client = ApprovalHttpClient(base_url=url, token="gateway-token", timeout_s=2.0)
        with pytest.raises(ApprovalUnreachable):
            client.create_or_get(
                subject="bot", server=SERVER, tool=TOOL, args={}, digest="0" * 32,
                request_reason="Grund",
            )
        client.close()
    finally:
        server.shutdown()
        server.server_close()

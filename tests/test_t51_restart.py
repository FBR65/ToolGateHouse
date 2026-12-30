"""T51 (R25, R28, AK10): Gateway und Freigabedienst überstehen einen Neustart."""

from __future__ import annotations

from pathlib import Path

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL
from support_approval import (
    APPROVE_HEADERS,
    approve_route,
    build_gateway,
    make_app,
    make_gateway_client,
    make_runtime,
    real_service_gateway,
    run_cli,
)

from toolgatehouse import audit

SERVER = DEFAULT_SERVER
TOOL = DEFAULT_TOOL


def test_t51_sessions_counters_pending_approvals_and_chain_survive_restart(tmp_path):
    """Nach dem Neustart sind Sitzungen, Zähler, offene Freigaben und die Kette unverändert."""
    # Phase 1 (vor dem Neustart): Anfrage anlegen, Zähler buchen.
    env = real_service_gateway(tmp_path)
    result = env.gateway.call(env.session, SERVER, TOOL, {"x": 1})
    assert result.code == "approval_required"
    listing = env.page.get("/v1/requests", headers=APPROVE_HEADERS).json()
    assert len(listing) == 1
    request_id = listing[0]["id"]
    session_id = env.session.id
    calls_before = env.runtime.store.get_session(session_id).calls
    audit_before = support.read_audit(Path(env.runtime.config.audit_path))
    env.runtime.store.close()

    # Phase 2 (nach dem Neustart): neue Verwalten, neue App, gleiche Dateien (R25, R28).
    runtime = make_runtime(tmp_path)
    app = make_app(runtime)
    client = make_gateway_client(app)
    env2 = build_gateway(tmp_path, runtime=runtime, approvals=client)
    session = env2.runtime.store.get_session(session_id)
    assert session is not None
    assert session.calls == calls_before

    # Die offene Freigabe ist noch da: freigeben und verbrauchen läuft weiter.
    page = env2_page(app)
    assert approve_route(page, request_id).status_code == 200
    executed = env2.gateway.call(session, SERVER, TOOL, {"x": 1})
    assert executed.ok is True
    detail = page.get(f"/v1/requests/{request_id}", headers=APPROVE_HEADERS).json()
    assert detail["state"] == "consumed"

    # Die Kette ist unverändert angeschlossen und bleibt prüfbar (R25, R46).
    audit_after = support.read_audit(Path(runtime.config.audit_path))
    assert audit_after[: len(audit_before)] == audit_before
    ok, message = audit.verify_chain(runtime.config.audit_path)
    assert ok, message
    verification = run_cli(tmp_path, "audit", "verify")
    assert verification.returncode == 0, verification.stderr

    # Der Zähler ist über die Verwaltung derselben Datei gegangen (R25).
    refreshed = runtime.store.get_session(session_id)
    assert refreshed is not None and refreshed.calls == calls_before + 1


def env2_page(app):
    from starlette.testclient import TestClient

    return TestClient(app, follow_redirects=False)

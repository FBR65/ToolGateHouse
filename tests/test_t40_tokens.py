"""T40 (R22, R50): ein Proxy-Aufruf ohne oder mit unbekanntem Sitzungstoken ergibt
über HTTP 401; im stdio-Betrieb endet der Proxy mit Exitcode 2 und deutscher Meldung."""

from __future__ import annotations

import asyncio

import support
import support_proxy

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [
    {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
]


def _make(tmp_path, *, transport: str = "http"):
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA)}},
        policies_builder=lambda md: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=md)]
        },
    )
    return support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=HTTP_ENTRIES,
        policy_servers=(SERVER_A,),
        session_scopes=("srv-a:t1",),
        transport=transport,
    )


def test_t40_guard_returns_401_without_token(tmp_path):
    """Ohne Bearer-Kopf antwortet der Wächter 401, ohne die Anfrage weiterzureichen."""
    service, _store, _record, _token = _make(tmp_path)
    seen: list[dict] = []

    async def downstream(scope, receive, send):
        seen.append(scope)

    scope = support_proxy.asgi_scope({})
    recorder = support_proxy.SendRecorder()
    guard = support_proxy.session_guard(downstream, resolver=service.resolve_session)
    asyncio.run(guard(scope, None, recorder))
    assert recorder.status == 401
    body = b"".join(m.get("body", b"") for m in recorder.messages if m.get("type") == "http.response.body")
    assert "Sitzungstoken" in body.decode("utf-8")
    assert seen == []


def test_t40_guard_returns_401_on_unknown_token(tmp_path):
    """Ein unbekanntes Token ergibt 401, ohne den Aufruf weiterzureichen."""
    service, _store, _record, _token = _make(tmp_path)
    seen: list[dict] = []

    async def downstream(scope, receive, send):
        seen.append(scope)

    scope = support_proxy.asgi_scope({"Authorization": "Bearer nicht-gekannnt"})
    recorder = support_proxy.SendRecorder()
    guard = support_proxy.session_guard(downstream, resolver=service.resolve_session)
    asyncio.run(guard(scope, None, recorder))
    assert recorder.status == 401
    assert seen == []


def test_t40_guard_passes_the_resolved_session_through(tmp_path):
    """Mit gültigem Token reicht der Wächter die aufgelöste Sitzung im Scope weiter."""
    service, _store, record, token = _make(tmp_path)
    seen: list[dict] = []

    async def downstream(scope, receive, send):
        seen.append(dict(scope))

    scope = support_proxy.asgi_scope({"Authorization": f"Bearer {token}"})
    recorder = support_proxy.SendRecorder()
    guard = support_proxy.session_guard(downstream, resolver=service.resolve_session)
    asyncio.run(guard(scope, None, recorder))
    assert recorder.status is None  # der Wächter selbst antwortet nicht
    assert len(seen) == 1
    assert seen[0]["tgh_session"].id == record.id


def test_t40_stdio_unknown_token_exits_2(tmp_path):
    """Im stdio-Betrieb endet der Proxy mit einem unbekannten Token mit Exitcode 2."""
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=[],
        tools={},
        policies_builder=lambda md: ({}),
    )
    assert manifest_dict == {"servers": []}
    proc = support_proxy.run_proxy_cli(
        tmp_path,
        "--transport",
        "stdio",
        env=support_proxy.proxy_env(tmp_path, TGH_SESSION_TOKEN="weder-gekannnt-noch-gesetzt"),
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Sitzungstoken" in proc.stderr


def test_t40_stdio_missing_token_exits_2(tmp_path):
    """Ohne TGH_SESSION_TOKEN endet der stdio-Proxy mit Exitcode 2 (R50)."""
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=[],
        tools={},
        policies_builder=lambda md: ({}),
    )
    assert manifest_dict == {"servers": []}
    env = support_proxy.proxy_env(tmp_path)
    env.pop("TGH_SESSION_TOKEN", None)
    proc = support_proxy.run_proxy_cli(tmp_path, "--transport", "stdio", env=env)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Sitzungstoken" in proc.stderr


def test_t40_resolve_session_rejects_unknown_and_empty_tokens(tmp_path):
    """Ein fremdes und ein leeres Token lösen keine Sitzung auf (R22)."""
    service, _store, record, token = _make(tmp_path)
    assert service.resolve_session(token).id == record.id
    assert service.resolve_session("ganz-anders") is None
    assert service.resolve_session("") is None

"""Helfer für die ST2-Tests: Laufzeit, Tokens, App und Client des Freigabedienstes.

Die Referenzwerte kommen aus support.py (unabhängig vom Code gebaut); die App
wird frisch je Test mit include_router gebaut und die Laufzeit läuft über die
FastAPI-Abhängigkeitsüberlagerung (R27). Der Gateway-Pfad nutzt den echten
Freigabe-Client über httpx.ASGITransport (R37, R63) und die echte Kette (R47).
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import support
import yaml
from fastapi import FastAPI
from starlette.testclient import TestClient

from toolgatehouse import approval as tgh_approval
from toolgatehouse import approval_client as tgh_client

# ---------------------------------------------------------------------------
# Tokenwerte der Tests (R35): nur die sha256-Hashes landen in der Datei.
# ---------------------------------------------------------------------------

GATEWAY_TOKEN = "6a1b2c3d-gateway-token"
APPROVE_TOKEN = "7b2c3d4e-approve-token"
READ_TOKEN = "8c3d4e5f-read-token"
STRANGER_TOKEN = "9d4e5f6f-stranger-token"  # nie in der Datei

GATEWAY_HEADERS: dict[str, str] = {"Authorization": f"Bearer {GATEWAY_TOKEN}"}
APPROVE_HEADERS: dict[str, str] = {"Authorization": f"Bearer {APPROVE_TOKEN}"}
READ_HEADERS: dict[str, str] = {"Authorization": f"Bearer {READ_TOKEN}"}


def token_sha(token: str) -> str:
    """sha256 eines Tokens — die Datei darf nur diesen tragen (R35)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def write_tokens_file(path: Path, extra: list[tuple[str, str, str]] | None = None) -> Path:
    """Schreibt die Token-Datei als Liste aus {sha256, subject, role} mit Rechten 600."""
    entries: list[dict[str, str]] = [
        {"sha256": token_sha(GATEWAY_TOKEN), "subject": "gateway-bot", "role": "gateway"},
        {"sha256": token_sha(APPROVE_TOKEN), "subject": "frank", "role": "approve"},
        {"sha256": token_sha(READ_TOKEN), "subject": "reviseur", "role": "read"},
    ]
    for token, subject, role in extra or []:
        entries.append({"sha256": token_sha(token), "subject": subject, "role": role})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(entries, sort_keys=False), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


# ---------------------------------------------------------------------------
# Laufzeit und App
# ---------------------------------------------------------------------------


def make_runtime(tmp_path: Path, **overrides: Any) -> Any:
    """Laufzeit mit eigener SQLite und eigener Token-Datei (R27, R28)."""
    from toolgatehouse.approval import build_runtime

    config = support.read_config(tmp_path, **overrides)
    write_tokens_file(Path(config.approval_tokens_file))
    return build_runtime(config)


def make_app(runtime: Any) -> FastAPI:
    """Frische App je Test: Router eingehängt, Laufzeit überlagert (R27)."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(tgh_approval.router)
    app.dependency_overrides[tgh_approval.dep_runtime] = lambda: runtime
    return app


@contextmanager
def service(tmp_path: Path, **overrides: Any) -> Iterator[tuple[FastAPI, TestClient]]:
    """App und TestClient; der Client folgt keine Weiterleitungen (API9: 303 sichtbar)."""
    runtime = make_runtime(tmp_path, **overrides)
    app = make_app(runtime)
    client = TestClient(app, follow_redirects=False)
    try:
        yield app, client
    finally:
        app.dependency_overrides.pop(tgh_approval.dep_runtime, None)


def auth(token: str) -> dict[str, str]:
    """Bearer-Kopf für API-Aufrufe (R35)."""
    return {"Authorization": f"Bearer {token}"}


def post_request(
    client: TestClient,
    *,
    subject: str = "bot",
    server: str = support.DEFAULT_SERVER,
    tool: str = support.DEFAULT_TOOL,
    args: dict[str, Any] | None = None,
    token: str = GATEWAY_TOKEN,
    reason: str = "Server {server}, Werkzeug {tool}, Scope der Sitzung",
) -> Any:
    """API1 im Testkörper; die Antwort als Wörterbuch-Response."""
    payload = {
        "subject": subject,
        "server": server,
        "tool": tool,
        "args": {} if args is None else args,
        "request_reason": reason,
    }
    return client.post("/v1/requests", json=payload, headers=auth(token))


def approve_route(client: TestClient, request_id: str, reason: str = "Freigegeben im Test."):
    """API3 mit Token der Rolle approve (R32)."""
    return client.post(
        f"/v1/requests/{request_id}/approve",
        json={"decision_reason": reason},
        headers=APPROVE_HEADERS,
    )


def deny_route(client: TestClient, request_id: str, reason: str):
    """API4 mit Token der Rolle approve (R32)."""
    return client.post(
        f"/v1/requests/{request_id}/deny",
        json={"decision_reason": reason},
        headers=APPROVE_HEADERS,
    )


def get_detail(client: TestClient, request_id: str, headers: dict[str, str]) -> Any:
    """API6 mit den Lesern-Rollen (R34)."""
    return client.get(f"/v1/requests/{request_id}", headers=headers).json()


def cookie_login(client: TestClient, cookie_value: str) -> None:
    """Setzt das Cookie tgh_approve direkt (R40: Wert ist der sha256 des Tokens)."""
    client.cookies.set(tgh_approval.COOKIE_NAME, cookie_value)


def gateway_transport(app: Any) -> httpx.BaseTransport:
    """Synchrone Brücke httpx → ASGI-App (httpx 0.29 transportiert ASGI nur asynchron).

    Der echte Client bleibt unberührt: er spricht httpx-Client-Protokoll, die
    Brücke ersetzt nur die Sockelschicht im Teststack (R37, R63).
    """
    import anyio

    def handler(request: httpx.Request) -> httpx.Response:
        transport = httpx.ASGITransport(app=app)

        async def forward() -> httpx.Response:
            inner = await transport.handle_async_request(request)
            await inner.aread()  # den ASGI-Strom lesen, bevor er zum Aufruf zurückgeht
            return httpx.Response(
                inner.status_code,
                headers=inner.headers.multi_items(),
                content=inner.content,
            )

        return anyio.run(forward)

    return httpx.MockTransport(handler)


def make_gateway_client(
    app: FastAPI,
    *,
    token: str = GATEWAY_TOKEN,
    timeout_s: float = 2.0,
    transport: httpx.BaseTransport | None = None,
) -> tgh_client.ApprovalHttpClient:
    """Echter Client über die ASGI-Brücke gegen die App (R37, R38)."""
    if transport is None:
        transport = gateway_transport(app)
    return tgh_client.ApprovalHttpClient(
        base_url="http://approval.test",
        token=token,
        timeout_s=timeout_s,
        transport=transport,
    )


def build_gateway(
    tmp_path: Path,
    *,
    approvals: Any,
    runtime: Any = None,
    policies: dict[str, Any] | None = None,
    executor: Any = None,
    spend_limit: float = 100.0,
    scopes: tuple[str, ...] | None = None,
    schema: dict[str, Any] | None = None,
) -> Any:
    """Gateway mit übergebenem Freigabe-Client, echter Kette und Ablage (R63, R47)."""
    runtime = runtime or make_runtime(tmp_path)
    executor = executor or support.SpyExecutor()
    if policies is None:
        policies = {support.DEFAULT_SERVER: support.simple_policy(approval=True, cost=0.0)}
    manifest = support.make_manifest(
        schema=schema if schema is not None else support.simple_schema(x="integer")
    )
    gateway = support.make_gateway(
        tmp_path,
        config=runtime.config,
        manifest=manifest,
        policies=policies,
        approvals=approvals,
        sessions=runtime.store,
        executor=executor,
    )
    _, session = support.make_session(runtime.store, scopes=scopes or (support.DEFAULT_SCOPE,), spend_limit=spend_limit)
    return SimpleNamespace(runtime=runtime, gateway=gateway, executor=executor, session=session)


def real_service_gateway(
    tmp_path: Path,
    *,
    policies: dict[str, Any] | None = None,
    runtime: Any = None,
    executor: Any = None,
    session_scopes: tuple[str, ...] | None = None,
    spend_limit: float = 100.0,
    max_calls: int | None = None,
    client_timeout: float = 2.0,
    session_subject: str = "bot",
    schema: dict[str, Any] | None = None,
    **config_overrides: Any,
) -> SimpleNamespace:
    """Gateway mit echtem Freigabe-Client, echter Kette und Ablage (R63, R28).

    Liefert runtime (Ablage), app, page (TestClient der Seite), approvals (Client),
    gateway, executor und die Sitzung — alles über dieselbe SQLite-Datei (R28).
    Das Standard-Schema kennt das Feld `x`, damit Argumente im Fluss zählen (R13).
    """
    from toolgatehouse.approval import dep_runtime

    if runtime is None:
        runtime = make_runtime(tmp_path, **config_overrides)
    manifest = support.make_manifest(
        schema=schema if schema is not None else support.simple_schema(x="integer")
    )
    app = make_app(runtime)
    page = TestClient(app, follow_redirects=False)
    approvals = make_gateway_client(app, timeout_s=client_timeout)
    if policies is None:
        policies = {
            support.DEFAULT_SERVER: support.simple_policy(approval=True, cost=0.0)
        }
    if executor is None:
        executor = support.SpyExecutor()
    gateway = support.make_gateway(
        tmp_path,
        config=runtime.config,
        manifest=manifest,
        policies=policies,
        approvals=approvals,
        sessions=runtime.store,
        executor=executor,
    )
    _, session = support.make_session(
        runtime.store,
        subject=session_subject,
        scopes=session_scopes or (support.DEFAULT_SCOPE,),
        spend_limit=spend_limit,
        max_calls=max_calls,
    )
    return SimpleNamespace(
        runtime=runtime,
        app=app,
        dependency=dep_runtime,
        page=page,
        approvals=approvals,
        gateway=gateway,
        executor=executor,
        session=session,
    )


# ---------------------------------------------------------------------------
# Konkurrenz (T33, T57): getrennte Verbindungen auf derselben Datei
# ---------------------------------------------------------------------------


def make_parallel_store(config: Any) -> Any:
    """Öffnet eine zweite Verwaltung zur selben SQLite-Datei (T33, T57)."""
    from toolgatehouse.store import Store

    return Store(str(config.db_path), busy_timeout_ms=5000)


def run_threads(functions: list[Any]) -> list[Any]:
    """Startet Funktionen nebeneinander und sammelt Ergebnis oder Ausnahme."""
    results: list[Any] = [None] * len(functions)
    barrier = threading.Barrier(len(functions))

    def worker(index: int, fn: Any) -> None:
        barrier.wait()
        try:
            results[index] = fn()
        except Exception as exc:  # noqa: BLE001 — die Ausnahme ist das Ergebnis
            results[index] = exc

    threads = [
        threading.Thread(target=worker, args=(index, fn))
        for index, fn in enumerate(functions)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    return results


def wait_for_condition(check: Any, timeout: float = 5.0) -> bool:
    """Wartet kurzflinkig auf eine Bedingung (Zeitgrenztests im Teststack)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if check():
            return True
        time.sleep(0.02)
    return check()


# ---------------------------------------------------------------------------
# CLI-Unterprozess (T36, T43 wie T72 in ST1)
# ---------------------------------------------------------------------------


def run_cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Echter CLI-Unterprozess mit Pfaden ins Testverzeichnis."""
    env = support.env_for_cli(tmp_path)
    env["TGH_APPROVAL_TOKENS_FILE"] = str(tmp_path / "approval-tokens.yaml")
    return subprocess.run(
        [
            "python",
            "-c",
            "import sys; from toolgatehouse.cli import main; sys.exit(main())",
            *args,
        ],
        env=env,
        capture_output=True,
        text=True,
        cwd=str(support.PROJECT_ROOT),
        check=False,
    )


def sqlite_state(db_path: str, sql: str, params: tuple[Any, ...] = ()) -> Any:
    """Direkter Lesezugriff der Prüfung auf die Ablage (nicht über den Kern)."""
    connection = sqlite3.connect(db_path)
    try:
        rows = connection.execute(sql, params).fetchall()
    finally:
        connection.close()
    return rows

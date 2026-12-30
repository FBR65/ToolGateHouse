"""Helfer für die ST4-Proxy-Tests: Prüfstandsbaum aus Serverliste, Manifest und
Policies, Fälschungen für Listener, ASGI-Scopes und Ausführer.

Die Formeln (Bestätigungshash, Definitionshash) bleiben in support.py unabhängig
vom Projektcode gebaut (aus dem SPEC-Wortlaut); die Policy-Dateien tragen die
Bestätigung im Dateiform (leer = unbestätigt).
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from contextlib import suppress
from pathlib import Path
from typing import Any

import support
import support_discover
from support import ref_confirmation_sha256

from toolgatehouse.core import SessionRecord

# Prüflauf-Konvention: die Proxy-Funktionen werden über den Prüfstand reingelegt,
# so dass die Tests dieselben Namen wie der Projektcode tragen (keine Abmilderung
# von Behauptungen; die Zeiger bleiben auf toolgatehouse.proxy).
from toolgatehouse.proxy import (  # noqa: F401
    ProxyConfigError,
    ProxyService,
    ProxyToolEntry,
    build_mcp_server,
    build_name_table,
    build_service,
    call_upstream,
    check_upstream_manifest,
    prepare,
    run_proxy,
    session_guard,
    to_mcp_tool,
    wire_result,
)

SERVER_A = "srv-a"
SERVER_B = "srv-b"
SCHEMA_PATH = {
    "type": "object",
    "properties": {"path": {"type": "string"}},
    "required": ["path"],
}
SCHEMA_PATH_COUNT = {
    "type": "object",
    "properties": {"path": {"type": "string"}, "count": {"type": "integer"}},
    "required": ["path", "count"],
}

CONFIRMED_AT = "2026-12-29T10:00:00Z"

# Beobachter der Prüfstandsablagen; tests/conftest.py schliesst sie am Testende
# (R57-Hygiene, dieselbe Klasse wie die `finally: store.close()`-Wächter in ST1).
_TRACKED_STORES: list[Any] = []


def track_store(store: Any) -> Any:
    _TRACKED_STORES.append(store)
    return store


def close_tracked_stores() -> None:
    for store in _TRACKED_STORES:
        with suppress(Exception):  # jede Ablage kann schon geschlossen sein
            store.close()
    _TRACKED_STORES.clear()


# ---------------------------------------------------------------------------
# Prüfstandsbaum
# ---------------------------------------------------------------------------


def manifest_tools_dict(
    tools: dict[str, dict[str, tuple[str, dict]]],
) -> dict[str, Any]:
    """Manifest-Dict aus server -> {werkzeug: (beschreibung, schema)} (R1, DM1)."""
    normalized: dict[str, dict[str, tuple[str, dict, dict]]] = {}
    for server, tool_specs in tools.items():
        normalized[server] = {
            name: (description, schema, {}) for name, (description, schema) in tool_specs.items()
        }
    return support.build_manifest_dict(normalized)


def _definition_hash(manifest_dict: dict[str, Any], server: str, name: str) -> str:
    for entry in manifest_dict["servers"]:
        if entry["id"] == server:
            for tool in entry["tools"]:
                if tool["name"] == name:
                    return str(tool["definition_sha256"])
    raise AssertionError(f"kein Werkzeug {server}/{name} im Manifest-Prüfstand")


def write_tree(
    tmp_path: Path,
    *,
    servers_entries: list[dict[str, Any]],
    tools: dict[str, dict[str, tuple[str, dict]]],
    policies_builder: Any = None,
) -> dict[str, Any]:
    """Schreibt servers.yaml, manifest.json und die Policy-Dateien.

    policies_builder(manifest_dict) liefert das Zuordnung server -> Zeilenliste;
    die Bestätigungshashes stehen erst fest, wenn das Manifest baut ist.
    Liefert das Manifest-Dict.
    """
    manifest_dict = manifest_tools_dict(tools)
    support.write_manifest_file(tmp_path / "manifest.json", manifest_dict)
    support_discover.servers_file(tmp_path / "servers.yaml", servers_entries)
    policy_dir = tmp_path / "policies"
    if callable(policies_builder):
        policies: dict[str, list[dict[str, Any]]] = policies_builder(manifest_dict)
    else:
        policies = dict(policies_builder or {})
    for server, docs in policies.items():
        support.write_policy_yaml(policy_dir / f"{server}.yaml", "enforce", docs)
    return manifest_dict


def confirmed_tool(
    server: str,
    name: str,
    *,
    manifest_dict: dict[str, Any],
    tags: tuple[str, ...] = (),
    approval: bool = False,
    cost: float = 0.0,
    confirmed: bool = True,
    stale: bool = False,
    scope: str | None = None,
    rules: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Policy-Zeile im Dateiform mit den drei confirmed_*-Feldern (R7, R9).

    `stale` schreibt einen falschen Bestätigungshash (veraltet, R10).
    """
    definition_hash = _definition_hash(manifest_dict, server, name)
    resolved_scope = scope if scope is not None else f"{server}:{name}"
    payload = ref_confirmation_sha256(
        definition_hash, resolved_scope, list(tags), approval, float(cost), rules or {}
    )
    hash_value = "" if not confirmed else (payload if not stale else (payload + "0000"))
    return {
        "name": name,
        "scope": resolved_scope,
        "tags": list(tags),
        "approval": approval,
        "cost": cost,
        "rules": rules or {},
        "confirmed_sha256": hash_value,
        "confirmed_by": "frank" if confirmed else "",
        "confirmed_at": CONFIRMED_AT if confirmed else "",
    }


def stdio_entry(server_id: str, command: str, args: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": server_id,
        "transport": "stdio",
        "command": command,
        "args": list(args or []),
    }


# ---------------------------------------------------------------------------
# Proxy-Dienst für Verhaltenstests
# ---------------------------------------------------------------------------


def make_service(
    tmp_path: Path,
    *,
    manifest_dict: dict[str, Any],
    servers_entries: list[dict[str, Any]],
    policy_servers: tuple[str, ...] = (),
    session_scopes: tuple[str, ...] = ("srv-a:t1",),
    executor: Any = None,
    approvals: Any = None,
    auditor: Any = None,
    opener: Any = None,
    transport: str = "http",
    config_overrides: dict[str, Any] | None = None,
) -> tuple[Any, Any, SessionRecord, str]:
    """Baut ProxyService, Ablage und Sitzung; die Policy-Objekte kommen aus den Dateien.

    Liefert (service, store, Sitzungsdatensatz, Sitzungstoken).
    """
    from toolgatehouse import discover as _discover
    from toolgatehouse import policy as _policy
    from toolgatehouse import proxy as _proxy
    from toolgatehouse.config import Config
    from toolgatehouse.core import Manifest

    config = support.read_config(
        tmp_path, servers_file=str(tmp_path / "servers.yaml"), **(config_overrides or {})
    )
    assert isinstance(config, Config)
    policy_dir = str(tmp_path / "policies")
    policies_loaded: dict[str, Any] = {}
    for server in policy_servers:
        policies_loaded[server] = _policy.load_policy(policy_dir, server)
    manifest = Manifest.from_dict(manifest_dict)
    entries = _discover.load_server_entries(config.servers_file)
    store = track_store(support.make_store(tmp_path))
    token, session = support.make_session(store, scopes=session_scopes)
    stdio_session = session if transport == "stdio" else None
    service = _proxy.build_service(
        config,
        manifest,
        policies_loaded,
        entries,
        sessions=store,
        auditor=auditor,
        approvals=approvals,
        executor=executor,
        opener=opener,
        stdio_session=stdio_session,
    )
    return service, store, session, token


# ---------------------------------------------------------------------------
# CLI und Prüfstub
# ---------------------------------------------------------------------------


def proxy_env(tmp_path: Path, **overrides: str) -> dict[str, str]:
    """Umgebung für Proxy-Unterprozesse: gültige Vorgaben, Überschreibungen je Fall."""
    env = support.env_for_cli(tmp_path)
    env["TGH_APPROVAL_TOKEN"] = "gateway-token"
    env["TGH_APPROVAL_URL"] = "http://127.0.0.1:8600"
    env.pop("TGH_SESSION_TOKEN", None)
    env["TGH_TOOL_TIMEOUT_S"] = "60"
    env.update(overrides)
    return env


def run_proxy_cli(
    tmp_path: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Fährt die echte CLI `toolgatehouse proxy` als Unterprozess."""
    return subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "proxy", *args],
        env=env or proxy_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(support.PROJECT_ROOT),
        check=False,
    )


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def asgi_scope(headers: dict[str, str]) -> dict[str, Any]:
    """ASGI-Scope prüfstub mit kleingeschriebenen Kopfpaaren (uvicorn-Form)."""
    pairs = [(key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in headers.items()]
    return {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": pairs,
        "query_string": b"",
    }


class SendRecorder:
    """Zeichnet die ASGI-Antworten für Wächtertests auf."""

    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []

    async def __call__(self, message: dict[str, Any]) -> None:
        self.messages.append(dict(message))

    @property
    def status(self) -> int | None:
        for message in self.messages:
            if message.get("type") == "http.response.start":
                return int(message.get("status", 0))
        return None


class FakeCtx:
    """Fälschung der ServerRequestContext-Lesung für die Händler."""

    def __init__(self, scope: dict[str, Any] | None) -> None:
        self.request = None if scope is None else _FakeRequest(scope)


class _FakeRequest:
    def __init__(self, scope: dict[str, Any]) -> None:
        self.scope = scope


class FakeParams:
    """Fälschung der CallToolRequestParams für die Händler."""

    def __init__(self, name: str, arguments: dict[str, Any] | None) -> None:
        self.name = name
        self.arguments = arguments


class FakeListing:
    """Fälschung der Werkzeugliste eines Servers (SP1-Felder, Falschung der MCP-Form)."""

    def __init__(self, name: str, description: str, input_schema: dict | None) -> None:
        self.name = name
        self.description = description
        self.input_schema = input_schema if input_schema is not None else {}
        self.annotations = None

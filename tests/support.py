"""Helfer für die ST1-Tests: Referenzformeln, Fälschungen, Fabriken.

Die Referenzformeln hier sind bewusst UNABHÄNGIG von toolgatehouse.core
geschrieben (nur aus dem SPEC-Wortlaut abgeleitet), damit ein fehlerhaftes
kanonisches JSON im Kern von mindestens einem Test auffällt.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from toolgatehouse import audit as tgh_audit
from toolgatehouse import core as tgh_core
from toolgatehouse import store as tgh_store

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Referenzformeln (aus dem SPEC gebaut, nicht aus dem Code)
# ---------------------------------------------------------------------------


def canon(obj: Any) -> str:
    """Referenzkanon aus dem SPEC: sortierte Schlüssel, kompakte Trenner (R2, R8, R30)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def ref_sha(obj: Any) -> str:
    return hashlib.sha256(canon(obj).encode("utf-8")).hexdigest()


def ref_definition_sha256(
    server: str, name: str, description: str, input_schema: dict, annotations: dict
) -> str:
    """definition_sha256 nach R2, unabhängig gebaut."""
    return ref_sha(
        {
            "server": server,
            "name": name,
            "description": description,
            "input_schema": input_schema,
            "annotations": annotations,
        }
    )


def ref_confirmation_sha256(
    definition_sha256: str, scope: str, tags: list, approval: bool, cost: float, rules: dict
) -> str:
    """confirmed_sha256 nach R8, unabhängig gebaut."""
    return ref_sha(
        {
            "definition_sha256": definition_sha256,
            "scope": scope,
            "tags": tags,
            "approval": approval,
            "cost": cost,
            "rules": rules,
        }
    )


def ref_digest(subject: str, server: str, tool: str, args: dict) -> str:
    """Digest nach R30, unabhängig gebaut: 32 Hexzeichen."""
    return ref_sha({"subject": subject, "server": server, "tool": tool, "args": args})[:32]


def ref_args_sha256(args: dict) -> str:
    return ref_sha(args)


# ---------------------------------------------------------------------------
# Manifest- und Policy-Aufbau
# ---------------------------------------------------------------------------


def obj_schema(**fields: dict) -> dict:
    """Objekt-Schema mit genau den aufgezählten Feldern (R13: Aufzählung unter properties)."""
    return {"type": "object", "properties": dict(fields), "required": list(fields)}


def build_manifest_dict(servers: dict[str, dict[str, tuple[str, str, dict]]]) -> dict:
    """servers: id -> {tool: (Beschreibung, Schema, Annotations)}."""
    out: dict[str, Any] = {"servers": []}
    for server_id, tools in servers.items():
        entries = []
        for name, (desc, schema, tool_annotations) in tools.items():
            entries.append(
                {
                    "name": name,
                    "description": desc,
                    "input_schema": schema,
                    "annotations": tool_annotations,
                    "definition_sha256": ref_definition_sha256(
                        server_id, name, desc, schema, tool_annotations
                    ),
                }
            )
        out["servers"].append(
            {"id": server_id, "fetched_at": "2026-12-29T10:00:00Z", "tools": entries}
        )
    return out


def write_manifest_file(path: Path, manifest_dict: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest_dict, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_policy_yaml(path: Path, mode: str, tools: list[dict]) -> Path:
    import yaml

    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"mode": mode, "tools": tools}
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Fälschungen
# ---------------------------------------------------------------------------


class SpyExecutor:
    """Zeichnet Ausführer-Aufrufe auf; kann Ergebnis liefern, werfen, schlafen.

    on_call: Rückruf (server, tool, args) DURCH die Ausführung hindurch,
    damit Reihenfolgen (tool_result erst nach der Rückkehr, R49) beweisbar sind.
    """

    def __init__(self, *, result=None, error=None, sleep_s: float = 0.0, on_call=None):
        self.calls: list[tuple[str, str, dict]] = []
        self._result = result
        self._error = error
        self._sleep_s = sleep_s
        self._on_call = on_call
        self._lock = threading.Lock()

    def __call__(self, server: str, tool: str, args: Mapping[str, Any]) -> Any:
        with self._lock:
            self.calls.append((server, tool, dict(args)))
        if self._on_call is not None:
            self._on_call(server, tool, dict(args))
        if self._sleep_s:
            time.sleep(self._sleep_s)
        if self._error is not None:
            raise self._error
        return {"ok": True} if self._result is None else self._result


class FakeApprovals:
    """Freigabe-Client-Fälschung mit einfacher Zustandsmaschine (R29, R31)."""

    def __init__(
        self,
        *,
        granted: bool = True,
        unreachable: bool = False,
        digest_override: str | None = None,
        initial_state: str | None = None,
    ):
        self.created: list[dict] = []
        self.consumed: list[str] = []
        if initial_state is None:
            initial_state = "granted" if granted else "pending"
        self._initial_state = initial_state
        self._unreachable = unreachable
        self._digest_override = digest_override
        self._counter = 0

    def create_or_get(self, *, subject, server, tool, args, digest, request_reason):
        if self._unreachable:
            raise tgh_core.ApprovalUnreachable("Dienst nicht erreichbar")
        self.created.append(
            {
                "subject": subject,
                "server": server,
                "tool": tool,
                "args": dict(args),
                "digest": digest,
                "request_reason": request_reason,
            }
        )
        self._counter += 1
        state = self._initial_state
        returned = self._digest_override if self._digest_override is not None else digest
        return tgh_core.ApprovalResponse(
            id=f"req-{self._counter}",
            digest=returned,
            state=state,
            request_reason=request_reason,
            decision_reason="",
        )

    def consume(self, request_id: str) -> str:
        self.consumed.append(request_id)
        return "granted"


class FaultySink(tgh_audit.AuditChain):
    """Echte Kette mit Fehlerstellen: bricht an selectierten decisions ab.

    fail_lines: die Zeile selbst wird nicht geschrieben (LineWriteFailed).
    fail_anchor: die Zeile steht, aber der Anker scheitert (AnchorSendFailed).
    """

    def __init__(self, audit_path, anchor_path="", *, fail_lines=(), fail_anchor=(), **kwargs):
        super().__init__(audit_path, anchor_path=anchor_path, **kwargs)
        self.fail_lines = set(fail_lines)
        self.fail_anchor = set(fail_anchor)
        self._current_decision = ""

    def write(self, entry: dict) -> None:
        decision = entry.get("decision", "")
        if decision in self.fail_lines:
            raise tgh_core.LineWriteFailed(f"Zeile {decision} fehlerhaft")
        self._current_decision = decision
        super().write(entry)

    def _send_anchor(self, seq: int, entry_hash: str, ts: str) -> None:
        if self._current_decision in self.fail_anchor:
            raise tgh_core.AnchorSendFailed("Anker fehlgeschlagen")
        super()._send_anchor(seq, entry_hash, ts)


# ---------------------------------------------------------------------------
# Fabriken
# ---------------------------------------------------------------------------

DEFAULT_TOOL = "t1"
DEFAULT_SERVER = "srv1"
DEFAULT_SCOPE = f"{DEFAULT_SERVER}:{DEFAULT_TOOL}"


def simple_schema(**types: str) -> dict:
    """Schema mit den angegebenen Basistypen; Feldnamen in Reihenfolge."""
    return {
        "type": "object",
        "properties": {name: {"type": typ} for name, typ in types.items()},
        "required": list(types),
    }


def simple_policy(
    *,
    scope: str = DEFAULT_SCOPE,
    tags: tuple[str, ...] = (),
    approval: bool = False,
    cost: float = 0.0,
    rules: dict | None = None,
    mode: str = "enforce",
    confirmed: bool = True,
    definition_sha256: str | None = None,
) -> tgh_core.PolicyServer:
    """Ein Server mit einem bestätigten (oder unbestätigten) Werkzeug."""
    defn = definition_sha256 or ("d" * 64)
    if confirmed:
        conf = tgh_core.confirmation_hash(defn, scope, list(tags), approval, cost, rules or {})
    else:
        conf = ""
    tool = tgh_core.PolicyTool(
        name=DEFAULT_TOOL,
        scope=scope,
        tags=tuple(tags),
        approval=approval,
        cost=cost,
        rules=rules or {},
        confirmed_sha256=conf,
        confirmed_by="frank",
        confirmed_at="2026-12-29T10:00:00Z",
    )
    return tgh_core.PolicyServer(server_id=DEFAULT_SERVER, mode=mode, tools={DEFAULT_TOOL: tool})


def make_manifest(server_id: str = DEFAULT_SERVER, *, tool: str = DEFAULT_TOOL, schema: dict | None = None) -> tgh_core.Manifest:
    schema = schema or simple_schema()
    definitions = {
        server_id: {
            tool: tgh_core.ToolDefinition(
                server=server_id,
                name=tool,
                description="Testwerkzeug",
                input_schema=schema,
                annotations={},
                definition_sha256="d" * 64,
            )
        }
    }
    return tgh_core.Manifest(servers=definitions)


def make_manifest_multi(
    server_id: str, schemas: dict[str, dict]
) -> tgh_core.Manifest:
    """Mehrere Werkzeuge je Manifest; alle Hashes identisch ('d'*64)."""
    tools: dict[str, tgh_core.ToolDefinition] = {}
    for name, schema in schemas.items():
        tools[name] = tgh_core.ToolDefinition(
            server=server_id,
            name=name,
            description="Testwerkzeug",
            input_schema=schema,
            annotations={},
            definition_sha256="d" * 64,
        )
    return tgh_core.Manifest(servers={server_id: tools})


def make_store(tmp_path: Path, *, busy: int = 5000) -> tgh_store.Store:
    store = tgh_store.Store(str(tmp_path / "sessions.db"), busy_timeout_ms=busy)
    store.ensure_schema()
    return store


def make_session(
    store: tgh_store.Store,
    *,
    subject: str = "bot",
    scopes: tuple[str, ...] = (DEFAULT_SCOPE,),
    max_calls: int | None = None,
    spend_limit: float | None = None,
    ttl_s: float = 3600.0,
    now: float | None = None,
) -> tuple[str, tgh_core.SessionRecord]:
    if now is None:
        now = time.time()
    token = secrets.token_hex(32)
    sid = store.create_session(
        subject=subject,
        scopes=scopes,
        max_calls=max_calls if max_calls is not None else 20,
        spend_limit=spend_limit if spend_limit is not None else 0.0,
        token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        ttl_s=ttl_s,
        now=now,
    )
    record = store.get_session(sid)
    assert record is not None
    return token, record


def make_gateway(
    tmp_path: Path,
    *,
    config=None,
    manifest: tgh_core.Manifest | None = None,
    policies: dict | None = None,
    auditor=None,
    approvals=None,
    executor=None,
    sessions: tgh_store.Store | None = None,
    anchor_path: Path | None = None,
    audit_path: Path | None = None,
) -> tgh_core.Gateway:
    config = config or read_config(tmp_path)
    if manifest is None:
        manifest = make_manifest()
    if policies is None:
        policies = {DEFAULT_SERVER: simple_policy()}
    if sessions is None:
        sessions = make_store(tmp_path)
    if approvals is None:
        approvals = FakeApprovals()
    if executor is None:
        executor = SpyExecutor()
    if auditor is None:
        from toolgatehouse import audit

        anchor = anchor_path or (tmp_path / "anchor.jsonl")
        chain = audit_path or (tmp_path / "audit.jsonl")
        if audit_path is not None or anchor_path is not None:
            auditor = audit.AuditChain(str(chain), anchor_path=str(anchor))
        elif config is not None and config.anchor_path:
            auditor = audit.AuditChain(
                config.audit_path,
                anchor_path=config.anchor_path,
                anchor_url=config.anchor_url,
                timeout_s=config.anchor_timeout_s,
            )
        elif config is not None and config.anchor_url:
            auditor = audit.AuditChain(
                config.audit_path,
                anchor_url=config.anchor_url,
                timeout_s=config.anchor_timeout_s,
            )
        else:
            auditor = audit.AuditChain(str(chain), anchor_path=str(anchor))
    return tgh_core.Gateway(
        config=config,
        manifest=manifest,
        policies=policies,
        auditor=auditor,
        approvals=approvals,
        sessions=sessions,
        executor=executor,
    )


def read_config(tmp_path: Path, **overrides: Any):
    """Config mit Vorgabezeitwerten; Übergaben ersetzen Felder direkt."""
    from toolgatehouse import config

    fields = {
        "db_path": str(tmp_path / "sessions.db"),
        "policy_dir": str(tmp_path / "policies"),
        "manifest_path": str(tmp_path / "manifest.json"),
        "servers_file": str(tmp_path / "servers.yaml"),
        "audit_path": str(tmp_path / "audit.jsonl"),
        "anchor_path": str(tmp_path / "anchor.jsonl"),
        "anchor_url": "",
        "approval_url": "http://127.0.0.1:8600",
        "approval_host": "127.0.0.1",
        "approval_port": 8600,
        "approval_tokens_file": str(tmp_path / "approval-tokens.yaml"),
        "approval_token": "gateway-token",
        "approval_ttl_s": 300,
        "cookie_ttl_s": 28800,
        "session_ttl_s": 3600,
        "max_calls": 20,
        "spend_limit": 0.0,
        "redact_keys": (),
        "proxy_host": "127.0.0.1",
        "proxy_port": 8700,
        "log_level": "info",
        "session_token": "",
        "anchor_timeout_s": 2.0,
        "arg_limit_bytes": 65536,
        "tool_timeout_s": 60.0,
        "approval_timeout_s": 5.0,
        "preflight_baseline": str(tmp_path / "preflight_baseline.json"),
        "discover_timeout_s": 30,
    }
    fields.update(overrides)
    return config.Config(**fields)


def env_for_cli(tmp_path: Path) -> dict[str, str]:
    """Umgebung für CLI-Unterprozesse: Pfade in das Testverzeichnis."""
    return {
        **os.environ,
        "TGH_DB_PATH": str(tmp_path / "sessions.db"),
        "TGH_POLICY_DIR": str(tmp_path / "policies"),
        "TGH_MANIFEST_PATH": str(tmp_path / "manifest.json"),
        "TGH_SERVERS_FILE": str(tmp_path / "servers.yaml"),
        "TGH_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
        "TGH_ANCHOR_PATH": str(tmp_path / "anchor.jsonl"),
        "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def read_audit(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out

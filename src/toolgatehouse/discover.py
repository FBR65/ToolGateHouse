"""Erkennung (R1 bis R5): Werkzeuglisten je MCP-Server lesen, Manifest und
Entwürfe schreiben.

Die Werkzeugliste kommt über das MCP-SDK (mcp 2.4.1, SP1-geprüft) für beide
Transporte aus K4: stdio (Kommando und Argumente) oder Streamable HTTP (URL).
Der HTTP-Weg nutzt httpx über den SDK-Transport (R63, §8). Die Formeln
definition_sha256 (R2) und der Entwurf (R3, R4) sind hier; die Erkenung ändert
nur manifest.json und policies/<server>.draft.yaml, niemals eine bestätigte
Policy. Sie spricht allein die Server aus TGH_SERVERS_FILE an (R5) und braucht
kein Ankerziel (R47).
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import json
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from re import Pattern
from typing import Any

import yaml

from .config import Config
from .core import ToolGateError, canonical_json, sha256_text

ServerIdFilter = "1 bis 32 Zeichen aus [a-z0-9-], nie __"

_SERVER_ID_RE: Pattern[str] = re.compile(r"[a-z0-9-]{1,32}\Z")

_VALID_MODES = ("enforce", "shadow")


class DiscoveryError(ToolGateError):
    """Fehler der Erkennung; der Lauf endet mit Exitcode 2 (R1, R58)."""

    def __init__(self, message: str) -> None:
        super().__init__("config", message)


@dataclass(frozen=True)
class ServerEntry:
    """Ein Server aus der Liste nach K4/DM7."""

    id: str
    transport: str
    command: str = ""
    args: tuple[str, ...] = ()
    url: str = ""


@dataclass(frozen=True)
class ToolSpec:
    """Normalisierte Werkzeugdefinition (R1)."""

    name: str
    description: str
    input_schema: Mapping[str, Any]
    annotations: Mapping[str, Any]


@dataclass(frozen=True)
class DiscoveryResult:
    """Ausgang des Laufs: Wege und Anzahlen für die CLI-Meldung."""

    manifest_path: str
    tool_counts: Mapping[str, int]
    drafts: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Formel nach R2
# ---------------------------------------------------------------------------


def definition_sha256(
    server: str,
    name: str,
    description: str,
    input_schema: Any,
    annotations: Any,
) -> str:
    """sha256 über kanonisches JSON von {server, name, description, input_schema, annotations} (R2)."""
    payload = {
        "server": server,
        "name": name,
        "description": description,
        "input_schema": input_schema if input_schema is not None else {},
        "annotations": annotations if annotations is not None else {},
    }
    return sha256_text(canonical_json(payload))


# ---------------------------------------------------------------------------
# Serverliste (R1, R5)
# ---------------------------------------------------------------------------


def load_server_entries(servers_file: str) -> list[ServerEntry]:
    """Liest TGH_SERVERS_FILE und prüft die Kennungen nach R1."""
    path = Path(servers_file)
    if not path.exists():
        raise FileNotFoundError(f"{path}")
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise DiscoveryError(
            f"Die Serverliste {path} liess sich nicht lesen: {exc}"
        ) from exc
    if not isinstance(doc, Mapping) or not isinstance(doc.get("servers"), list):
        raise DiscoveryError(
            f"Die Serverliste {path} ist keine Zuordnung mit dem Schlüssel servers."
        )
    entries: list[ServerEntry] = []
    seen: set[str] = set()
    for raw in doc["servers"]:
        if not isinstance(raw, Mapping):
            raise DiscoveryError("Ein Servereintrag ist keine Zuordnung.")
        identifier = raw.get("id")
        if not isinstance(identifier, str):
            raise DiscoveryError(
                f"Die Serverkennung {identifier!r} ist unzulässig; erlaubt sind "
                f"{ServerIdFilter}."
            )
        # Die __-Prüfung steht vor dem Muster, damit die Meldung den Befund
        # selbst nennt (R1: nie __; T7 verlangt die unterscheidbare Antwort).
        if "__" in identifier:
            raise DiscoveryError(
                f"Die Serverkennung {identifier!r} enthält __ ({ServerIdFilter})."
            )
        if not _SERVER_ID_RE.fullmatch(identifier):
            raise DiscoveryError(
                f"Die Serverkennung {identifier!r} ist unzulässig; erlaubt sind "
                f"{ServerIdFilter}."
            )
        if identifier in seen:
            raise DiscoveryError(
                f"Die Serverkennung {identifier} steht mehrfach in der Serverliste; "
                "jede ID steht nur einmal."
            )
        entries.append(_validated_entry(identifier, raw))
        seen.add(identifier)
    return entries


def _validated_entry(identifier: str, raw: Mapping[str, Any]) -> ServerEntry:
    transport = raw.get("transport")
    if transport == "stdio":
        command = raw.get("command")
        if not isinstance(command, str) or command == "":
            raise DiscoveryError(
                f"Der Server {identifier} braucht ein Kommando für den stdio-Transport."
            )
        args = raw.get("args", [])
        if not isinstance(args, list) or any(not isinstance(item, str) for item in args):
            raise DiscoveryError(
                f"Die Argumente des Servers {identifier} sind keine Liste von "
                "Zeichenketten."
            )
        return ServerEntry(id=identifier, transport="stdio", command=command, args=tuple(args))
    if transport == "http":
        url = raw.get("url")
        if not isinstance(url, str) or url == "":
            raise DiscoveryError(
                f"Der Server {identifier} braucht eine URL für den http-Transport."
            )
        return ServerEntry(id=identifier, transport="http", url=url)
    raise DiscoveryError(
        f"Der Transport {transport!r} des Servers {identifier} ist unbekannt; "
        "erlaubt sind stdio und http."
    )


# ---------------------------------------------------------------------------
# Werkzeugnormalisierung
# ---------------------------------------------------------------------------


def _field(raw: Any, key: str, fallback: Any = None) -> Any:
    if isinstance(raw, Mapping):
        if key in raw:
            return raw[key]
        if key == "input_schema" and isinstance(raw.get("inputSchema"), (Mapping, dict)):
            return raw["inputSchema"]  # Drahtform der Fassung 1.x
        return fallback
    value = getattr(raw, key, fallback)
    if value is fallback and key == "input_schema":
        value = getattr(raw, "inputSchema", fallback)
    return value


def tool_spec_of(raw: Any) -> ToolSpec:
    """Normalisiert ein Werkzeug des SDK oder einer Fälschung (Felder nach SP1)."""
    name = str(_field(raw, "name", ""))
    description = str(_field(raw, "description", "") or "")
    schema = dict(_field(raw, "input_schema", {}) or {})
    annotations = dict(_field(raw, "annotations", {}) or {})
    return ToolSpec(
        name=name, description=description, input_schema=schema, annotations=annotations
    )


def _definition_entry(server_id: str, spec: ToolSpec) -> dict[str, Any]:
    return {
        "name": spec.name,
        "description": spec.description,
        "input_schema": dict(spec.input_schema),
        "annotations": dict(spec.annotations),
        "definition_sha256": definition_sha256(
            server_id,
            spec.name,
            spec.description,
            spec.input_schema,
            spec.annotations,
        ),
    }


# ---------------------------------------------------------------------------
# MCP-Sitzungen (SP1-Form der Fassung 2.4.1)
# ---------------------------------------------------------------------------


def _tools_over_mcp(entry: ServerEntry, timeout_s: float) -> list[Any]:
    """Holt tools/list über stdio oder Streamable HTTP; eine Sitzung pro Server.

    Das Zeitlimit aus K28 gilt für die Verbindung und für `tools/list`; es
    bricht die Sitzung ab und beendet den stdio-Unterprozess (R1, K28)."""

    async def _holen() -> list[Any]:
        from mcp import ClientSession

        if entry.transport == "stdio":
            from mcp.client.stdio import StdioServerParameters, stdio_client

            params = StdioServerParameters(command=entry.command, args=list(entry.args))
            async with (
                stdio_client(params) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                result = await session.list_tools()
                return list(result.tools)
        from mcp.client.streamable_http import streamable_http_client

        async with streamable_http_client(entry.url) as streams:
            read, write = streams
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.list_tools()
                return list(result.tools)

    async def _mit_zeitlimit() -> list[Any]:
        return await asyncio.wait_for(_holen(), timeout_s)

    try:
        return asyncio.run(_mit_zeitlimit())
    except TimeoutError as exc:  # asyncio.wait_for hebt TimeoutError auf (Python 3.11+)
        raise DiscoveryError(
            f"Der Server {entry.id} hat nicht innerhalb des Zeitlimits"
            f" {timeout_s} s geantwortet (K28): weder Verbindung noch tools/list."
        ) from exc


class _McpListing:
    """Kontext der echten Werkzeugliste: öffnet einmal, schliesst sofort."""

    def __init__(self, entry: ServerEntry, timeout_s: float) -> None:
        self._entry = entry
        self._timeout_s = timeout_s

    def __enter__(self) -> list[Any]:
        return _tools_over_mcp(self._entry, self._timeout_s)

    def __exit__(self, *exc_info: object) -> None:
        return None


def mcp_listener(
    timeout_s: float = 30.0,
) -> Callable[[ServerEntry], AbstractContextManager[Sequence[Any]]]:
    """Erzeugt den echten MCP-Nachlass für die Erkennung; `timeout_s` aus K28."""
    return _open_listing(timeout_s)


def _open_listing(
    timeout_s: float,
) -> Callable[[ServerEntry], AbstractContextManager[Sequence[Any]]]:
    return lambda entry: _McpListing(entry, float(timeout_s))


# ---------------------------------------------------------------------------
# Entwurf (R3, R4)
# ---------------------------------------------------------------------------


def draft_tool_entry(server_id: str, tool_name: str) -> dict[str, Any]:
    """Werkzeugzeile des Entwurfs nach R4 ohne Kopie der Schemaprüfungen."""
    return {
        "name": tool_name,
        "scope": f"{server_id}:{tool_name}",
        "tags": [],
        "approval": False,
        "cost": 0,
        "rules": {},
        "confirmed_sha256": "",
        "confirmed_by": "",
        "confirmed_at": "",
    }


def _mode_of(doc: Any) -> str:
    if isinstance(doc, Mapping) and doc.get("mode") in _VALID_MODES:
        return str(doc["mode"])
    return "enforce"


def _existing_names(doc: Any) -> set[str]:
    if not isinstance(doc, Mapping) or not isinstance(doc.get("tools"), list):
        return set()
    return {
        str(tool.get("name", ""))
        for tool in doc["tools"]
        if isinstance(tool, Mapping) and tool.get("name") is not None
    }


def _write_drafts(
    policy_dir: str,
    server_id: str,
    specs: Sequence[ToolSpec],
    prepared: list[tuple[Path, dict[str, Any]]],
) -> None:
    """Ein Entwurf, wenn die Policy-Datei fehlt (alle Werkzeuge) oder eines
    fehlt; vorhandene Dateien bleiben sonst unberührt (R3). Die Paare landen
    erst in `prepared`; das Schreiben folgt, wenn alle Server unbehindert
    durch sind (R1)."""
    policy_path = Path(policy_dir) / f"{server_id}.yaml"
    mode = "enforce"
    if policy_path.exists():
        try:
            doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise DiscoveryError(
                f"Die Policy-Datei für {server_id} liess sich nicht lesen: {exc}"
            ) from exc
        existing = _existing_names(doc)
        mode = _mode_of(doc)
        pending = [spec for spec in specs if spec.name not in existing]
    else:
        pending = list(specs)
    if not pending:
        return
    draft_path = policy_path.parent / f"{server_id}.draft.yaml"
    document = {
        "mode": mode,
        "tools": [draft_tool_entry(server_id, spec.name) for spec in sorted(pending, key=_name_of)],
    }
    prepared.append((draft_path, document))


def _name_of(spec: ToolSpec) -> str:
    return spec.name


# ---------------------------------------------------------------------------
# Gesamtlauf (R1 bis R5)
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return (
        _dt.datetime.now(_dt.UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass
class _Snapshot:
    entry: ServerEntry
    specs: list[ToolSpec] = field(default_factory=list)


def run_discovery(
    config: Config,
    listener: Callable[[ServerEntry], AbstractContextManager[Sequence[Any]]] | None = None,
) -> DiscoveryResult:
    """Gesamtlauf: Werkzeuge je Server holen, Manifest und Entwürfe schreiben.

    Alle Server werden erst vollständig gelesen; erst danach schreibt der Lauf
    Manifest und Entwürfe, so dass ein Fehler an irgendeinem Server nichts
    hinterlässt (R1). Jeder Server läuft unter dem Zeitlimit aus K28.
    """
    entries = load_server_entries(config.servers_file)
    listener = listener or mcp_listener(float(config.discover_timeout_s))
    snapshots: list[_Snapshot] = []
    for entry in entries:
        try:
            with listener(entry) as listing:
                raw_tools = list(listing)
        except ToolGateError:
            raise
        except Exception as exc:
            raise DiscoveryError(
                f"Der Server {entry.id} liess sich nicht erreichen oder antwortete "
                f"ohne Werkzeuge: {exc}"
            ) from exc
        specs = sorted(
            (tool_spec_of(raw) for raw in raw_tools), key=_name_of
        )
        snapshots.append(_Snapshot(entry=entry, specs=specs))

    utc = _utc_now()
    tools_doc: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for snapshot in snapshots:
        definitions = [_definition_entry(snapshot.entry.id, spec) for spec in snapshot.specs]
        counts[snapshot.entry.id] = len(definitions)
        tools_doc.append(
            {"id": snapshot.entry.id, "fetched_at": utc, "tools": definitions}
        )

    manifest_path = Path(config.manifest_path)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    policy_dir = Path(config.policy_dir)
    policy_dir.mkdir(parents=True, exist_ok=True)

    # Erst alle Entwürfe vorbereiten (liest die Policy-Dateien); erst danach
    # schreibt der Lauf Manifest und Entwürfe — ein Fehler an jedem Server
    # oder jeder Policy-Datei schreibt nichts (R1).
    prepared: list[tuple[Path, dict[str, Any]]] = []
    for snapshot in snapshots:
        _write_drafts(str(policy_dir), snapshot.entry.id, snapshot.specs, prepared)

    manifest_path.write_text(
        json.dumps({"servers": tools_doc}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    drafts: list[str] = []
    for draft_path, document in prepared:
        draft_path.write_text(
            yaml.safe_dump(document, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
        drafts.append(str(draft_path))
    return DiscoveryResult(
        manifest_path=str(manifest_path), tool_counts=counts, drafts=tuple(drafts)
    )

"""Helfer für die ST3-Tests: Fälschungen der MCP-Werkzeugliste und Fabriken für
Serverlisten und Erkennungsläufe.

Die Grenze (MCP-Transport) wird gefälscht, die Logik (Formeln, Manifest,
Entwürfe, CLI) bleibt echt. Die Feldnamen der gefälschten Werkzeuge folgen
SP1 mcp.tools.list_tools.
"""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from typing import Any


class FakeTool:
    """Ein Werkzeug wie der MCP-Client es liefert (Felder nach SP1)."""

    def __init__(
        self,
        name: str,
        description: str = "",
        input_schema: dict | None = None,
        annotations: Any = None,
    ) -> None:
        self.name = name
        self.description = description
        self.input_schema = input_schema if input_schema is not None else {}
        self.annotations = annotations


class RecordingListener:
    """Werkzeuglisten-Fälschung: registry[server_id] -> Liste der Werkzeuge.

    Jede Erzeugung einer Werkzeugliste wird aufgezeichnet, damit T67 beweisen
    kann, dass nur die Server aus TGH_SERVERS_FILE erreicht werden.
    """

    def __init__(self, registry: dict[str, list[Any]] | None = None) -> None:
        self.registry: dict[str, list[Any]] = dict(registry or {})
        self.requests: list[str] = []

    @contextlib.contextmanager
    def listen(self, entry: Any):
        self.requests.append(entry.id)
        if entry.id not in self.registry:
            raise AssertionError(f"unregistrierter Server wurde erreicht: {entry.id}")
        yield list(self.registry[entry.id])


def simple_tool(
    name: str = "t1",
    *,
    description: str = "Probes",
    field_name: str = "path",
    field_type: str = "string",
    annotations: Any = None,
) -> FakeTool:
    schema = {"type": "object", "properties": {field_name: {"type": field_type}}}
    return FakeTool(name=name, description=description, input_schema=schema, annotations=annotations)


def servers_file(path: Any, entries: list[dict[str, Any]]) -> Any:
    """Schreibt eine Serverliste nach K4: id, transport, command/args oder url."""
    import yaml
    from pathlib import Path

    target = Path(path)
    document = {"servers": entries}
    target.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return target


def paths_of(config: Any) -> Any:
    """Pfadfelder der Prüfkonfiguration als Path (nur Prüfkomfort, str bleibt str)."""
    from pathlib import Path
    from types import SimpleNamespace

    return SimpleNamespace(
        db_path=Path(config.db_path),
        policy_dir=Path(config.policy_dir),
        manifest_path=Path(config.manifest_path),
        servers_file=Path(config.servers_file),
        audit_path=Path(config.audit_path),
        anchor_path=Path(config.anchor_path),
    )


def stdio_entry(server_id: str = "srv1", command: str = "/bin/true") -> dict[str, Any]:
    return {"id": server_id, "transport": "stdio", "command": command, "args": []}


def http_entry(server_id: str = "srv-http", url: str | None = None) -> dict[str, Any]:
    return {
        "id": server_id,
        "transport": "http",
        "url": url if url is not None else "http://127.0.0.1:8701/mcp",
    }

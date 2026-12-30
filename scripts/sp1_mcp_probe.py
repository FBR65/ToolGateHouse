"""SP1: Liefert das MCP-SDK (gepinnt) tools/list mit Schema und Anmerkungen
ueber stdio und Streamable HTTP? (SPEC-Abschnitt 14)

Vorgehen: kleiner Testserver (MCPServer), Aufruf ueber beide Transporte,
Antwortform und Feldnamen festhalten. Das Skript ist Pruefwerkzeug, kein
Projektcode; es importiert nichts aus toolgatehouse und schreibt nichts
in den Projektbestand.

Lauf: uv run python scripts/sp1_mcp_probe.py
Ausgangswert: 0, wenn beide Transporte Werkzeuge mit den erwarteten Feldern
liefern; jede Pruefung druckt eine PASS/FAIL-Zeile, danach die Befundzeilen.
"""

from __future__ import annotations

import asyncio
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

import uvicorn

_FAILURES: list[str] = []


def _check(label: str, ok: bool, detail: str = "") -> None:
    mark = "PASS" if ok else "FAIL"
    print(f"{mark} {label}" + (f" — {detail}" if detail else ""))
    if not ok:
        _FAILURES.append(label)


# ---------------------------------------------------------------------------
# Testserver: derselbe Prozess dient als stdio-Subprozess (--serve-stdio)
# ---------------------------------------------------------------------------


def _build_server() -> Any:
    import mcp.types
    from mcp.server.mcpserver import MCPServer

    server: Any = MCPServer("sp1-probe")
    annotations = mcp.types.ToolAnnotations(read_only_hint=True)

    @server.tool(description="Probe für SP1: liest eine kleine Probe.", annotations=annotations)
    def probe_tool(path: str, count: int) -> str:
        """Liefert die Probe als Zeichenkette zurück."""
        return f"{path}#{count}"

    return server


def _serve_stdio() -> None:
    _build_server().run(transport="stdio")


# ---------------------------------------------------------------------------
# Werkzeuge: beide Transporte fahren tools/list
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Record:
    name: str
    description: str
    input_schema: Any
    annotations: Any


def _record(tool: Any) -> _Record:
    return _Record(
        name=tool.name,
        description=tool.description or "",
        input_schema=tool.input_schema,
        annotations=tool.annotations,
    )


_STUB = {"name", "description", "input_schema", "annotations"}


def _probe_stdio() -> _Record:
    from mcp.client.stdio import StdioServerParameters, stdio_client
    from mcp import ClientSession

    async def _run() -> _Record:
        params = StdioServerParameters(command=sys.executable, args=[__file__, "--serve-stdio"])
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                _check(
                    "stdio initialize liefert Ergebnis",
                    init.protocol_version != "",
                    f"Protokoll-Version: {init.protocol_version}",
                )
                result = await session.list_tools()
                tools = list(result.tools)
                _check(
                    "stdio list_tools liefert Werkzeuge",
                    len(tools) >= 1,
                    f"Anzahl {len(tools)}, Felder {sorted(tools[0].model_dump())}",
                )
                _check(
                    "stdio Werkzeug trägt die vier Felder",
                    _STUB <= set(tools[0].model_dump()),
                    "name, description, input_schema, annotations",
                )
                return _record(tools[0])

    return asyncio.run(_run())


def _probe_http(port: int) -> _Record:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def _run() -> _Record:
        async with streamable_http_client(f"http://127.0.0.1:{port}/mcp") as streams:
            read, write = streams
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.list_tools()
                tools = list(result.tools)
                _check(
                    "http list_tools liefert Werkzeuge",
                    len(tools) >= 1,
                    f"Anzahl {len(tools)}",
                )
                _check(
                    "http Werkzeug trägt die vier Felder",
                    _STUB <= set(tools[0].model_dump()),
                    "name, description, input_schema, annotations",
                )
                return _record(tools[0])

    return asyncio.run(_run())


def _serve_http_once() -> tuple[int, threading.Thread]:
    """Startet den Streamable-HTTP-Testserver in einem Nebenthread; gibt den Port."""
    app = _build_server().streamable_http_app(
        streamable_http_path="/mcp", json_response=True, stateless_http=True
    )
    holder: dict[str, Any] = {}

    def _runner() -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
        server = uvicorn.Server(config)
        holder["server"] = server
        server.run()

    thread = threading.Thread(target=_runner, daemon=True)
    thread.start()
    for _ in range(200):
        server = holder.get("server")
        if server is not None and getattr(server, "started", False):
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("Der HTTP-Testserver wurde nicht betriebsbereit.")
    socket = server.servers[0].sockets[0]
    return int(socket.getsockname()[1]), thread


def main() -> int:
    import importlib.metadata as _meta

    version = _meta.version("mcp")
    print(f"mcp-Version (gepinnt in uv.lock): {version}")
    print(
        "Client-Importpfade: mcp.client.stdio.stdio_client; "
        "mcp.client.streamable_http.streamable_http_client; mcp.client.session.ClientSession"
    )
    print(
        "Fassung 2.x: streamablehttp_client (Kamelname) entfällt; der HTTP-Kontext "
        "liefert TransportStreams (Doppeltupel), nicht das alte Drillingstupel "
        "mit Sitzungskennung."
    )
    stdio = _probe_stdio()
    port, _thread = _serve_http_once()
    http = _probe_http(port)

    for label, record in (("stdio", stdio), ("http", http)):
        _check(
            f"{label} Schemafeld trägt die Felder",
            isinstance(record.input_schema, dict)
            and isinstance(record.input_schema.get("properties"), dict)
            and set(record.input_schema["properties"]) == {"path", "count"},
            f"input_schema-Felder: {sorted(record.input_schema.get('properties', {}))}",
        )
        _check(
            f"{label} Annotationsfeld (falls geliefert) kommt an",
            record.annotations is not None
            and getattr(record.annotations, "read_only_hint", None) is True,
            f"annotations={record.annotations}",
        )
        _check(
            f"{label} Name und Beschreibung",
            record.name == "probe_tool" and record.description.startswith("Probe"),
            f"name={record.name}, description={record.description!r}",
        )

    same = (
        stdio.name == http.name
        and stdio.description == http.description
        and stdio.input_schema == http.input_schema
        and stdio.annotations == http.annotations
    )
    _check("beide Transporte liefern dieselbe Form", same)

    print()
    if _FAILURES:
        print(f"SP1 BEFUND: {len(_FAILURES)} Prüfungen fehlgeschlagen.")
        return 1
    print("SP1 BEFUND: beide Transporte liefern tools/list mit name, description,")
    print("input_schema und annotations; Objektfelder sind snake_case, am Draht")
    print("inputSchema (Alias). Ein eigenes JSON-RPC-Cliente wäre unnötig (ALT6).")
    return 0


if __name__ == "__main__":
    if "--serve-stdio" in sys.argv[1:]:
        _serve_stdio()
    else:
        raise SystemExit(main())

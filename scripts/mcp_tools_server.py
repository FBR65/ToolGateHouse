"""Prüfserver für die echte Ausführung der ST4: ein echter MCP-Server mit einer
konfigurierbaren Werkzeugliste über stdio oder Streamable HTTP.

Aufrufe (Prüfwerkzeug, kein Projektcode):
  uv run python scripts/mcp_tools_server.py --serve-stdio --suffix A --calls-file X
  uv run python scripts/mcp_tools_server.py --serve-http --port 8711 --suffix B --calls-file X

Werkzeuge: probe1 (path, count), probe2 (path), langsam (ms, async).
Jeder Aufruf schreibt eine Zeile in die Anruferdatei, wenn --calls-file gegeben ist;
`--desc-tag` verändert die Beschreibungen für den Manifestvergleich der Fassung
R64 (T48: geänderte Definition am laufenden Server).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any


def _log_call(calls_file: str, suffix: str, tool: str, args: dict[str, Any]) -> None:
    if not calls_file:
        return
    line = json.dumps(
        {"ts": time.time(), "server": suffix, "tool": tool, "args": dict(args)},
        ensure_ascii=False,
        sort_keys=True,
    )
    with open(calls_file, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()


def build_server(suffix: str = "", calls_file: str = "", desc_tag: str = "Basis") -> Any:
    """Baut den echten MCP-Server (mcp 2.4.1, MCPServer)."""
    from mcp.server.mcpserver import MCPServer

    server: Any = MCPServer(f"tgh-probe-{suffix or 'server'}")
    description = f"{desc_tag}: Prüfwerkzeug der ST4 (Suffix {suffix or 'keiner'})."

    @server.tool(description=description)
    def probe1(path: str, count: int) -> str:
        """Liefert Suffix, Pfad und Zähler als Zeichenkette."""
        _log_call(calls_file, suffix, "probe1", {"path": path, "count": count})
        return f"{suffix}#{path}#{count}"

    @server.tool(description=description)
    def probe2(path: str) -> str:
        """Zweites Werkzeug für die Ablehnung ohne Ausführung."""
        _log_call(calls_file, suffix, "probe2", {"path": path})
        return f"{suffix}#probe2#{path}"

    @server.tool(description=f"{desc_tag}: langsames Prüfwerkzeug.")
    async def langsam(ms: int) -> str:
        """Schlafms als Ganzzahl; endet erst nach der Zeit."""
        _log_call(calls_file, suffix, "langsam", {"ms": ms})
        await asyncio.sleep(max(0, ms) / 1000.0)
        return f"{suffix}#fertig nach {ms} ms"

    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="ST4-Prüfserver.")
    parser.add_argument("--serve-stdio", action="store_true")
    parser.add_argument("--serve-http", action="store_true")
    parser.add_argument("--port", type=int, default=8711)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--suffix", default="")
    parser.add_argument("--calls-file", default="")
    parser.add_argument("--desc-tag", default="Basis")
    args = parser.parse_args()
    server = build_server(suffix=args.suffix, calls_file=args.calls_file, desc_tag=args.desc_tag)
    if args.serve_stdio:
        server.run(transport="stdio")
        return 0
    if args.serve_http:
        import uvicorn

        app = server.streamable_http_app(
            streamable_http_path="/mcp", json_response=True, stateless_http=True
        )
        uvicorn.run(app, host=args.host, port=args.port, log_level="error")
        return 0
    parser.error("Es ist --serve-stdio oder --serve-http zu geben.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""SP3-Prüfserver (Spike §14): ein echtes MCP-Werkzeug mit Pfadargument.

`datei_lesen` liest tatsächlich eine Datei am angegebenen Pfad (pathlib);
`seite_holen` ruft die angegebene Adresse mit httpx auf und meldet das Ergebnis
der Verbindung. Jeder Aufruf landet in der Anruferdatei, damit der Spike
zeigen kann, dass ein abgewiesener Pfad oder ein fremder Host das Werkzeug
nie erreicht (R7, R13).

Aufrufe (Prüfwerkzeug, kein Projektcode):
  uv run python scripts/sp3_example_server.py --serve-stdio --calls-file X
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any


def _log_call(calls_file: str, tool: str, args: dict[str, Any]) -> None:
    if not calls_file:
        return
    zeile = json.dumps(
        {"ts": time.time(), "tool": tool, "args": dict(args)},
        ensure_ascii=False,
        sort_keys=True,
    )
    with open(calls_file, "a", encoding="utf-8") as handle:
        handle.write(zeile + "\n")
        handle.flush()


def build_server(calls_file: str = "") -> Any:
    """Baut den echten MCP-Server (mcp 2.4.1)."""
    from mcp.server.mcpserver import MCPServer

    server: Any = MCPServer("tgh-sp3-beispiel")

    @server.tool(description="Liest eine Datei am absoluten Pfad und liefert den Anfang.")
    def datei_lesen(path: str) -> str:
        """Echte Lesung mit pathlib; der Inhalt ist das Werkzeugergebnis."""
        _log_call(calls_file, "datei_lesen", {"path": path})
        inhalt = Path(path).read_text(encoding="utf-8")
        return inhalt[:120]

    @server.tool(description="Holt eine Adresse mit httpx und meldet Status oder Störung.")
    def seite_holen(url: str) -> str:
        """Echte Adressaufruf; Fehler der Verbindung sind das Werkzeugergebnis."""
        _log_call(calls_file, "seite_holen", {"url": url})
        import httpx

        try:
            antwort = httpx.get(url, timeout=2.0)
        except httpx.HTTPError as exc:
            return f"Verbindung fehlgeschlagen: {type(exc).__name__}"
        return f"{antwort.status_code}"

    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="SP3-Prüfserver.")
    parser.add_argument("--serve-stdio", action="store_true")
    parser.add_argument("--calls-file", default="")
    args = parser.parse_args()
    if not args.serve_stdio:
        parser.error("Es ist --serve-stdio zu geben.")
    server = build_server(calls_file=args.calls_file)
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

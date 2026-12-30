"""Echte Ausführung für ST3: discover gegen einen echten MCP-Server per stdio
und über Streamable HTTP, policy confirm und policy status als echte
CLI-Unterprozesse (Gauntlet-Schicht "Real execution").

Das Skript ist persistiert und reproduzierbar: `uv run python scripts/verify_st3_realrun.py`.
Es druckt je Prüfung eine PASS/FAIL-Zeile, endet nicht-null bei Fehlschlag und
entfernt seine Artefakte.

Ablauf:
1. Ein echter MCPServer (mcp 2.4.1) dient über stdio als Unterprozess und über
   Streamable HTTP im selben Prozess-Thread (echtes TCP auf 127.0.0.1).
2. `toolgatehouse discover` läuft als echter Unterprozess gegen beide.
3. Manifest, Entwürfe und Formeln werden unabhängig geprüft (Formel hier lokal
   aus dem SPEC-Wortlaut gebaut, ohne Import aus toolgatehouse).
4. Der Betreiberweg: Entwurf übernommen, `policy confirm` (Unterprozess),
   `policy status` (Unterprozess) meldet bestaetigt.
5. Zweiter echter discover-Lauf: die bestätigte Policy bleibt bytegleich (R3).
6. Geänderte Definition (Beschreibung) → `policy status` meldet veraltet (R10).
7. Die Erkennung schreibt kein Protokoll und braucht kein Ankerziel (R47, R5).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"
GIT = "/usr/bin/git"
FAILURES: list[str] = []

SERVER_FILE = '''"""Echter Testserver für die ST3-Ausführung (mcp 2.4.1)."""
import sys

def build():
    import mcp.types
    from mcp.server.mcpserver import MCPServer

    server = MCPServer("st3-realrun")
    annotations = mcp.types.ToolAnnotations(read_only_hint=True)

    @server.tool(description="Probe für die echte Ausführung.", annotations=annotations)
    def t_probe(path: str, count: int) -> str:
        """Liefert die Probe zurück."""
        return f"{path}#{count}"

    @server.tool(description="Zusatzwerkzeug für den Entwurf.")
    def t_extra(source: str) -> str:
        """Liefert die Quelle zurück."""
        return source

    return server


def main() -> None:
    build().run(transport="stdio")


if __name__ == "__main__":
    main()
'''

APP_TOOL = "t_probe"
EXTRA_TOOL = "t_extra"


def check(label: str, ok: bool, detail: str = "") -> None:
    mark = "PASS" if ok else "FAIL"
    print(f"{mark} {label}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label)


def canon(obj: object) -> str:
    """Unabhängige Referenz: sortierte Schlüssel, kompakte Trenner (R2)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def ref_definition_sha256(server: str, name: str, description: str, schema, annotations) -> str:
    payload = {
        "server": server,
        "name": name,
        "description": description,
        "input_schema": schema,
        "annotations": annotations,
    }
    return hashlib.sha256(canon(payload).encode("utf-8")).hexdigest()


def reference_hash_from_manifest_entry(server_id: str, entry: dict) -> str:
    return ref_definition_sha256(
        server_id,
        entry["name"],
        entry["description"],
        entry["input_schema"],
        entry["annotations"],
    )


def _write_servers_file(path: Path, stdio_server: Path, http_url: str) -> None:
    import yaml  # Prüfwerkzeuge; nicht Teil des Kernes

    document = {
        "servers": [
            {"id": "srv-stdio", "transport": "stdio", "command": sys.executable, "args": [str(stdio_server)]},
            {"id": "srv-http", "transport": "http", "url": http_url},
        ]
    }
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


def run_cli(env: dict, *args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    """Führt die echte CLI als Unterprozess aus; ohne check, Rückgabe wird geprüft."""
    return subprocess.run(
        [UV, "run", "toolgatehouse", *args],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _serve_http_thread() -> tuple[threading.Thread, object, int]:
    """Startet den echten Streamable-HTTP-Testserver im Nebenthread; gibt den Port."""
    ns: dict = {}
    module_path = Path(tempfile.gettempdir()) / "tgh-st3-realrun-http-server.py"

    def runner() -> None:
        code = SERVER_FILE.replace(
            'def main() -> None:\n    build().run(transport="stdio")', "", 1
        )
        module_path.parent.mkdir(parents=True, exist_ok=True)
        module_path.write_text(code, encoding="utf-8")
        import importlib.util

        spec = importlib.util.spec_from_file_location("st3_http_server", module_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        app = module.build().streamable_http_app(
            streamable_http_path="/mcp", json_response=True, stateless_http=True
        )
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
        server = uvicorn.Server(config)
        ns["server"] = server
        ns["ready"] = True
        server.run()

    thread = threading.Thread(target=runner, daemon=True)
    ns["ready"] = False
    thread.start()
    for _ in range(200):
        if ns.get("ready") and getattr(ns.get("server"), "started", False):
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("HTTP-Testserver wurde nicht betriebsbereit.")
    socket = ns["server"].servers[0].sockets[0]
    return thread, ns["server"], int(socket.getsockname()[1])


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="tgh-st3-realrun-"))
    servers_file = base / "servers.yaml"
    manifest_path = base / "manifest.json"
    policy_dir = base / "policies"
    db_path = base / "sessions.db"
    env = {
        **os.environ,
        "TGH_SERVERS_FILE": str(servers_file),
        "TGH_MANIFEST_PATH": str(manifest_path),
        "TGH_POLICY_DIR": str(policy_dir),
        "TGH_DB_PATH": str(db_path),
        "TGH_ANCHOR_PATH": "",  # Kein Ankerziel nötig (R47)
        "TGH_ANCHOR_URL": "",
        "TGH_APPROVAL_TOKEN": "",
    }
    http_server: object = None
    try:
        stdio_server = base / "st3_server.py"
        stdio_server.write_text(SERVER_FILE, encoding="utf-8")
        _thread, http_server, port = _serve_http_thread()
        _write_servers_file(servers_file, stdio_server, f"http://127.0.0.1:{port}/mcp")

        proc = run_cli(env, "discover")
        check(
            "discover als echter Unterprozess (stdio + http)",
            proc.returncode == 0,
            proc.stderr.strip()[:200],
        )
        check(
            "die Meldung nennt beide Server",
            "srv-stdio" in proc.stdout and "srv-http" in proc.stdout,
            proc.stdout.strip()[:200],
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        servers = {entry["id"]: entry for entry in manifest["servers"]}
        check("Manifest trägt beide Server", set(servers) == {"srv-stdio", "srv-http"})
        fetched_ok = all(
            re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", entry["fetched_at"] or "")
            for entry in manifest["servers"]
        )
        check("fetched_at im Format JJJJ-MM-TTTHH:MM:SSZ", fetched_ok)
        all_hash_ok = True
        for server_id, entry in servers.items():
            for tool in entry["tools"]:
                if tool["definition_sha256"] != reference_hash_from_manifest_entry(
                    server_id, tool
                ):
                    all_hash_ok = False
        check("definition_sha256 stimmt mit der unabhängigen Formel (R2)", all_hash_ok)

        def tool_of(server_id: str, name: str) -> dict:
            return next(
                tool
                for tool in servers[server_id]["tools"]
                if tool["name"] == name
            )

        stio_probe = tool_of("srv-stdio", APP_TOOL)
        check(
            "input_schema trägt die Felder des echten Werkzeugs",
            set(stio_probe["input_schema"].get("properties", {})) == {"path", "count"},
        )
        check(
            "annotations kommen an (echtes Werkzeug)",
            bool(stio_probe["annotations"]),
        )

        policy_stio = policy_dir / "srv-stdio.draft.yaml"
        policy_http = policy_dir / "srv-http.draft.yaml"
        check(
            "entwürfe für beide Server geschrieben",
            policy_stio.exists() and policy_http.exists(),
        )
        import yaml

        draft = yaml.safe_load(policy_stio.read_text(encoding="utf-8"))
        tools_by_name = {tool["name"]: tool for tool in draft["tools"]}
        expected = {
            "name": APP_TOOL,
            "scope": f"srv-stdio:{APP_TOOL}",
            "tags": [],
            "approval": False,
            "cost": 0,
            "rules": {},
            "confirmed_sha256": "",
            "confirmed_by": "",
            "confirmed_at": "",
        }
        check(
            "der Entwurf trägt die R4-Felder exakt",
            tools_by_name.get(APP_TOOL) == expected
            and tools_by_name.get(EXTRA_TOOL, {}).get("scope") == f"srv-stdio:{EXTRA_TOOL}",
        )
        raw_draft = policy_stio.read_text(encoding="utf-8")
        check(
            "der Entwurf trägt keine Schemaprüfkopie",
            "properties" not in raw_draft and "path_within" not in raw_draft,
        )

        # Betreiberweg: Entwurf übernehmen und bestätigen (echte Unterprozesse).
        (policy_dir / "srv-stdio.yaml").write_text(
            policy_stio.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (policy_dir / "srv-http.yaml").write_text(
            policy_http.read_text(encoding="utf-8"), encoding="utf-8"
        )
        for server_id in ("srv-stdio", "srv-http"):
            confirmed = subprocess.run(
                [UV, "run", "toolgatehouse", "policy", "confirm", server_id, APP_TOOL],
                cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            )
            check(
                f"policy confirm {server_id} {APP_TOOL}",
                confirmed.returncode == 0,
                confirmed.stderr.strip()[:200],
            )
        confirmed_doc = yaml.safe_load(
            (policy_dir / "srv-stdio.yaml").read_text(encoding="utf-8")
        )
        confirmed_entry = next(
            tool
            for tool in confirmed_doc["tools"]
            if tool["name"] == APP_TOOL
        )
        entry = confirmed_entry
        check(
            "Bestätigung trägt Hash, Benutzer und Zeitpunkt (R9)",
            len(entry["confirmed_sha256"]) == 64
            and bool(entry["confirmed_by"]) and entry["confirmed_at"].endswith("Z"),
        )

        status = run_cli(env, "policy", "status", "srv-stdio", timeout=120)
        check(
            "policy status meldet bestaetigt (R10)",
            status.returncode == 0 and f"{APP_TOOL}: bestaetigt" in status.stdout,
            status.stdout.strip()[:120],
        )

        # Zweiter echter Lauf: bestätigte Policy bleibt unverändert (R3).
        policy_text_before = (policy_dir / "srv-stdio.yaml").read_text(encoding="utf-8")
        second = run_cli(env, "discover")
        check("zweiter echter discover-Lauf", second.returncode == 0)
        policy_text_after = (policy_dir / "srv-stdio.yaml").read_text(encoding="utf-8")
        check(
            "die bestätigte Policy bleibt unverändert (R3)",
            policy_text_after == policy_text_before and "confirmed_sha256:" in policy_text_after,
        )

        # Geänderte Definition über einen echten dritten Lauf: der stdio-Server
        # liefert eine geänderte Beschreibung, die Erkennung schreibt das neue
        # Manifest, policy status meldet veraltet (R10, T62).
        changed = SERVER_FILE.replace(
            'description="Probe für die echte Ausführung."',
            'description="Probe für die echte Ausführung — geändert."',
        )
        check("der geänderte Server ist eine echte Änderung", changed != SERVER_FILE)
        stdio_server.write_text(changed, encoding="utf-8")
        third = run_cli(env, "discover")
        check("dritter echter discover-Lauf mit geändertem Server", third.returncode == 0)
        manifest3 = json.loads(manifest_path.read_text(encoding="utf-8"))
        stio_entry = next(e for e in manifest3["servers"] if e["id"] == "srv-stdio")
        changed_tool = next(t for t in stio_entry["tools"] if t["name"] == APP_TOOL)
        check(
            "das geänderte Werkzeug trägt den neuen Hash (R2 über den echten Lauf)",
            changed_tool["description"].endswith("geändert.")
            and changed_tool["definition_sha256"]
            != reference_hash_from_manifest_entry("srv-stdio", manifest["servers"][0]["tools"][0]),
        )
        status2 = run_cli(env, "policy", "status", "srv-stdio", timeout=120)
        check(
            "policy status meldet veraltet nach geänderter Definition (R10, T62)",
            status2.returncode == 0 and "veraltet" in status2.stdout,
            status2.stdout.strip()[:160],
        )
        check(
            "die bestätigte Policy bleibt beim geänderten Server unberührt (R3)",
            (policy_dir / "srv-stdio.yaml").read_text(encoding="utf-8") == policy_text_after,
        )

        check(
            "die Erkennung schreibt keine Protokollzeile (R5)",
            not (base / "audit.jsonl").exists(),
        )
        # Der Entwurf trägt weiterhin die leeren confirmed_*-Felder: Metadaten
        # bestätigen eine Policy nie (R4).
        http_draft = yaml.safe_load(policy_http.read_text(encoding="utf-8"))
        http_entry = http_draft["tools"][0]
        check(
            "die Entwurfsfelder confirmed_* bleiben leer (Metadaten bestätigen nie)",
            http_entry["confirmed_sha256"] == "" and http_entry["confirmed_at"] == "",
        )
        print()
        print(f"fetched_at-Stichprobe: {servers['srv-stdio']['fetched_at']}")
    finally:
        if http_server is not None:
            http_server.should_exit = True  # type: ignore[union-attr]
            for _ in range(40):
                if not getattr(http_server, "servers", None):
                    break
                time.sleep(0.05)
        shutil.rmtree(base, ignore_errors=True)
    if FAILURES:
        print(f"ERGEBNIS: {len(FAILURES)} Prüfungen fehlgeschlagen.")
        return 1
    print("ERGEBNIS: alle Prüfungen PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

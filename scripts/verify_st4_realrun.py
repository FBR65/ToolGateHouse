"""Echte Ausführung für ST4 (Gauntlet-Schicht): der Proxy läuft als echter
Unterprozess mit einem echten MCP-Client über stdio und über Streamable HTTP
gegen echte Werkzeugserver (mcp 2.4.1); dazu die Startfehler mit Exitcode 2
als echte Prozesse und eine abschliessende Protokollprüfung.

Aufruf: `uv run python scripts/verify_st4_realrun.py`
Ende:   0, wenn alle Prüfungen PASS; jede Prüfung druckt eine PASS/FAIL-Zeile.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = REPO / "scripts" / "mcp_tools_server.py"

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    print(f"{mark} {label}" + (f" — {detail}" if detail else ""), flush=True)
    if not ok:
        FAILURES.append(label)
    return ok


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def text_of(result: Any) -> str:
    parts = []
    for block in result.content:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    return " ".join(parts)


class Workspace:
    """Arbeitsbereich mit Pfaden und Umgebung für Proxy-Unterprozesse."""

    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        (root / "policies").mkdir(exist_ok=True)
        self.db = root / "toolgatehouse.db"
        self.manifest = root / "manifest.json"
        self.servers = root / "servers.yaml"
        self.audit = root / "audit.jsonl"
        self.anchor = root / "anchor.jsonl"
        self.calls = root / "calls.jsonl"

    def env(self, **overrides: str) -> dict[str, str]:
        env: dict[str, str] = {
            **os.environ,
            "TGH_DB_PATH": str(self.db),
            "TGH_POLICY_DIR": str(self.root / "policies"),
            "TGH_MANIFEST_PATH": str(self.manifest),
            "TGH_SERVERS_FILE": str(self.servers),
            "TGH_AUDIT_PATH": str(self.audit),
            "TGH_ANCHOR_PATH": str(self.anchor),
            "TGH_ANCHOR_URL": "",
            "TGH_APPROVAL_TOKEN": "gateway-token",
            "TGH_APPROVAL_URL": "http://127.0.0.1:8600",
            "TGH_PROXY_HOST": "127.0.0.1",
            "TGH_PROXY_PORT": "8700",
            "TGH_TOOL_TIMEOUT_S": "0.5",
            "TGH_SESSION_TTL_S": "3600",
            "PYTHONPATH": str(REPO / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        env.pop("TGH_SESSION_TOKEN", None)
        env.update(overrides)
        return env

    def cli(
        self, *args: str, env: dict[str, str] | None = None, timeout: int = 90
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "toolgatehouse.cli", *args],
            env=env if env is not None else self.env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(REPO),
            check=False,
        )

    def write_servers(self, entries: list[dict[str, Any]]) -> None:
        import yaml

        self.servers.write_text(
            yaml.safe_dump({"servers": entries}, sort_keys=False), encoding="utf-8"
        )


def start_http_upstream(port: int, suffix: str, calls_file: str, holder: dict[str, Any]) -> None:
    """Echter Streamable-HTTP-Werkzeugserver in einem Nebenthread des Verifizierers."""
    import uvicorn

    sys.path.insert(0, str(REPO / "scripts"))
    import mcp_tools_server

    app = mcp_tools_server.build_server(suffix=suffix, calls_file=calls_file).streamable_http_app(
        streamable_http_path="/mcp", json_response=True, stateless_http=True
    )
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    holder["server"] = server
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(300):
        if getattr(server, "started", False):
            return
        time.sleep(0.05)
    raise RuntimeError("Der HTTP-Prüfserver wurde nicht betriebsbereit.")


def stop_upstream(holder: dict[str, Any]) -> None:
    server = holder.get("server")
    if server is not None:
        server.should_exit = True
        time.sleep(0.3)


# ---------------------------------------------------------------------------
# MCP-Clients (echtes SDK, beide Transporte)
# ---------------------------------------------------------------------------


async def _drive_stdio(ws: Workspace, token: str, tool_timeout: str, *, slow_phase: bool = False) -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    observations: dict[str, Any] = {}
    command = [sys.executable, "-m", "toolgatehouse.cli", "proxy", "--transport", "stdio"]
    params = StdioServerParameters(
        command=command[0],
        args=command[1:],
        env=ws.env(TGH_SESSION_TOKEN=token, TGH_TOOL_TIMEOUT_S=tool_timeout),
    )
    async with (
        stdio_client(params) as (read, write),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        if slow_phase:
            started = time.monotonic()
            slow = await session.call_tool("srv-b__langsam", {"ms": 3000})
            observations["slow"] = text_of(slow)
            observations["slow_error"] = slow.is_error
            observations["slow_seconds"] = round(time.monotonic() - started, 2)
            return observations
        listing = await session.list_tools()
        observations["names"] = sorted(tool.name for tool in listing.tools)

        allowed_a = await session.call_tool("srv-a__probe1", {"path": "x1", "count": 7})
        observations["allowed_a"] = text_of(allowed_a)
        observations["allowed_a_error"] = allowed_a.is_error

        allowed_b = await session.call_tool("srv-b__probe1", {"path": "x2", "count": 8})
        observations["allowed_b"] = text_of(allowed_b)
        observations["allowed_b_error"] = allowed_b.is_error

        rejected = await session.call_tool("srv-a__probe2", {"path": "geheim"})
        observations["rejected"] = text_of(rejected)
        observations["rejected_error"] = rejected.is_error

        fremd = await session.call_tool("fremd__werkzeug", {})
        observations["fremd"] = text_of(fremd)
        observations["fremd_error"] = fremd.is_error
    return observations


async def _drive_http(url: str, token: str) -> dict[str, Any]:
    import httpx2
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    out: dict[str, Any] = {}
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as client,
        streamable_http_client(url, http_client=client) as streams,
    ):
        read, write = streams
        async with ClientSession(read, write) as session:
            await session.initialize()
            listing = await session.list_tools()
            out["names"] = sorted(tool.name for tool in listing.tools)
            allowed = await session.call_tool("srv-a__probe1", {"path": "h1", "count": 1})
            out["result"] = text_of(allowed)
            out["error"] = allowed.is_error
    return out


def raw_post_without_token(url: str) -> int:
    """Rohes POST nach /mcp ohne Sitzungstoken; liefert den HTTP-Status."""
    import httpx

    body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    try:
        response = httpx.post(url, json=body, timeout=10.0)
        return int(response.status_code)
    except httpx.HTTPError:
        return 0


def read_calls(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


# ---------------------------------------------------------------------------
# Phasen
# ---------------------------------------------------------------------------


def phase_setup(base: Path) -> tuple[Workspace, dict[str, Any], int, str]:
    ws = Workspace(base)
    upstream_port = free_port()
    holder: dict[str, Any] = {}
    start_http_upstream(upstream_port, "B", str(ws.calls), holder)
    print(f"HTTP-Prüfserver auf 127.0.0.1:{upstream_port} (Suffix B).", flush=True)
    ws.write_servers(
        [
            {
                "id": "srv-a",
                "transport": "stdio",
                "command": sys.executable,
                "args": [
                    str(SERVER_SCRIPT),
                    "--serve-stdio",
                    "--suffix",
                    "A",
                    "--calls-file",
                    str(ws.calls),
                ],
            },
            {"id": "srv-b", "transport": "http", "url": f"http://127.0.0.1:{upstream_port}/mcp"},
        ]
    )
    return ws, holder, upstream_port, "B"


def phase_discovery(ws: Workspace) -> None:
    run1 = ws.cli("discover", timeout=180)
    check(
        "discover erkennt beide echten Server als eigener Prozess",
        run1.returncode == 0 and "Erkannt je Server: srv-a = 3" in run1.stdout,
        (run1.stdout.strip().splitlines() or [run1.stderr.strip()])[-1],
    )


def phase_policies_and_session(ws: Workspace) -> str:
    import yaml

    for server_id in ("srv-a", "srv-b"):
        draft = ws.root / "policies" / f"{server_id}.draft.yaml"
        policy_path = ws.root / "policies" / f"{server_id}.yaml"
        doc = yaml.safe_load(draft.read_text(encoding="utf-8"))
        for entry in doc["tools"]:
            entry["tags"] = ["external"]
            entry["cost"] = 0
        policy_path.write_text(
            yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
        for entry in doc["tools"]:
            confirmed = ws.cli("policy", "confirm", server_id, str(entry["name"]))
            check(
                f"policy confirm {server_id}/{entry['name']} über die echte CLI",
                confirmed.returncode == 0,
                confirmed.stderr.strip(),
            )
    added = ws.cli(
        "session",
        "add",
        "--subject",
        "st4-bot",
        "--scopes",
        "srv-a:probe1",
        "--scopes",
        "srv-b:probe1",
        "--scopes",
        "srv-b:langsam",
        "--max-calls",
        "20",
        "--spend-limit",
        "10",
    )
    token = added.stdout.strip().splitlines()[-1] if added.returncode == 0 else ""
    check(
        "session add gibt ein Hex-Token aus",
        added.returncode == 0 and len(token) == 64,
        added.stderr.strip(),
    )
    return token


def phase_stdio(ws: Workspace, token: str) -> dict[str, Any]:
    # Hauptaufrufe mit grossem Zeitlimit, damit der Kaltstart des stdio-Subprozess-
    # Servers in die Zeit passt; die Zeitlimitprobe läuft in einer zweiten Sitzung.
    return asyncio.run(_drive_stdio(ws, token, "5.0"))


def phase_stdio_timeout(ws: Workspace, token: str) -> dict[str, Any]:
    return asyncio.run(_drive_stdio(ws, token, "0.5", slow_phase=True))


def run_verifier() -> int:
    import shutil

    base_root = Path(os.environ.get("HOME", "/tmp")) / ".hermes/cache/scratch"
    base = base_root / f"tgh-st4-realrun-{os.getpid()}"
    if base.exists():
        shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True, exist_ok=True)

    ws, holder, upstream_port, _suffix = phase_setup(base)
    try:
        phase_discovery(ws)
        token = phase_policies_and_session(ws)

        # --- stdio: Proxy als echter Unterprozess mit echtem Client
        observations = phase_stdio(ws, token)
        check(
            "tools/list über stdio führt genau die gescopeten Werkzeuge (T37)",
            observations.get("names") == ["srv-a__probe1", "srv-b__langsam", "srv-b__probe1"],
            str(observations.get("names")),
        )
        check(
            "erlaubter Aufruf über stdio liefert das Werkzeugergebnis (T38)",
            observations.get("allowed_a") == "A#x1#7"
            and observations.get("allowed_a_error") is False,
            repr(observations.get("allowed_a")),
        )
        check(
            "gleicher Werkzeugname auf zwei Servern bleibt getrennt (T39)",
            observations.get("allowed_b") == "B#x2#8"
            and observations.get("allowed_b_error") is False,
            repr(observations.get("allowed_b")),
        )
        check(
            "Abweisung ohne Ausführung: missing_scope als isError (T38)",
            observations.get("rejected_error") is True
            and str(observations.get("rejected", "")).startswith("missing_scope: "),
            repr(observations.get("rejected")),
        )
        check(
            "Name ausserhalb der Werkzeugtabelle läuft nicht weiter (T68)",
            observations.get("fremd_error") is True
            and str(observations.get("fremd", "")).startswith("not_allowlisted: "),
            repr(observations.get("fremd")),
        )
        # Die Zeitlimitprobe endet in einer zweiten stdio-Sitzung mit 0,5 s (R66).
        slow_out = phase_stdio_timeout(ws, token)
        for key, value in slow_out.items():
            observations[key] = value
        check(
            "Zeitlimit kommt als tool_error mit Grundtext (T54, T77)",
            observations.get("slow_error") is True
            and str(observations.get("slow", "")).startswith("tool_error: Zeitüberschreitung"),
            f"Text={observations.get('slow')!r} nach {observations.get('slow_seconds')} s",
        )

        calls = read_calls(ws.calls)
        tools_seen = sorted({str(record["tool"]) for record in calls})
        check(
            "abgewiesener Aufruf hat keinen Werkzeugserver erreicht",
            tools_seen == ["langsam", "probe1"],
            f"Werkzeuge der Anruferdatei: {tools_seen}",
        )
        conn = sqlite3.connect(str(ws.db))
        try:
            row = conn.execute(
                "SELECT calls FROM sessions ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        check(
            "die Zähler bleiben gebucht (T54)",
            row is not None and int(row[0]) == 3,
            f"calls={row[0] if row else None}",
        )

        # --- HTTP: Proxy als echter Prozess mit Bearer und ohne Token
        proxy_port = free_port()
        proc_http = subprocess.Popen(
            [sys.executable, "-m", "toolgatehouse.cli", "proxy", "--transport", "http"],
            env=ws.env(TGH_PROXY_PORT=str(proxy_port), TGH_TOOL_TIMEOUT_S="5.0"),
            cwd=str(REPO),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(1.5)
            http_out = asyncio.run(_drive_http(f"http://127.0.0.1:{proxy_port}/mcp", token))
            check(
                "tools/list über HTTP mit Bearer führt die gescopeten Werkzeuge (T37)",
                http_out.get("names") == ["srv-a__probe1", "srv-b__langsam", "srv-b__probe1"],
                str(http_out.get("names")),
            )
            check(
                "erlaubter Aufruf über HTTP erreicht den echten Werkzeugserver (T38)",
                http_out.get("result") == "A#h1#1" and http_out.get("error") is False,
                repr(http_out.get("result")),
            )
            status = raw_post_without_token(f"http://127.0.0.1:{proxy_port}/mcp")
            check(
                "ohne Token antwortet der HTTP-Proxy mit 401 (T40)",
                status == 401,
                f"Status {status}",
            )
        except BaseException as exc:  # noqa: BLE001 — die Prüfphase meldet jeden Fehler
            check("HTTP-Phase", False, f"{type(exc).__name__}: {exc}")
        finally:
            proc_http.send_signal(signal.SIGINT)
            try:
                proc_http.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc_http.kill()

        # --- Startfehler als echte Prozesse
        phase_start_failures(ws, upstream_port)
        _policy_start_failures(ws)
        phase_t48_changed_definition(ws)
        # --- Kette prüfen
        verified = ws.cli("audit", "verify", "--anchor")
        check(
            "audit verify --anchor besteht über alle Zeilen",
            verified.returncode == 0,
            verified.stdout.strip() or verified.stderr.strip(),
        )
    finally:
        stop_upstream(holder)

    if FAILURES:
        print()
        print(f"REALRUN BEFUND: {len(FAILURES)} Prüfungen fehlgeschlagen.")
        return 1
    print()
    print("REALRUN BEFUND: alle Prüfungen der echten Ausführung bestanden.")
    return 0


def phase_start_failures(ws: Workspace, upstream_port: int) -> None:
    """Exitcode 2 bei Startfehlern als echte Prozessform (T50, T70, T71, T75, T40).

    T6 und T66 (fehlerhafte Policy-Datei) laufen über `_policy_start_failures`,
    T48 über `phase_t48_changed_definition`.
    """

    def starts_refusal(label: str, expect_parts: tuple[str, ...], **overrides: str) -> None:
        env = ws.env(**overrides)
        args = ["--transport", overrides.pop("_transport", "http")]
        proc = subprocess.run(
            [sys.executable, "-m", "toolgatehouse.cli", "proxy", *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            cwd=str(REPO),
            check=False,
        )
        stderr = proc.stderr
        ok = proc.returncode == 2 and all(part in stderr for part in expect_parts)
        check(label, ok, f"Exit {proc.returncode}, Ausgabe: {stderr.strip().splitlines()[:1]}")

    starts_refusal(
        "Exitcode 2 ohne jedes Ankerziel (T50)",
        ("Ankerziel",),
        TGH_ANCHOR_PATH="",
        TGH_ANCHOR_URL="",
    )
    starts_refusal(
        "Exitcode 2 bei beiden Ankerzielen (T75)",
        ("beide",),
        TGH_ANCHOR_URL="https://127.0.0.1:9/anchor",
    )
    starts_refusal(
        "Exitcode 2 mit leerem TGH_APPROVAL_TOKEN (T70)",
        ("TGH_APPROVAL_TOKEN",),
        TGH_APPROVAL_TOKEN="",
    )
    starts_refusal(
        "Exitcode 2 mit http-Freigabeadresse ausserhalb Loopback (T71)",
        ("R61",),
        TGH_APPROVAL_URL="http://192.0.2.10:8600",
    )
    starts_refusal(
        "Exitcode 2 mit http-Ankeraddress ausserhalb Loopback (T71)",
        ("R61",),
        TGH_ANCHOR_PATH="",
        TGH_ANCHOR_URL="http://anchor.example.net/anchor",
    )
    starts_refusal(
        "Exitcode 2 im stdio-Betrieb mit unbekanntem Token (T40)",
        ("Sitzungstoken",),
        _transport="stdio",
        TGH_SESSION_TOKEN="weder-gekannnt-noch-gesetzt",
    )
    env_missing = ws.env()
    env_missing.pop("TGH_SESSION_TOKEN", None)
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "proxy", "--transport", "stdio"],
        env=env_missing,
        capture_output=True,
        text=True,
        timeout=90,
        cwd=str(REPO),
        check=False,
    )
    check(
        "Exitcode 2 im stdio-Betrieb ohne Token (T40)",
        proc.returncode == 2 and "Sitzungstoken" in proc.stderr,
        f"Exit {proc.returncode}",
    )


def _policy_start_failures(ws: Workspace) -> None:
    """T6 (fehlerhaftes YAML) und T66 (unbekannter Modus, Tag, approval, cost)."""

    valid_lines = (
        "mode: enforce\n"
        "tools:\n"
        "  - name: probe1\n"
        "    scope: srv-a:probe1\n"
        "    tags: [external]\n"
        "    approval: false\n"
        "    cost: 0\n"
        "    rules: {}\n"
        '    confirmed_sha256: ""\n'
        '    confirmed_by: ""\n'
        '    confirmed_at: ""\n'
    )

    def broken(label: str, text: str, expect_parts: tuple[str, ...]) -> None:
        policy_path = ws.root / "policies" / "srv-a.yaml"
        backup = policy_path.with_suffix(".bak") if policy_path.exists() else None
        if backup is not None and backup.exists():
            backup.unlink()
        policy_path.write_text(text, encoding="utf-8")
        try:
            proc = ws.cli("proxy", "--transport", "http", timeout=90)
        finally:
            import yaml

            # Die brauchbare Policy aus dem Entwurf wiederherstellen (der Entwurf
            # bleibt bis zum Ende vorhanden).
            draft = ws.root / "policies" / "srv-a.draft.yaml"
            doc = yaml.safe_load(draft.read_text(encoding="utf-8"))
            for entry in doc["tools"]:
                entry["tags"] = ["external"]
                entry["cost"] = 0
            policy_path.write_text(
                yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8"
            )
        ok = proc.returncode == 2 and all(part in proc.stderr for part in expect_parts)
        check(label, ok, f"Exit {proc.returncode}, Meldung: {proc.stderr.strip().splitlines()[:1]}")

    broken(
        "Exitcode 2 bei fehlerhaftem YAML mit Zeile (T6)",
        "mode: [unclosed\n  tools: hier kaputt\n",
        ("Zeile", "YAML"),
    )
    broken(
        "Exitcode 2 bei unbekanntem Modus mit Zeile (T66)",
        valid_lines.replace("mode: enforce", "mode: streh"),
        ("Zeile", "unbekannter Modus"),
    )
    broken(
        "Exitcode 2 bei Tag ausserhalb der Aufzählung mit Zeile (T66)",
        valid_lines.replace("tags: [external]", "tags: [geheim]"),
        ("Zeile", "tags"),
    )
    broken(
        "Exitcode 2 bei approval als Text mit Zeile (T66)",
        valid_lines.replace("approval: false", 'approval: "ja"'),
        ("Zeile", "approval"),
    )
    broken(
        "Exitcode 2 bei negativem cost mit Zeile (T66)",
        valid_lines.replace("cost: 0", "cost: -1"),
        ("Zeile", "cost"),
    )


def phase_t48_changed_definition(ws: Workspace) -> None:
    """Ein geänderter Werkzeugserver verweigert den Start mit Server und Werkzeug (T48)."""
    import yaml as yaml_mod

    changed_servers = ws.root / "servers.changed.yaml"
    changed_servers.write_text(
        yaml_mod.safe_dump(
            {
                "servers": [
                    {
                        "id": "srv-a",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": [
                            str(SERVER_SCRIPT),
                            "--serve-stdio",
                            "--suffix",
                            "A",
                            "--calls-file",
                            str(ws.calls),
                            "--desc-tag",
                            "Geaendert",
                        ],
                    }
                ]
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    env = ws.env(TGH_SERVERS_FILE=str(changed_servers))
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "proxy", "--transport", "http"],
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(REPO),
        check=False,
    )
    stderr_head = proc.stderr.strip().splitlines()[:1]
    check(
        "der echte Proxy-Start gegen den geänderten Server endet mit Exitcode 2 (T48)",
        proc.returncode == 2 and "probe1" in proc.stderr and "srv-a" in proc.stderr,
        f"Exit {proc.returncode}, Meldung: {stderr_head}",
    )


if __name__ == "__main__":
    raise SystemExit(run_verifier())

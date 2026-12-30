"""Spike SP3 (§14): Reicht die Regelgrammatik für ein echtes Werkzeug?

Ein echtes MCP-Werkzeug mit Pfadargument (`datei_lesen` liest wirklich eine
Datei), ein zweites mit Adressargument (`seite_holen` ruft wirklich auf),
eine `path_within`-Regel und eine `host_allow`-Regel von Hand angelegt; der
echte Proxy läuft als Unterprozess (stdio), ein echter MCP-Client ruft über
ihn an. Geprüft: Pfadtraversal und fremder Host werden abgewiesen und
erreichen das Werkzeug nie; zulässige Werte erreichen es (R7, R59).

Aufruf: `uv run python scripts/sp3_rule_probe.py`
Ende:   0, wenn alle Prüfungen PASS; jede Prüfung druckt eine PASS/FAIL-Zeile.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
SP3_SERVER = REPO / "scripts" / "sp3_example_server.py"

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    print(f"{mark} {label}" + (f" — {detail}" if detail else ""), flush=True)
    if not ok:
        FAILURES.append(label)
    return ok


def text_of(result: Any) -> str:
    teile = []
    for block in result.content:
        inhalt = getattr(block, "text", None)
        if isinstance(inhalt, str):
            teile.append(inhalt)
    return " ".join(teile)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(zeile) for zeile in path.read_text(encoding="utf-8").splitlines() if zeile.strip()]


async def laufe_probe(basis: Path) -> bool:
    import yaml
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    ws = basis
    policies = ws / "policies"
    policies.mkdir(parents=True, exist_ok=True)
    arbeitsplatz = ws / "arbeitsplatz"
    arbeitsplatz.mkdir(parents=True, exist_ok=True)
    (arbeitsplatz / "ziel.txt").write_text("erlaubter Inhalt der Zieldatei", encoding="utf-8")
    (ws / "geheimnisse.txt").write_text("GEHEIMER INHALT", encoding="utf-8")

    calls = ws / "calls.jsonl"
    umgebung = {
        **os.environ,
        "TGH_DB_PATH": str(ws / "toolgatehouse.db"),
        "TGH_POLICY_DIR": str(policies),
        "TGH_MANIFEST_PATH": str(ws / "manifest.json"),
        "TGH_SERVERS_FILE": str(ws / "servers.yaml"),
        "TGH_AUDIT_PATH": str(ws / "audit.jsonl"),
        "TGH_ANCHOR_PATH": str(ws / "anchor.jsonl"),
        "TGH_ANCHOR_URL": "",
        "TGH_APPROVAL_TOKEN": "gateway-token",
        "TGH_APPROVAL_URL": "http://127.0.0.1:8600",
        "PYTHONPATH": str(REPO / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }

    # 1) Handgeschriebene Regeln: die Serverliste trägt den echten stdio-Server.
    (ws / "servers.yaml").write_text(
        yaml.safe_dump(
            {
                "servers": [
                    {
                        "id": "sp3srv",
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": [str(SP3_SERVER), "--serve-stdio", "--calls-file", str(calls)],
                    }
                ]
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    # 2) Manifest über echte Erkennung als eigener Prozess (die Werkzeuge sind echt).
    def cli(*args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "toolgatehouse.cli", *args],
            env=umgebung,
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=timeout,
            check=False,
        )

    erkannt = cli("discover", timeout=180)
    if not check(
        "discover über die echte Kommandozeile",
        erkannt.returncode == 0 and "sp3srv = 2" in erkannt.stdout,
        (erkannt.stdout + erkannt.stderr).strip()[:160],
    ):
        return False

    # 3) Regeln von Hand anlegen: path_within auf die Basis, host_allow auf
    # einen genannten Host; Bestätigung über die echte CLI.
    schema_pfad = {"type": "object", "properties": {"path": {"type": "string", "title": "Path", "description": "Absoluter Pfad", "annotation": ""}}, "required": ["path"]}
    del schema_pfad
    policy = {
        "mode": "enforce",
        "tools": [
            {
                "name": "datei_lesen",
                "scope": "sp3srv:datei_lesen",
                "tags": [],
                "approval": False,
                "cost": 0,
                "rules": {"path": {"kind": "path_within", "value": str(arbeitsplatz)}},
            },
            {
                "name": "seite_holen",
                "scope": "sp3srv:seite_holen",
                "tags": ["external"],
                "approval": False,
                "cost": 0,
                "rules": {"url": {"kind": "host_allow", "value": ["beispiel.invalid"]}},
            },
        ],
    }
    (policies / "sp3srv.yaml").write_text(
        yaml.safe_dump(policy, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )

    def cli(*args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "toolgatehouse.cli", *args],
            env=umgebung,
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=timeout,
            check=False,
        )

    for werkzeug in ("datei_lesen", "seite_holen"):
        lauf = cli("policy", "confirm", "sp3srv", werkzeug)
        if not check(
            f"policy confirm {werkzeug} über die echte Kommandozeile",
            lauf.returncode == 0,
            lauf.stderr.strip(),
        ):
            return False
    sitzung = cli(
        "session", "add", "--subject", "sp3", "--scopes", "sp3srv:datei_lesen",
        "--scopes", "sp3srv:seite_holen", "--max-calls", "20", "--spend-limit", "10",
    )
    if not check(
        "Sitzung mit beiden Scopes", sitzung.returncode == 0, sitzung.stderr.strip()
    ):
        return False
    token = sitzung.stdout.strip().splitlines()[-1]

    # 4) Der echte Proxy als Unterprozess (stdio) mit dem Sitzungstoken.
    proxy_command = [sys.executable, "-m", "toolgatehouse.cli", "proxy", "--transport", "stdio"]
    parameter = StdioServerParameters(
        command=proxy_command[0],
        args=proxy_command[1:],
        env={**umgebung, "TGH_SESSION_TOKEN": token},
    )
    async with (
        stdio_client(parameter) as (read, write),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        ziel_aufruf = await session.call_tool(
            "sp3srv__datei_lesen", {"path": str(arbeitsplatz / "ziel.txt")}
        )
        check(
            "zulässiger Pfad liest die echte Datei",
            not ziel_aufruf.is_error and "erlaubter Inhalt" in text_of(ziel_aufruf),
            text_of(ziel_aufruf)[:80],
        )
        quer = await session.call_tool(
            "sp3srv__datei_lesen", {"path": str(arbeitsplatz / ".." / "geheimnisse.txt")}
        )
        quell = text_of(quer)
        check(
            "Pfadtraversal wird mit bad_arguments abgewiesen",
            quer.is_error and quell.startswith("bad_arguments:"),
            quell[:120],
        )
        check(
            "Traversal erreicht das Werkzeug nie und liest kein Geheimnis",
            "GEHEIMER INHALT" not in quell
            and not any(
                eintrag["tool"] == "datei_lesen" and "geheimnisse" in str(eintrag["args"])
                for eintrag in read_jsonl(calls)
            ),
        )
        fremd = await session.call_tool(
            "sp3srv__seite_holen", {"url": "https://angreifer.example/holen"}
        )
        fremd_text = text_of(fremd)
        check(
            "fremder Host wird mit bad_arguments abgewiesen",
            fremd.is_error and fremd_text.startswith("bad_arguments:"),
            fremd_text[:120],
        )
        http = await session.call_tool(
            "sp3srv__seite_holen", {"url": "http://beispiel.invalid/holen"}
        )
        check(
            "http statt https wird abgewiesen",
            http.is_error and text_of(http).startswith("bad_arguments:"),
            text_of(http)[:120],
        )
        unter = await session.call_tool(
            "sp3srv__seite_holen", {"url": "https://sub.beispiel.invalid/holen"}
        )
        check(
            "Unterdomäne wird abgewiesen",
            unter.is_error and text_of(unter).startswith("bad_arguments:"),
            text_of(unter)[:120],
        )
        erlaubt = await session.call_tool(
            "sp3srv__seite_holen", {"url": "https://beispiel.invalid/holen"}
        )
        rufe = [eintrag for eintrag in read_jsonl(calls) if eintrag["tool"] == "seite_holen"]
        check(
            "genannter Host erreicht das Werkzeug",
            not erlaubt.is_error and any(
                "beispiel.invalid" in str(ruf["args"]) for ruf in rufe
            ),
            text_of(erlaubt)[:120],
        )
    # 5) Die Kette des echten Proxys trägt den Anker; die Prüfung besteht.
    pruef = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "toolgatehouse.cli", "audit", "verify", "--anchor"],
        env=umgebung,
        capture_output=True,
        text=True,
        cwd=str(REPO),
        timeout=60,
        check=False,
    )
    check(
        "audit verify --anchor besteht über die echte Kette",
        pruef.returncode == 0,
        (pruef.stdout or pruef.stderr).strip()[:120],
    )
    return True


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tgh-sp3-") as weg:
        asyncio.run(laufe_probe(Path(weg)))
    if FAILURES:
        print(f"SP3 FEHLGESCHLAGEN: {len(FAILURES)} Prüfung(en).", flush=True)
        return 1
    print("SP3 bestanden: die Regelgrammatik trägt das echte Werkzeug (R7, R59).", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Echte Ausführung für ST1 (Gauntlet-Schicht nach references/gauntlet.md §4).

Fährt die verbindlichen CLI-Kommandos (R56) gegen ein Szenario in einem eigenen
Verzeichnis: session add, policy confirm, policy status, ein realer Kern-Aufruf
über die Bibliothek mit echtem Protokoll und echtem Anker, session revoke und
audit verify. Ein `PASS` je Prüfung; Exitcode ungleich 0 bei jedem Fehlschlag.

Aufruf: `uv run python scripts/verify_st1_realrun.py`
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "src"
UV = "/home/speedy/.local/bin/uv"

SERVER = "srv1"
TOOL = "lese_datei"
SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string"}},
    "required": ["path"],
}

checks: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    checks.append((name, bool(condition), detail))


def cli(args: list[str], env: dict, expect: int = 0) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", *args],
        env=env, capture_output=True, text=True, timeout=120,
        cwd=str(REPO), check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="tgh-realrun-"))
    env = {
        **os.environ,
        "TGH_DB_PATH": str(root / "toolgatehouse.db"),
        "TGH_POLICY_DIR": str(root / "policies"),
        "TGH_MANIFEST_PATH": str(root / "manifest.json"),
        "TGH_SERVERS_FILE": str(root / "servers.yaml"),
        "TGH_AUDIT_PATH": str(root / "audit.jsonl"),
        "TGH_ANCHOR_PATH": str(root / "anchor.jsonl"),
        "TGH_ANCHOR_URL": "",
        "TGH_APPROVAL_URL": "http://127.0.0.1:8600",
        "TGH_APPROVAL_TOKEN": "gateway-token-des-betriebs",
        "TGH_SESSION_TOKEN": "",
        "PYTHONPATH": str(SRC),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    try:
        (root / "policies").mkdir()
        manifest = {
            "servers": [
                {
                    "id": SERVER,
                    "fetched_at": "2026-12-29T12:00:00Z",
                    "tools": [
                        {
                            "name": TOOL,
                            "description": "liest eine Datei im Verzeichnis",
                            "input_schema": SCHEMA,
                            "annotations": {},
                            "definition_sha256": hashlib.sha256(
                                json.dumps(
                                    {
                                        "server": SERVER,
                                        "name": TOOL,
                                        "description": "liest eine Datei im Verzeichnis",
                                        "input_schema": SCHEMA,
                                        "annotations": {},
                                    },
                                    sort_keys=True,
                                    separators=(",", ":"),
                                    ensure_ascii=False,
                                ).encode("utf-8")
                            ).hexdigest(),
                        }
                    ],
                }
            ]
        }
        (root / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )

        # 1. session add: Exitcode 0, Token wird einmal ausgegeben, DB trägt nur den Hash.
        code, out, err = cli(
            ["session", "add", "--subject", "dienst", "--scopes", f"{SERVER}:{TOOL}",
             "--max-calls", "10", "--spend-limit", "5"], env
        )
        token = out.strip().splitlines()[-1] if out else ""
        raw_db = (root / "toolgatehouse.db").read_bytes()
        check(
            "session add: exitcode 0",
            code == 0,
            err.strip(),
        )
        check(
            "session add: Token als Hex, nie in der Datenbank",
            len(token) == 64
            and token.encode("utf-8") not in raw_db
            and hashlib.sha256(token.encode("utf-8")).hexdigest().encode("utf-8") in raw_db,
        )

        # 2. policy confirm + status über die echten Dateien.
        policy_file = root / "policies" / f"{SERVER}.yaml"
        policy_file.write_text(
            "mode: enforce\n"
            "tools:\n"
            f"  - name: {TOOL}\n"
            f"    scope: {SERVER}:{TOOL}\n"
            "    tags: [external]\n"
            "    approval: false\n"
            "    cost: 1\n"
            "    rules:\n"
            "      path:\n"
            "        kind: path_within\n"
            "        value: /data/lese\n"
            "    confirmed_sha256: \"\"\n"
            "    confirmed_by: \"\"\n"
            "    confirmed_at: \"\"\n",
            encoding="utf-8",
        )
        code, out, err = cli(["policy", "confirm", SERVER, TOOL], env)
        check("policy confirm: exitcode 0", code == 0, err.strip())
        code, out, err = cli(["policy", "status", SERVER], env)
        check("policy status: meldet bestaetigt", code == 0 and "bestaetigt" in out, out.strip())

        # 3. Realer Kern-Aufruf: Bibliothek mit echtem Protokoll, echtem Anker,
        #    echtem Speicher und echten Argumenten.
        sys.path.insert(0, str(SRC))
        for key, value in env.items():
            if key.startswith("TGH_"):
                os.environ[key] = value
        from toolgatehouse import audit, config, core, policy, store  # noqa: E402

        cfg = config.from_env()
        manifest_obj = core.Manifest.from_file(cfg.manifest_path)
        policies = policy.load_policies(cfg.policy_dir, [SERVER])
        sessions = store.Store(cfg.db_path)
        token_sha = hashlib.sha256(token.encode("utf-8")).hexdigest()
        record = sessions.get_session_by_token_sha(token_sha)
        check("Sitzungsaufloesung: Token-hash findet die Sitzung", record is not None)
        assert record is not None
        auditor = audit.AuditChain(cfg.audit_path, anchor_path=cfg.anchor_path)
        executor_calls: list[tuple] = []
        gateway = core.Gateway(
            config=cfg,
            manifest=manifest_obj,
            policies=policies,
            auditor=auditor,
            approvals=_NoApprovals(),
            sessions=sessions,
            executor=lambda server, tool, args: (executor_calls.append((server, tool, args)) or {"ok": True}),
        )
        first = gateway.call(record, SERVER, TOOL, {"path": "/data/lese/quelle.txt"})
        check("erster Aufruf: erlaubt", first.ok is True, first.text)
        second = gateway.call(record, SERVER, TOOL, {"path": "../geheim.txt"})
        check("Pfad-Traversal: abgewiesen mit bad_arguments", second.code == "bad_arguments")
        check("Traversal-Dialer lief nie", len(executor_calls) == 1)
        code, out, err = cli(["audit", "verify", "--anchor"], env)
        check("audit verify --anchor: besteht", code == 0, err.strip())

        # 4. session revoke: die Sitzung endet; jeder weitere Aufruf ist abgelaufen.
        code, out, err = cli(["session", "revoke", record.id], env)
        check("session revoke: exitcode 0", code == 0, err.strip())
        after = sessions.get_session(record.id)
        assert after is not None
        result = gateway.call(after, SERVER, TOOL, {"path": "/data/lese/quelle.txt"})
        check("nach revoke: session_expired", result.code == "session_expired")
        code, out, err = cli(["audit", "verify", "--anchor"], env)
        check("audit verify --anchor nach dem Widerruf: besteht", code == 0, err.strip())
        code, out, err = cli(["audit", "verify"], env)
        check("audit verify ohne Anker: besteht", code == 0, err.strip())
    finally:
        shutil.rmtree(root, ignore_errors=True)

    failures = [name for name, ok, _detail in checks if not ok]
    for name, ok, detail in checks:
        if not ok:
            print(f"FAIL  {name}: {detail}")
        else:
            print(f"PASS  {name}")
    print(f"{len(checks) - len(failures)}/{len(checks)} Pruefungen PASS")
    return 0 if not failures else 1


class _NoApprovals:
    """Kein Aufruf braucht eine Freigabe; jedes Anfragen wäre ein Fehler."""

    def create_or_get(self, **_kwargs):  # pragma: no cover
        raise AssertionError("Die Bestätigung verlangt keine Freigabe.")

    def consume(self, _request_id: str) -> str:  # pragma: no cover
        raise AssertionError("Die Bestätigung verlangt keine Freigabe.")


if __name__ == "__main__":
    sys.exit(main())
    del secrets, time  # noqa: F821 (bewusst ungenutzt: Token entsteht in der CLI)

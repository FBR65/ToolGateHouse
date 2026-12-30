"""Echte Ausführung für ST2: der Freigabedienst läuft als eigener uvicorn-Prozess.

Der Verifizierer startet `toolgatehouse approval` wirklich, spricht ihn über
httpx/TCP auf Loopback an und spielt Login, Freigabe, Ablehnung, Verbrauch,
drop und Maskierung einmal durch — mit Ausfahrt je Prüfung und Exitcode
ungleich 0, wenn eine Prüfung fällt. Wegwerfdateien liegen im Scratch-Verzeichnis.

Aufruf: `uv run python scripts/verify_st2_realrun.py`
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from tempfile import mkdtemp
from urllib.parse import urlencode

import httpx

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"
GATEWAY_TOKEN_PREFIX = "gateway-"
CHECKS: list[tuple[str, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    CHECKS.append((name, mark))
    suffix = f" — {detail}" if detail else ""
    print(f"{mark} {name}{suffix}")
    return ok


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def ref_digest(subject: str, server: str, tool: str, args: dict) -> str:
    """Digest nach R30, unabhängig vom Code gebaut."""
    payload = {"subject": subject, "server": server, "tool": tool, "args": args}
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def run_cli(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [UV, "run", "python", "-c",
         "import sys; from toolgatehouse.cli import main; sys.exit(main())", *args],
        env=env, capture_output=True, text=True, cwd=str(REPO), check=False,
    )


def main() -> int:
    directory = Path(mkdtemp(prefix="tgh-realrun-"))
    port = free_port()
    env = {
        **os.environ,
        "TGH_DB_PATH": str(directory / "toolgatehouse.db"),
        "TGH_APPROVAL_TOKENS_FILE": str(directory / "approval-tokens.yaml"),
        "TGH_APPROVAL_HOST": "127.0.0.1",
        "TGH_APPROVAL_PORT": str(port),
        "PYTHONPATH": str(REPO / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    base = f"http://127.0.0.1:{port}"
    token_file = directory / "approval-tokens.yaml"
    all_ok = True
    process: subprocess.Popen[str] | None = None
    try:
        # 1) Tokens über die echte CLI anlegen (R35).
        approve = run_cli(env, "token", "add", "--subject", "frank", "--role", "approve")
        all_ok &= check(
            "token add (CLI) gibt ein Hex-Token aus",
            approve.returncode == 0 and len(approve.stdout.splitlines()[-1]) == 64,
        )
        approve_token = approve.stdout.splitlines()[-1]
        gateway = run_cli(env, "token", "add", "--subject", "bot", "--role", "gateway")
        gateway_token = gateway.stdout.splitlines()[-1]
        mode = oct(os.stat(token_file).st_mode & 0o777)
        text = token_file.read_text(encoding="utf-8")
        all_ok &= check(
            "Token-Datei hat Rechte 600 und nur Hashes",
            mode == "0o600" and gateway_token not in text
            and hashlib.sha256(approve_token.encode()).hexdigest() in text,
        )
        read = run_cli(env, "token", "add", "--subject", "rev", "--role", "read")
        read_token = read.stdout.splitlines()[-1]

        # 2) Den Dienst wirklich starten (R27, R56).
        process = subprocess.Popen(
            [UV, "run", "python", "-c",
             "import sys; from toolgatehouse.cli import main; sys.exit(main())", "approval"],
            env=env, cwd=str(REPO),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = False
        for _ in range(100):
            try:
                with httpx.Client(timeout=0.5) as probe:
                    response = probe.get(f"{base}/healthz")
                if response.status_code == 200 and response.json() == {"ok": True}:
                    ready = True
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        all_ok &= check("healthz über echten Server", ready)

        with httpx.Client(timeout=5.0) as client:
            # 3) Seite ohne Cookie rendert das Anmeldeformular mit 200 (R40).
            page = client.get(f"{base}/")
            all_ok &= check(
                "Anmeldeformular ohne Cookie (200, CSP)",
                page.status_code == 200
                and 'action="/login"' in page.text
                and page.headers.get("Content-Security-Policy", "")
                == "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
                and page.headers.get("X-Frame-Options") == "DENY",
            )
            # 4) Login: falsch 401, falsche Rolle 403, richtig 303 mit Cookie (R40).
            wrong = client.post(f"{base}/login", content=urlencode({"token": read_token}),
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
            all_ok &= check("Login mit Token der Rolle read endet 403", wrong.status_code == 403)
            unknown = client.post(f"{base}/login", content=urlencode({"token": "bogus"}),
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
            all_ok &= check("Login mit unbekanntem Token endet 401", unknown.status_code == 401)
            login = client.post(f"{base}/login", content=urlencode({"token": approve_token}),
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
            cookie_value = hashlib.sha256(approve_token.encode()).hexdigest()
            set_cookie = login.headers.get("set-cookie", "")
            all_ok &= check(
                "Login der Rolle approve: 303, Cookie = sha256, HttpOnly, SameSite=Strict",
                login.status_code == 303
                and f"tgh_approve={cookie_value}" in set_cookie
                and "HttpOnly" in set_cookie
                and "SameSite=Strict" in set_cookie,
                set_cookie,
            )
            list_page = client.get(f"{base}/")
            all_ok &= check(
                "Seite nach Anmeldung ohne offene Anfragen (200)",
                list_page.status_code == 200
                and "Es liegen keine offenen Anfragen vor" in list_page.text,
            )
            # 5) Anfrage über den Gateway-Token anlegen (R29); Prüfung des Digests (T26).
            headers = {"Authorization": f"Bearer {gateway_token}"}
            created = client.post(
                f"{base}/v1/requests",
                json={
                    "subject": "bot",
                    "server": "srv1",
                    "tool": "tool_markdown",
                    "args": {"pfad": "<img src=x onerror=alert(1)>"},
                    "request_reason": "Server srv1, Werkzeug tool_markdown, Scope der Sitzung",
                },
                headers=headers,
            )
            body = created.json()
            all_ok &= check(
                "Anlegen liefert id und den Digest nach R30",
                created.status_code == 200
                and created.json()["digest"] == ref_digest("bot", "srv1", "tool_markdown",
                                                           {"pfad": "<img src=x onerror=alert(1)>"}),
                created.text,
            )
            second = client.post(
                f"{base}/v1/requests",
                json={
                    "subject": "bot", "server": "srv1", "tool": "tool_zweit",
                    "args": {"x": 1}, "request_reason": "Server srv1, Werkzeug tool_zweit",
                },
                headers=headers,
            )
            request_id = body["id"]
            other_id = second.json()["id"]
            # 6) Die Seite zeigt die offene Anfrage mit maskiertem Markup (R41, T45).
            listed = client.get(f"{base}/")
            all_ok &= check(
                "Seite listet die offene Anfrage; Markup bleibt Text",
                request_id in listed.text
                and "&lt;img src=x onerror=alert(1)&gt;" in listed.text
                and "<img" not in listed.text,
            )
            # 7) Ablehnen im Formular ohne Grund → 422; mit Grund → 303 (R41, T35).
            deny_blank = client.post(f"{base}/ui/requests/{request_id}/deny",
                                     content=urlencode({"reason": ""}),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
            deny = client.post(f"{base}/ui/requests/{request_id}/deny",
                               content=urlencode({"reason": "Vertraue dem Ziel nicht."}),
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
            consume_denied = client.post(
                f"{base}/v1/requests/{request_id}/consume", headers=headers)
            all_ok &= check(
                "Ablehnen ohne Grund 422, mit Grund 303, danach 409 denied",
                deny_blank.status_code == 422
                and deny.status_code == 303
                and consume_denied.status_code == 409
                and consume_denied.json() == {"state": "denied"},
            )
            # 8) Freigeben im Formular und genau ein Verbrauch (R31/T27, R32, R40).
            approve_ui = client.post(f"{base}/ui/requests/{other_id}/approve")
            consume = client.post(f"{base}/v1/requests/{other_id}/consume", headers=headers)
            consume_again = client.post(
                f"{base}/v1/requests/{other_id}/consume", headers=headers)
            all_ok &= check(
                "Formularfreigabe 303 und genau ein Verbrauch; Zweiter 409",
                approve_ui.status_code == 303
                and consume.status_code == 200
                and consume.json() == {"state": "consumed"}
                and consume_again.status_code == 409
                and consume_again.json() == {"state": "consumed"},
            )
            # 9) approval drop über die CLI; danach neue Anfrage (R62, T43).
            drop = run_cli(env, "approval", "drop", request_id)
            after = client.get(f"{base}/v1/requests/{request_id}",
                               headers={"Authorization": f"Bearer {read_token}"})
            third = client.post(
                f"{base}/v1/requests",
                json={"subject": "bot", "server": "srv1", "tool": "tool_markdown",
                      "args": {}, "request_reason": "Server srv1, Werkzeug tool_markdown"},
                headers=headers,
            )
            all_ok &= check(
                "drop setzt auf expired; neue Anfrage entsteht",
                drop.returncode == 0
                and after.json()["state"] == "expired"
                and third.json()["id"] not in (request_id, other_id),
            )
        process = None
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        import shutil

        shutil.rmtree(directory, ignore_errors=True)
        gone = not directory.exists()
        all_ok &= check("Wegwerfartefakte entfernt", gone)

    print(f"{sum(mark == 'PASS' for _, mark in CHECKS)}/{len(CHECKS)} Prüfungen PASS")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())

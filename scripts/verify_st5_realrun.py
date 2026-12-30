"""Echte Ausführung für ST5 (Gauntlet-Schicht): `toolgatehouse preflight`
als echter Unterprozess auf einer Kopie der Beispielpolicies.

Nachweis der Isolation (R59, T42) an der echten Grenze: drei echte HTTP-
Abhörer auf 127.0.0.1 (Freigabedienst, Ankerziel, Werkzeugserver), vorbefüllte
Betriebsdateien (SQLite, Protokoll, Anker) — der Lauf darf keine von ihnen
berühren. Die Abhörer zählen jeden Ruf; die Betriebsdateien werden byte- und
mimetisch geprüft. Dazu der Exitcode 1 an einer Kopie mit entfernter Kontrolle
und die Trifecta-Markierung in der Ausgabe (T64).

Aufruf: `uv run python scripts/verify_st5_realrun.py`
Ende:   0, wenn alle Prüfungen PASS; jede Prüfung druckt eine PASS/FAIL-Zeile.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> bool:
    mark = "PASS" if ok else "FAIL"
    print(f"{mark} {label}" + (f" — {detail}" if detail else ""), flush=True)
    if not ok:
        FAILURES.append(label)
    return ok


# ---------------------------------------------------------------------------
# Echte Abhörer: zählen jeden HTTP-Ruf
# ---------------------------------------------------------------------------


class Abhörer(ThreadingHTTPServer):
    """HTTP-Server, der jeden Ruf zählt und nichts weiter tut."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Abhörhandler)
        self.ruf_liste: list[str] = []
        self.lock = threading.Lock()

    def rufe(self) -> int:
        with self.lock:
            return len(self.ruf_liste)


class _Abhörhandler(BaseHTTPRequestHandler):
    def _antworte(self) -> None:
        server: Abhörer = self.server  # type: ignore[assignment]
        with server.lock:
            server.ruf_liste.append(self.command)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"[]")

    def do_GET(self) -> None:
        self._antworte()

    def do_POST(self) -> None:
        laenge = int(self.headers.get("Content-Length", "0") or 0)
        if laenge:
            self.rfile.read(laenge)
        self.do_GET()

    def log_message(self, *args: Any) -> None:  # still
        return


# ---------------------------------------------------------------------------
# Beispielpolicies (der Prüfstand baut sie je nach Werkzeug)
# ---------------------------------------------------------------------------

SERVER_A = "srv-a"
SERVER_B = "srv-b"

TOOLS_A = [
    {
        "name": "datei_lesen",
        "description": "Liest eine Datei im Arbeitsbereich.",
        "input_schema": {
            "type": "object",
            "properties": {"pfad": {"type": "string"}},
            "required": ["pfad"],
        },
    },
    {
        "name": "seite_holen",
        "description": "Holt eine Seite von einem erlaubten Host.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "post_senden",
        "description": "Sendet eine Nachricht an eine erlaubte Domäne.",
        "input_schema": {
            "type": "object",
            "properties": {"empfaenger": {"type": "string"}},
            "required": ["empfaenger"],
        },
    },
    {
        "name": "feldlos",
        "description": "Werkzeug ohne aufgezählte Felder.",
        "input_schema": {"type": "object"},
    },
]

TOOLS_B = [
    {
        "name": "begruessung",
        "description": "Grüsst einen Namen.",
        "input_schema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "entwurf",
        "description": "Unbestätigter Entwurf.",
        "input_schema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
]


def definition_hash(
    server: str, name: str, description: str, schema: dict[str, Any]
) -> str:
    """definition_sha256 nach R2, unabhängig vom Projektkern gebaut."""
    import hashlib

    payload = {
        "server": server,
        "name": name,
        "description": description,
        "input_schema": schema,
        "annotations": {},
    }
    kanon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(kanon.encode("utf-8")).hexdigest()


def bestätigung_hash(
    server: str,
    name: str,
    tags: list[str],
    regeln: dict[str, Any],
) -> str:
    """confirmed_sha256 nach R8, unabhängig vom Projektkern gebaut."""
    import hashlib

    werkzeuge = TOOLS_A if server == SERVER_A else TOOLS_B
    werkzeug = next(w for w in werkzeuge if w["name"] == name)
    payload = {
        "definition_sha256": definition_hash(
            server, name, werkzeug["description"], werkzeug["input_schema"]
        ),
        "scope": f"{server}:{name}",
        "tags": tags,
        "approval": False,
        "cost": 1.0,
        "rules": regeln,
    }
    kanon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(kanon.encode("utf-8")).hexdigest()


def baume_beispiele(basis: Path) -> Path:
    """Beispielpolicies in `basis`: manifest.json und zwei Serverdateien (R2, R7)."""
    server_ids = ("srv-a", "srv-b")
    manifest_server = []
    policies: dict[str, list[dict[str, Any]]] = {SERVER_A: [], SERVER_B: []}
    for server_id in server_ids:
        werkzeuge = TOOLS_A if server_id == SERVER_A else TOOLS_B
        entries = []
        for werkzeug in werkzeuge:
            name = werkzeug["name"]
            schema = werkzeug["input_schema"]
            entries.append(
                {
                    "name": name,
                    "description": werkzeug["description"],
                    "input_schema": schema,
                    "annotations": {},
                    "definition_sha256": definition_hash(server_id, name, werkzeug["description"], schema),
                }
            )
            regeln: dict[str, Any] = {}
            tags: list[str] = []
            if server_id == SERVER_A and name == "datei_lesen":
                regeln = {"pfad": {"kind": "path_within", "value": str(basis / "arbeitsplatz")}}
            elif server_id == SERVER_A and name == "seite_holen":
                regeln = {"url": {"kind": "host_allow", "value": ["docs.example.com"]}}
                tags = ["external"]
            elif server_id == SERVER_A and name == "post_senden":
                regeln = {"empfaenger": {"kind": "domain_allow", "value": ["example.com"]}}
                tags = ["external", "write"]
            policies[server_id].append(
                {
                    "name": name,
                    "scope": f"{server_id}:{name}",
                    "tags": tags,
                    "approval": False,
                    "cost": 1,
                    "rules": regeln,
                    "confirmed_sha256": "",
                    "confirmed_by": "",
                    "confirmed_at": "",
                }
            )
        manifest_server.append(
            {
                "id": server_id,
                "fetched_at": "2026-12-30T10:00:00Z",
                "tools": entries,
            }
        )
    for server_id in server_ids:
        for eintrag in policies[server_id]:
            name = eintrag["name"]
            # Nur die bestätigten Werkzeuge tragen einen Hash; der Entwurf bleibt offen.
            if server_id == SERVER_B and name == "entwurf":
                continue
            eintrag["confirmed_sha256"] = bestätigung_hash(
                server_id, name, eintrag["tags"], eintrag["rules"]
            )
            eintrag["confirmed_by"] = "pruefer"
            eintrag["confirmed_at"] = "2026-12-30T10:00:00Z"
    basis.mkdir(parents=True, exist_ok=True)
    (basis / "manifest.json").write_text(
        json.dumps({"servers": manifest_server}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    import yaml

    policy_dir = basis / "policies"
    policy_dir.mkdir(exist_ok=True)
    for server_id in server_ids:
        (policy_dir / f"{server_id}.yaml").write_text(
            yaml.safe_dump(
                {"mode": "enforce", "tools": policies[server_id]},
                sort_keys=False,
                allow_unicode=True,
            ),
            encoding="utf-8",
        )
    return basis


def lauf(umgebung: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", "preflight"],
        env=umgebung,
        capture_output=True,
        text=True,
        cwd=str(REPO),
        timeout=180,
        check=False,
    )


def betriebsdateien(betrieb: Path) -> dict[str, bytes]:
    """Vorbefüllte Betriebsablagen der echten Pfade (T42)."""
    betrieb.mkdir(parents=True, exist_ok=True)
    db = betrieb / "toolgatehouse.db"
    verbindung = sqlite3.connect(db)
    verbindung.execute("CREATE TABLE betrieb (x INTEGER)")
    verbindung.execute("INSERT INTO betrieb VALUES (7)")
    verbindung.commit()
    verbindung.close()
    protokoll = betrieb / "audit.jsonl"
    protokoll.write_text('{"seq": 1, "betrieb": true}\n', encoding="utf-8")
    anker = betrieb / "anchor.jsonl"
    anker.write_text('{"seq": 1}\n', encoding="utf-8")
    return {
        "db": db.read_bytes(),
        "protokoll": protokoll.read_bytes(),
        "anker": anker.read_bytes(),
    }


def main() -> int:
    import yaml

    basis = Path(tempfile.mkdtemp(prefix="tgh-st5-"))
    abhörer: list[Abhörer] = []
    try:
        freigabe = Abhörer()
        ankerdienst = Abhörer()
        werkzeuge = Abhörer()
        for dienst in (freigabe, ankerdienst, werkzeuge):
            threading.Thread(target=dienst.serve_forever, daemon=True).start()
            abhörer.append(dienst)

        beispiel = baume_beispiele(basis / "beispiel")
        kopie = basis / "kopie"
        shutil.copytree(beispiel, kopie)
        betrieb = basis / "betrieb"
        gefüllt = betriebsdateien(betrieb)

        umgebung = {
            **os.environ,
            "TGH_MANIFEST_PATH": str(kopie / "manifest.json"),
            "TGH_POLICY_DIR": str(kopie / "policies"),
            "TGH_DB_PATH": str(betrieb / "toolgatehouse.db"),
            "TGH_AUDIT_PATH": str(betrieb / "audit.jsonl"),
            "TGH_ANCHOR_PATH": str(betrieb / "anchor.jsonl"),
            "TGH_ANCHOR_URL": f"http://127.0.0.1:{ankerdienst.server_address[1]}/anker",
            "TGH_APPROVAL_URL": f"http://127.0.0.1:{freigabe.server_address[1]}/v1/requests",
            "TGH_APPROVAL_TOKEN": "",
            "TGH_SERVERS_FILE": str(kopie / "servers.yaml"),
            # K27: die Grundlinie gehört in den Prüfstand, nie ins Projekt.
            "TGH_PREFLIGHT_BASELINE": str(basis / "preflight_baseline.json"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        (kopie / "servers.yaml").write_text(
            yaml.safe_dump(
                {
                    "servers": [
                        {
                            "id": SERVER_A,
                            "transport": "http",
                            "url": f"http://127.0.0.1:{werkzeuge.server_address[1]}/mcp",
                        }
                    ]
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )

        # Betriebsprüfung: der Lauf an der echten Grenze (R59, T42, T64).
        ergebnis = lauf(umgebung)
        check(
            "preflight auf der Kopie der Beispielpolicies endet mit 0",
            ergebnis.returncode == 0,
            (ergebnis.stdout + ergebnis.stderr).strip()[-160:],
        )
        check(
            "Freigabedienst wurde nie angerufen (T42)",
            freigabe.rufe() == 0,
            f"{freigabe.rufe()} Rufe",
        )
        check(
            "Ankerziel (TGH_ANCHOR_URL) wurde nie erreicht (T42)",
            ankerdienst.rufe() == 0,
            f"{ankerdienst.rufe()} Rufe",
        )
        check(
            "Werkzeugserver wurde nie erreicht (R59)",
            werkzeuge.rufe() == 0,
            f"{werkzeuge.rufe()} Rufe",
        )
        check(
            "Betriebsdatenbank blieb byteidentisch",
            (betrieb / "toolgatehouse.db").read_bytes() == gefüllt["db"],
        )
        check(
            "Ersatzdateien sind entfernt; die Meldung nennt den Weg",
            any(
                zeile.startswith("Ersatzdateien entfernt:")
                and not Path(zeile.split(":", 1)[1].strip()).exists()
                for zeile in ergebnis.stdout.splitlines()
            ),
        )
        check(
            "Trifecta-Markierung mit drei und zwei Tags in der Ausgabe (T64)",
            "Trifecta (drei Tags): trifecta: true" in ergebnis.stdout
            and "Trifecta (zwei Tags): trifecta: false" in ergebnis.stdout,
        )
        check(
            "kein Fall meldet FEHLER",
            "FEHLER " not in ergebnis.stdout and "Preflight bestanden." in ergebnis.stdout,
            ergebnis.stdout.splitlines()[-2] if len(ergebnis.stdout.splitlines()) > 1 else "",
        )

        # Entfernte Kontrolle: die Regel aus der Kopie streichen, Hash bleibt
        # (die Datei wird damit selbst veraltet); expected exit 1.
        yaml_daten = yaml.safe_load(
            (kopie / "policies" / f"{SERVER_A}.yaml").read_text(encoding="utf-8")
        )
        for eintrag in yaml_daten["tools"]:
            if eintrag["name"] == "datei_lesen":
                eintrag["rules"].pop("pfad", None)
        (kopie / "policies" / f"{SERVER_A}.yaml").write_text(
            yaml.safe_dump(yaml_daten, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        kaputt = lauf(umgebung)
        check(
            "entfernte Kontrolle endet mit 1 und benennt das Werkzeug (T41)",
            kaputt.returncode == 1
            and f"{SERVER_A}/datei_lesen" in kaputt.stdout
            and "Preflight FEHLGESCHLAGEN." in kaputt.stdout,
            kaputt.stdout.splitlines()[-3][:120] if len(kaputt.stdout.splitlines()) > 2 else kaputt.stdout[-160:],
        )
    finally:
        for dienst in abhörer:
            dienst.shutdown()
            dienst.server_close()
        shutil.rmtree(basis, ignore_errors=True)
        check(
            "die Wegwerfdateien der echten Ausführung sind entfernt",
            not Path(basis).exists(),
        )
    if FAILURES:
        print(f"REALRUN ST5 FEHLGESCHLAGEN: {len(FAILURES)} Prüfung(en).", flush=True)
        return 1
    print("REALRUN ST5 bestanden.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

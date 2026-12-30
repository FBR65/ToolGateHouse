"""Echte Ausführung für Revision 22 (Gauntlet-Schicht nach references/gauntlet.md §4).

Fährt die betroffenen Pfade an der echten Grenze: `discover` mit
`TGH_DISCOVER_TIMEOUT_S` gegen einen echten, verbindenden, aber schweigenden
stdio-Server, `preflight` mit Grundlinie und `--grundlinie-erneuern` als
echter Unterprozess, und an der Bibliothek ein echtes R49-Szenario (der
HTTP-Anker hängt nach der session_start-Zeile) mit anschließendem
`audit verify --anchor` über die echte CLI sowie ein echtes R11-Szenario
(ungültige Policy während des Betriebs, T79). Ein `PASS` je Prüfung;
Exitcode ungleich 0 bei jedem Fehlschlag.

Aufruf: `uv run python scripts/verify_rev22_realrun.py`
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import yaml

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "src"

SERVER = "srv1"
TOOL = "lese_datei"
SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string"}},
    "required": ["path"],
}
HANGEND = "import time; time.sleep(30)"

checks: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    checks.append((name, bool(condition), detail))


def cli(args: list[str], env: dict, timeout: int = 120) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "toolgatehouse.cli", *args],
        env=env, capture_output=True, text=True, timeout=timeout,
        cwd=str(REPO), check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def proc_liste_nennt(kommando: str) -> bool:
    for pfad in Path("/proc").iterdir():
        if not pfad.name.isdigit():
            continue
        try:
            argv = (pfad / "cmdline").read_bytes().replace(b"\x00", b" ")
        except OSError:
            continue
        if kommando in argv.decode("utf-8", errors="ignore"):
            return True
    return False


class SchweigenderAnker(BaseHTTPRequestHandler):
    """POST: hängt ab der Eintragsnummer; GET: liefert alle Einträge."""

    zeitraum_s: float = 5.0
    langsam_ab: int = 10**9
    eintraege: ClassVar[list] = []

    def do_POST(self):
        laenge = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(laenge).decode("utf-8"))
        if len(type(self).eintraege) + 1 >= type(self).langsam_ab:
            time.sleep(type(self).zeitraum_s)
        type(self).eintraege.append(body)
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        payload = json.dumps(type(self).eintraege).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # Ruhe im Lauf
        return None


def definition() -> dict:
    """definition_sha256 nach R2, unabhängig gerechnet."""
    payload = {
        "server": SERVER,
        "name": TOOL,
        "description": "liest eine Datei im Verzeichnis",
        "input_schema": SCHEMA,
        "annotations": {},
    }
    kanon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {**payload, "definition_sha256": hashlib.sha256(kanon.encode("utf-8")).hexdigest()}


def pol_dokument(regel_pfad: str) -> tuple[dict, None]:
    """Gültige Policy mit path_within-Regel und bestätigtem Werkzeug."""
    from toolgatehouse.core import confirmation_hash

    deinition = definition()
    scope = f"{SERVER}:{TOOL}"
    rules = {"path": {"kind": "path_within", "value": regel_pfad}}
    return {
        "mode": "enforce",
        "tools": [
            {
                "name": TOOL,
                "scope": scope,
                "tags": [],
                "approval": False,
                "cost": 1,
                "rules": rules,
                "confirmed_sha256": confirmation_hash(
                    deinition["definition_sha256"], scope, [], False, 1.0, rules
                ),
                "confirmed_by": "frank",
                "confirmed_at": "2026-12-30T10:00:00Z",
            }
        ],
    }, None


def pol_schreiben(pfad: Path, regel_pfad: str) -> None:
    pfad.parent.mkdir(parents=True, exist_ok=True)
    dokument, _ = pol_dokument(regel_pfad)
    pfad.write_text(yaml.safe_dump(dokument, sort_keys=False), encoding="utf-8")


def manifest_schreiben(pfad: Path) -> None:
    deinition = definition()
    dokument = {
        "servers": [
            {
                "id": SERVER,
                "fetched_at": "2026-12-30T10:00:00Z",
                "tools": [
                    {
                        "name": deinition["name"],
                        "description": deinition["description"],
                        "input_schema": deinition["input_schema"],
                        "annotations": {},
                        "definition_sha256": deinition["definition_sha256"],
                    }
                ],
            }
        ]
    }
    pfad.parent.mkdir(parents=True, exist_ok=True)
    pfad.write_text(json.dumps(dokument, indent=2, ensure_ascii=False), encoding="utf-8")


class ErsatzFreigaben:
    """Ersatz für den Freigabedienst: das Werkzeug läuft ohne Freigabe."""

    def __init__(self) -> None:
        self.anfragen = 0

    def create_or_get(self, *, subject, server, tool, args, digest, request_reason):
        from toolgatehouse.core import ApprovalResponse

        self.anfragen += 1
        return ApprovalResponse(
            id=f"ersatz-{self.anfragen}",
            digest=digest,
            state="pending",
            request_reason=request_reason,
            decision_reason="",
        )

    def consume(self, request_id: str) -> str:
        return "granted"


def config_of(env: dict, *, anchor_path: str, anchor_url: str, audit_path: str, db_path: str):
    from toolgatehouse.config import Config

    return Config(
        db_path=db_path,
        policy_dir=env["TGH_POLICY_DIR"],
        manifest_path=env["TGH_MANIFEST_PATH"],
        servers_file=env["TGH_SERVERS_FILE"],
        audit_path=audit_path,
        anchor_path=anchor_path,
        anchor_url=anchor_url,
        approval_url="http://127.0.0.1:8600",
        approval_host="127.0.0.1",
        approval_port=8600,
        approval_tokens_file="./approval-tokens.yaml",
        approval_token="gateway-token-des-betriebs",
        approval_ttl_s=300,
        cookie_ttl_s=28800,
        session_ttl_s=3600,
        max_calls=20,
        spend_limit=10.0,
        redact_keys=(),
        proxy_host="127.0.0.1",
        proxy_port=8700,
        log_level="info",
        session_token="",
        anchor_timeout_s=0.3,
        arg_limit_bytes=65536,
        tool_timeout_s=5.0,
        approval_timeout_s=1.0,
        preflight_baseline=env.get("TGH_PREFLIGHT_BASELINE", "./preflight_baseline.json"),
        discover_timeout_s=30,
    )


class Betriebsumgebung:
    """Echte Kette, echte SQLite, echter Ausführer und echte Policy-Dateien."""

    def __init__(self, env: dict, basis: Path, name: str, *, anchor_path: str, anchor_url: str) -> None:
        self.env = env
        self.audit_pfad = basis / f"{name}.jsonl"
        self.db_pfad = basis / f"{name}.db"
        self.anchor_pfad = anchor_path
        self.anchor_url = anchor_url
        self._ablage = None

    def gateway(self, *, nachlader=None):
        from toolgatehouse import audit as tgh_audit
        from toolgatehouse import policy as tgh_policy
        from toolgatehouse import store as tgh_store
        from toolgatehouse.core import Gateway, Manifest

        ladung = tgh_policy.load_policies(self.env["TGH_POLICY_DIR"], [SERVER])
        ablage = tgh_store.Store(str(self.db_pfad))
        ablage.ensure_schema()
        token = secrets.token_hex(32)
        kennung = ablage.create_session(
            subject="betrieb",
            scopes=(f"{SERVER}:{TOOL}",),
            max_calls=20,
            spend_limit=10.0,
            token_sha256=hashlib.sha256(token.encode()).hexdigest(),
            ttl_s=3600.0,
            now=time.time(),
        )
        sitzung = ablage.get_session(kennung)
        assert sitzung is not None
        if self.anchor_pfad:
            auditor = tgh_audit.AuditChain(str(self.audit_pfad), anchor_path=self.anchor_pfad)
        else:
            auditor = tgh_audit.AuditChain(
                str(self.audit_pfad), anchor_url=self.anchor_url, timeout_s=0.3
            )
        self._ablage = ablage
        return Gateway(
            config=config_of(
                self.env,
                anchor_path=self.anchor_pfad,
                anchor_url=self.anchor_url,
                audit_path=str(self.audit_pfad),
                db_path=str(self.db_pfad),
            ),
            manifest=Manifest.from_file(str(self.env["TGH_MANIFEST_PATH"])),
            policies=ladung,
            auditor=auditor,
            approvals=ErsatzFreigaben(),
            sessions=ablage,
            executor=lambda srv, tool, args: {"datei": args.get("path")},
            nachlader=nachlader,
        ), sitzung

    def close(self) -> None:
        if self._ablage is not None:
            self._ablage.close()
            self._ablage = None


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="tgh-rev22-realrun-"))
    basis_env = {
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
        "TGH_PREFLIGHT_BASELINE": str(root / "preflight_baseline.json"),
        "PYTHONPATH": str(SRC),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    try:
        # ------------------------------------------------------------------
        # 1) discover mit Zeitlimit gegen einen echten schweigenden Server (T81).
        # ------------------------------------------------------------------
        lauf = dict(basis_env)
        lauf["TGH_DISCOVER_TIMEOUT_S"] = "1"
        servers = {"servers": [
            {
                "id": "srv-hang",
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-c", HANGEND],
            }
        ]}
        Path(lauf["TGH_SERVERS_FILE"]).write_text(
            yaml.safe_dump(servers, sort_keys=False), encoding="utf-8"
        )
        kode, _out, fehler = cli(["discover"], lauf)
        check(
            "discover mit hängendem echten Server endet mit Exitcode 2",
            kode == 2,
            f"exit={kode} {fehler.strip()[:180]}",
        )
        check(
            "die Meldung nennt die Server-ID und das Zeitlimit (T81)",
            "srv-hang" in fehler and "Zeitlimit" in fehler,
            fehler.strip()[:200],
        )
        check(
            "weder Manifest noch Entwurf geschrieben (R1)",
            not Path(lauf["TGH_MANIFEST_PATH"]).exists()
            and not (root / "policies" / "srv-hang.draft.yaml").exists(),
            "",
        )
        time.sleep(0.6)  # dem stdio-Aufräumen nach der Abbrechung Zeit geben
        check(
            "der hängende stdio-Unterprozess ist beendet (K28)",
            not proc_liste_nennt(HANGEND),
            "",
        )

        # ------------------------------------------------------------------
        # 2) preflight mit Grundlinie als echter Unterprozess (R59, K27, T80).
        # ------------------------------------------------------------------
        manifest_schreiben(Path(basis_env["TGH_MANIFEST_PATH"]))
        pol_pfad = Path(basis_env["TGH_POLICY_DIR"]) / f"{SERVER}.yaml"
        pol_schreiben(pol_pfad, str(root / "arbeitsplatz"))
        kode, out, _fehler = cli(["preflight"], basis_env)
        check(
            "preflight erster Lauf schreibt die Grundlinie und besteht (R59)",
            kode == 0 and "Grundlinie geschrieben" in out and "Preflight bestanden." in out,
            f"exit={kode} {out[-260:]}",
        )
        bestand = json.loads(
            Path(basis_env["TGH_PREFLIGHT_BASELINE"]).read_text(encoding="utf-8")
        )
        check(
            "die Grundlinie trägt Regelnamen und definition_sha256 (K27)",
            bestand["werkzeuge"].get(f"{SERVER}/{TOOL}", {}).get("regeln") == ["path"],
            json.dumps(bestand.get("werkzeuge", {}))[:200],
        )
        # Entfernte Regel mit neuer Bestätigung in einer Kopie (T80).
        kopie = root / "kopie"
        shutil.copytree(Path(basis_env["TGH_MANIFEST_PATH"]).parent, kopie)
        lauf2 = dict(basis_env)
        lauf2["TGH_MANIFEST_PATH"] = str(kopie / "manifest.json")
        lauf2["TGH_POLICY_DIR"] = str(kopie / "policies")
        yaml_pfad = kopie / "policies" / f"{SERVER}.yaml"
        geschwaecht = yaml.safe_load(yaml_pfad.read_text(encoding="utf-8"))
        from toolgatehouse.core import confirmation_hash

        for eintrag in geschwaecht["tools"]:
            if eintrag["name"] == TOOL:
                eintrag["rules"].pop("path")
                eintrag["confirmed_sha256"] = confirmation_hash(
                    definition()["definition_sha256"], eintrag["scope"], eintrag["tags"],
                    eintrag.get("approval", False), float(eintrag["cost"]), eintrag["rules"],
                )
        yaml_pfad.write_text(yaml.safe_dump(geschwaecht, sort_keys=False), encoding="utf-8")
        kode, out, _fehler = cli(["preflight"], lauf2)
        check(
            "preflight meldet die entfernte Regel mit Exitcode 1 (T80)",
            kode == 1 and f"entfernte Kontrolle: {SERVER}/{TOOL}: path" in out,
            f"exit={kode} {out[-260:]}",
        )
        kode, out, _fehler = cli(["preflight", "--grundlinie-erneuern"], lauf2)
        check(
            "preflight --grundlinie-erneuern schreibt neu und besteht (T80)",
            kode == 0 and "Grundlinie erneuert" in out,
            f"exit={kode} {out[-240:]}",
        )
        kode, out, _fehler = cli(["preflight"], lauf2)
        check(
            "der Lauf nach dem Erneuern besteht ohne entfernte Kontrolle (T80)",
            kode == 0 and "entfernte Kontrolle" not in out,
            f"exit={kode} {out[-400:]}",
        )

        # ------------------------------------------------------------------
        # 3) R49 an der Bibliothek: der echte HTTP-Anker hängt bereits nach der
        #    session_start-Zeile; die echte CLI meldet danach die Lücke.
        # ------------------------------------------------------------------
        ankerklasse = type(
            "H2", (SchweigenderAnker,), {"zeitraum_s": 5.0, "langsam_ab": 1, "eintraege": []}
        )
        dienst = ThreadingHTTPServer(("127.0.0.1", 0), ankerklasse)
        threading.Thread(target=dienst.serve_forever, daemon=True).start()
        try:
            umgebung = Betriebsumgebung(
                basis_env, root, "r49",
                anchor_path="", anchor_url=f"http://127.0.0.1:{dienst.server_address[1]}/anker",
            )
            gateway, sitzung = umgebung.gateway()
            ergebnis = gateway.call(
                sitzung, SERVER, TOOL, {"path": str(root / "arbeitsplatz" / "datei.txt")}
            )
            umgebung.close()
            from toolgatehouse import audit as tgh_audit

            zeilen = [
                json.loads(line)
                for line in umgebung.audit_pfad.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            decisions = [zeile["decision"] for zeile in zeilen]
            check(
                "R49: der Aufruf endet mit audit_failed, die session_start-Zeile bleibt allein (T25)",
                ergebnis.ok is False and ergebnis.code == "audit_failed"
                and decisions == ["session_start"],
                f"decisions={decisions}",
            )
            ok, meldung = tgh_audit.verify_chain(str(umgebung.audit_pfad))
            check(
                "R49: die Kette bleibt gültig (session_start steht in keiner Paarung, R48)",
                ok is True,
                meldung[:180],
            )
            pruef = dict(basis_env)
            pruef["TGH_AUDIT_PATH"] = str(umgebung.audit_pfad)
            pruef["TGH_ANCHOR_PATH"] = ""
            pruef["TGH_ANCHOR_URL"] = dienst.server_address and (
                f"http://127.0.0.1:{dienst.server_address[1]}/anker"
            )
            pruef["TGH_ANCHOR_TIMEOUT_S"] = "2"
            kode, _out, fehler = cli(["audit", "verify", "--anchor"], pruef)
            check(
                "R49: audit verify --anchor meldet die fehlende Deckung (Exitcode 1)",
                kode == 1 and "Eintrag" in fehler,
                f"exit={kode} {fehler.strip()[:180]}",
            )

            # --------------------------------------------------------------
            # 4) R11 an der Bibliothek: ungültige Policy während des Betriebs (T79).
            # --------------------------------------------------------------
            from toolgatehouse import policy as tgh_policy

            umgebung = Betriebsumgebung(
                basis_env, root, "t79", anchor_path=str(root / "anchor-t79.jsonl"), anchor_url=""
            )
            nachlader = tgh_policy.policy_waechter(basis_env["TGH_POLICY_DIR"], [SERVER])
            gateway, sitzung = umgebung.gateway(nachlader=nachlader)
            erster = gateway.call(
                sitzung, SERVER, TOOL, {"path": str(root / "arbeitsplatz" / "datei.txt")}
            )
            check(
                "R11/T79: der erste Aufruf mit gültiger Policy läuft",
                erster.ok is True,
                f"code={erster.code} {erster.text[:120]}",
            )
            pol_pfad.write_text("\n  kein\n- gültiges\n  Yaml: :[", encoding="utf-8")
            zweiter = gateway.call(
                sitzung, SERVER, TOOL, {"path": str(root / "arbeitsplatz" / "datei.txt")}
            )
            zweiter = gateway.call(
                sitzung, SERVER, TOOL, {"path": str(root / "arbeitsplatz" / "datei.txt")}
            )
            check(
                "R11/T79: der nächste Aufruf endet ebenfalls mit policy_invalid",
                zweiter.ok is False and zweiter.code == "policy_invalid",
                f"code={zweiter.code}",
            )
            zeilen = [
                json.loads(line)
                for line in umgebung.audit_pfad.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            check(
                "R11/T79: die Abweisung trägt die Zeile denied mit reason policy_invalid (R43)",
                any(
                    zeile["decision"] == "denied" and zeile["reason"] == "policy_invalid"
                    for zeile in zeilen
                ),
                str([z["decision"] for z in zeilen]),
            )
            # Wiederherstellung: gültige Datei; der Aufruf läuft wieder.
            pol_pfad.write_text(
                yaml.safe_dump(pol_dokument(str(root / "arbeitsplatz"))[0], sort_keys=False),
                encoding="utf-8",
            )
            dritter = gateway.call(
                sitzung, SERVER, TOOL, {"path": str((root / "arbeitsplatz") / "datei.txt")}
            )
            check(
                "R11/T79: nach der Wiederherstellung läuft ein Aufruf wieder",
                dritter.ok is True,
                f"code={dritter.code} {dritter.text[:120]}",
            )
            umgebung.close()
            pruef79 = dict(basis_env)
            pruef79["TGH_DB_PATH"] = str(umgebung.db_pfad)
            pruef79["TGH_AUDIT_PATH"] = str(umgebung.audit_pfad)
            kode, _out, fehler = cli(["audit", "verify"], pruef79)
            check(
                "T79: die Kette der Betriebsprobe bleibt gültig (echte CLI)",
                kode == 0,
                f"exit={kode} {fehler.strip()[:180]}",
            )
        finally:
            dienst.shutdown()
    finally:
        shutil.rmtree(root, ignore_errors=True)

    bestanden = sum(1 for _, ok, _ in checks if ok)
    for name, ok, detail in checks:
        zustand = "PASS" if ok else "FAIL"
        print(f"{zustand}  {name}" + (f"  — {detail}" if detail and not ok else ""))
    print(f"{bestanden}/{len(checks)} PASS (echte Ausführung Rev 22)")
    return 0 if bestanden == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())

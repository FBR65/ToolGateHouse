"""Manuelle Mutantenprüfung für ST2 (Gauntlet-Schicht nach references/gauntlet.md).

Wendet jeden Mutanten einmal an, läuft den erwarteten Killer-Test und die
Volle Suite und verlangt in beiden einen Fehler (KILL). Der Restore läuft in
`finally` und wird per `git diff` geprüft, damit kein Mutant auf dem Datenträger
bleibt. Ein leerer Killer-Selektor (pytest Exitcode 5) zählt als SURVIVED.

Aufruf: `uv run python scripts/mutants_st2.py` — Ende mit Exitcode ungleich 0,
wenn ein Mutant überlebt oder ein Restore nicht sauber ist.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"

# (relativer Pfad, alter Text, neuer Text, Killer-Selektor, Beschreibung)
MUTANTS = [
    (
        "src/toolgatehouse/approval.py",
        'ApproveIdentity = Annotated[Identity, Depends(bearer_role("approve"))]',
        'ApproveIdentity = Annotated[Identity, Depends(bearer_role("gateway", "approve"))]',
        "tests/test_t32_roles.py::test_t32_gateway_token_cannot_approve_deny_or_read",
        "R36: die Rolle gateway wird für Freigeben und Ablehnen stillschweigend zugelassen",
    ),
    (
        "src/toolgatehouse/store.py",
        '" WHERE id = ? AND state = \'granted\' AND expires_at > ?",',
        '" WHERE id = ? AND state = \'granted\'",',
        "tests/test_t29_expiry.py::test_t29_consume_after_expiry_returns_409_with_expired",
        "R31: die Fristbedingung des Verbrauchs fällt weg; abgelaufene Freigaben sind beanspruchbar",
    ),
    (
        "src/toolgatehouse/core.py",
        '| {"decision": "consume_failed", "reason": code, "result": ""}',
        '| {"decision": "denied", "reason": code, "result": ""}',
        "tests/test_t46_consume_failed_line.py::test_t46_second_consume_writes_consume_failed_line",
        "R49: die consume_failed-Zeile fällt zurück auf denied (T46)",
    ),
    (
        "src/toolgatehouse/store.py",
        '" WHERE id = ? AND state = \'pending\'",',
        '" WHERE id = ?",',
        "tests/test_t33_t57_concurrency.py::test_decide_request_binds_only_from_pending",
        "R32: die Pending-Bedingung der Entscheidung fällt weg; entschiedene Anfragen werden umgebucht",
    ),
    (
        "src/toolgatehouse/approval.py",
        'f"{COOKIE_NAME}={sha256_text(token)}; HttpOnly;"',
        'f"{COOKIE_NAME}={token}; HttpOnly;"',
        "tests/test_t35_t45_t60_page.py::test_t35_login_sets_cookie_with_ttl_and_redirect",
        "R40: das Cookie trägt das Klartext-Token statt dem sha256",
    ),
]


def run(cmd: list[str], timeout: int = 900) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


def apply(path: Path, old: str, new: str) -> bool:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        return False
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return True


def restore(rel_path: str) -> None:
    subprocess.run(
        ["/usr/bin/git", "checkout", "--", rel_path],
        cwd=str(REPO),
        check=True,
        capture_output=True,
    )


def verify_restore() -> bool:
    code, output = run(["/usr/bin/git", "diff", "--stat"])
    if code == 0 and output.strip() == "":
        return True
    # Ungetrackte Prüfartefakte sind keine Quellen; nur src/tests zählen.
    code2, diff_output = run(["/usr/bin/git", "status", "--porcelain", "src", "tests"])
    print(diff_output)
    return code2 == 0 and diff_output.strip() == ""


def main() -> int:
    kills = 0
    for index, (rel_path, old, new, killer, descrip) in enumerate(MUTANTS, start=1):
        path = REPO / rel_path
        if not apply(path, old, new):
            print(f"FAILED  {index}: Anmutung nicht gefunden: {descrip}")
            return 1
        try:
            killer_code, killer_out = run(
                [UV, "run", "pytest", "-p", "no:cacheprovider", "-q", killer],
                timeout=600,
            )
            suite_code, _suite_out = run(
                [UV, "run", "pytest", "-p", "no:cacheprovider", "-q", "-x"],
                timeout=1500,
            )
            killed = killer_code != 0 and suite_code != 0
            # Der Selektor muss wirklich gegriffen haben (kein leerer Testlauf, Exit 5).
            selection_ok = "no tests ran" not in killer_out
        finally:
            restore(rel_path)
        clean = verify_restore()
        if not killed:
            print(f"SURVIVED  {index}: {descrip}")
            print("  Killer-Selektor:", killer, "Exit:", killer_code)
            return 2
        if not selection_ok:
            print(f"SURVIVED(Selektor leer)  {index}: {descrip}")
            return 2
        if not clean:
            print(f"CLEAN-FAIL  {index}: restore nicht sauber")
            return 3
        kills += 1
        print(f"KILLED    {index}: {descrip} (Killer: {killer})")
    print(f"{kills}/{len(MUTANTS)} Mutanten getötet; alle Reste per git geprüft.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

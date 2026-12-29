"""Manuelle Mutantenprüfung für ST1 (Gauntlet-Schicht nach references/gauntlet.md).

Wendet jeden Mutanten einmal an, läuft den erwarteten Killer-Test plus die
Volle Suite und verlangt einen Fehler (KILL). Der Restore läuft in `finally`
und wird per `git diff` geprüft, damit kein Mutant auf dem Datenträger bleibt.

Aufruf: `uv run python scripts/mutants_st1.py` — Ende mit Exitcode ungleich 0,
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
        "src/toolgatehouse/core.py",
        "    if _matches_builtin(lowered):\n        return True",
        "    if _matches_builtin(name):\n        return True",
        "tests/test_t23_t52_redaction_limits.py",
        "R45: eingebautes Geheimnismuster verliert die Kleinschreibung",
    ),
    (
        "src/toolgatehouse/core.py",
        "if spent + entry.cost > session.spend_limit:",
        "if spent + entry.cost >= session.spend_limit:",
        "tests/test_t12_budget.py::test_t13_spend_limit_fourth_denied_with_denied_line",
        "R49: Lesegrenze der Ausgaben wird zur Minusgrenze",
    ),
    (
        "src/toolgatehouse/audit.py",
        'canonical_json(entry_without_hash(entry)).encode("utf-8")',
        'canonical_json(entry_without_hash(entry)).encode("utf-32")',
        "tests/test_chain_anchor.py::test_t21_entry_hash_recomputes_from_line_without_entry_hash",
        "R44: falsche Kodierung des entry_hash",
    ),
    (
        "src/toolgatehouse/audit.py",
        "if seq > n:\n            if entry_ts < first_ts:",
        "if seq > n:\n            if entry_ts <= first_ts:",
        "tests/test_verify_messages.py::test_anchor_entry_beyond_end_with_equal_ts_is_false",
        "R48: Anker-Alterungsregel beim Grenzfall gleichen Zeitstempels drehen",
    ),
    (
        "src/toolgatehouse/store.py",
        '" WHERE id = ? AND expires_at > ? AND calls < max_calls",',
        '" WHERE id = ? AND expires_at >= ? AND calls < max_calls",',
        "tests/test_store_support.py::test_book_call_at_exact_expiry_is_no_hit",
        "R26: Fristgrenze des Aufrufzählers umdrehen",
    ),
]


def run(cmd: list[str], timeout: int = 900, cwd: Path | None = None) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or REPO),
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


def restore(path: Path) -> None:
    subprocess.run(
        ["/usr/bin/git", "checkout", "--", str(path.relative_to(REPO))],
        cwd=str(REPO),
        check=True,
        capture_output=True,
    )


def verify_restore() -> bool:
    code, output = run(["/usr/bin/git", "diff", "--stat"], timeout=60)
    clean = code == 0 and output.strip() == ""
    if clean:
        return True
    # Ungetrackte Prüfartefakte sind keine Quellen; nur src/tests zählen.
    code2, diff_output = run(["/usr/bin/git", "status", "--porcelain", "src", "tests"], timeout=60)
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
            killer_code, killer_out = run([UV, "run", "pytest", "-p", "no:cacheprovider", "-q", killer], timeout=600)
            suite_code, _suite_out = run([UV, "run", "pytest", "-p", "no:cacheprovider", "-q", "--no-header", "-x"], timeout=1200)
            killed = killer_code != 0 and suite_code != 0
            # Der Selektor muss wirklich gegriffen haben (kein leerer Testlauf, Exit 5).
            selection_ok = "no tests ran" not in killer_out
        finally:
            restore(path)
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

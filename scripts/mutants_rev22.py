"""Manuelle Mutantenprüfung für Rev 22 (Gauntlet-Schicht nach references/gauntlet.md).

Wendet jeden Mutanten einmal an, läuft den erwarteten Killer-Test und eine
Schnellsuite (die Rev-22-Testdateien) und verlangt in beiden einen Fehler
(KILL). Der Restore läuft in `finally` und wird per `git diff` geprüft; ein
leerer Killer-Selektor (pytest Exitcode 5 bzw. „no tests ran") zählt als
SURVIVED.

Aufruf: `uv run python scripts/mutants_rev22.py` — Ende mit Exitcode ungleich 0,
wenn ein Mutant überlebt oder ein Restore nicht sauber ist.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"

_KILLER_FILES = (
    "tests/test_t43_ts_format.py",
    "tests/test_properties_chain_ts.py",
    "tests/test_t25_anchor_after_unchained_lines.py",
    "tests/test_t79_policy_reload.py",
    "tests/test_t80_preflight_baseline.py",
    "tests/test_t81_discover_timeout.py",
    "tests/test_chain_anchor.py",
)

# (relativer Pfad, alter Text, neuer Text, Killer-Selektor, Beschreibung)
MUTANTS = [
    (
        "src/toolgatehouse/audit.py",
        "if last_ts is not None and last_ts >= stamp:",
        "if last_ts is not None and last_ts > stamp:",
        "tests/test_t43_ts_format.py::test_t43_same_microsecond_is_bumped_by_one",
        "R43: dieselbe Mikrosekunde zählt als neu; der Bump entfällt",
    ),
    (
        "src/toolgatehouse/core.py",
        "        failure = self._executed_line(entry)\n        if failure is not None:\n            # R49: scheitert Protokoll oder Anker an der denied-Zeile, bleibt",
        "        failure = self._executed_line(entry)\n        if False:  # MUTANT: Scheitern der denied-Zeile bleibt unbeobachtet\n            # R49: scheitert Protokoll oder Anker an der denied-Zeile, bleibt",
        "tests/test_t25_anchor_after_unchained_lines.py::test_t25_denied_line_stays_alone_when_anchor_hangs",
        "R49: ein Ankerfehler an der denied-Zeile bleibt unbeobachtet",
    ),
    (
        "src/toolgatehouse/core.py",
        "            failure = self._executed_line(startzeile)\n            if failure is not None:",
        "            failure = self._executed_line(startzeile)\n            if False:  # MUTANT: Scheitern der session_start-Zeile bleibt unbeobachtet",
        "tests/test_t25_anchor_after_unchained_lines.py::test_t25_session_start_line_stays_alone_when_anchor_hangs",
        "R49: ein Ankerfehler an der session_start-Zeile bleibt unbeobachtet",
    ),
    (
        "src/toolgatehouse/preflight.py",
        '            if regel not in aktuell["regeln"]:',
        '            if False:  # MUTANT: entfernte Regel bleibt unbemerkt',
        "tests/test_t80_preflight_baseline.py::test_t80_entfernte_regel_meldet_entfernte_kontrolle",
        "T80: eine entfernte Regel wird nicht gemeldet",
    ),
    (
        "src/toolgatehouse/policy.py",
        "            if merker.get(server_id) != stand:",
        "            if False:  # MUTANT: Änderungen an der Policy-Datei bleiben unbemerkt",
        "tests/test_t79_policy_reload.py::test_t79_invalid_policy_blocks_next_call_until_restored",
        "R11/T79: der Nachlader sieht keine Änderung der Policy-Datei",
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
    code2, diff_output = run(["/usr/bin/git", "status", "--porcelain", "src", "tests", "scripts"])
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
            # Zweite Sicherung: alle Rev-22-Testdateien gegen die Fälschung.
            quick_code, _quick_out = run(
                [UV, "run", "pytest", "-p", "no:cacheprovider", "-q", *_KILLER_FILES],
                timeout=900,
            )
            killed = killer_code != 0 and quick_code != 0
            # Der Selektor muss wirklich gegriffen haben (kein leerer Testlauf, Exit 5).
            selection_ok = "no tests ran" not in killer_out and killer_code != 5
        finally:
            restore(rel_path)
        clean = verify_restore()
        if not killed:
            print(f"SURVIVED  {index}: {descrip}")
            print("  Killer-Selektor:", killer, "Exit:", killer_code, "Quick-Exit:", quick_code)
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

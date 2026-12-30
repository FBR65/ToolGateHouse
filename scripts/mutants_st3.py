"""Manuelle Mutantenprüfung für ST3 (Gauntlet-Schicht nach references/gauntlet.md).

Wendet jeden Mutanten einmal an, läuft den erwarteten Killer-Test und eine
Schnell-Suite (gekürzt auf die ST3-Testdateien) und verlangt in beiden einen
Fehler (KILL). Der Restore läuft in `finally` und wird per `git diff` geprüft,
damit kein Mutant auf dem Datenträger bleibt. Ein leerer Killer-Selektor
(pytest Exitcode 5 bzw. „no tests ran") zählt als SURVIVED.

Aufruf: `uv run python scripts/mutants_st3.py` — Ende mit Exitcode ungleich 0,
wenn ein Mutant überlebt oder ein Restore nicht sauber ist.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"

_KILLER_FILES = (
    "tests/test_t1_definition_hash.py",
    "tests/test_t2_t3_discovery_run.py",
    "tests/test_t7_server_ids.py",
    "tests/test_t5_t62_stale.py",
    "tests/test_discover_validation.py",
)

# (relativer Pfad, alter Text, neuer Text, Killer-Selektor, Beschreibung)
MUTANTS = [
    (
        "src/toolgatehouse/discover.py",
        "return sha256_text(canonical_json(payload))",
        "return sha256_text(json.dumps(payload))",
        "tests/test_properties_discover.py::test_property_definition_hash_is_key_order_invariant",
        "R2: die Formel lässt die kanonische Schlüsselsortierung fallen",
    ),
    (
        "src/toolgatehouse/discover.py",
        '"scope": f"{server_id}:{tool_name}",',
        '"scope": tool_name,',
        "tests/test_t2_t3_discovery_run.py::test_t3_draft_carries_exact_values_and_no_schema_copy",
        "R4: der Scope-Vorschlag des Entwurfs trägt nur den Werkzeugnamen",
    ),
    (
        "src/toolgatehouse/discover.py",
        "pending = [spec for spec in specs if spec.name not in existing]",
        "pending = list(specs)",
        "tests/test_t2_t3_discovery_run.py::test_t2_new_tool_on_existing_policy_appears_in_draft",
        "R3: der Entwurf schreibt alle Werkzeuge statt nur der fehlenden",
    ),
    (
        "src/toolgatehouse/discover.py",
        'if "__" in identifier:',
        'if "__" not in identifier:',
        "tests/test_t7_server_ids.py::test_t7_invalid_server_id_rejected[srv__1]",
        "R1, T7: die __-Prüfung der Serverkennung fällt weg",
    ),
    (
        "src/toolgatehouse/core.py",
        "if entry.confirmed_sha256 != expected:",
        "if entry.confirmed_sha256 == expected:",
        "tests/test_t5_t62_stale.py::test_t5_rule_change_reports_veraltet_and_gateway_stale",
        "R8, T5, T62: die Stale-Prüfung der Bestätigung kehrt sich um",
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
            # Zweite Sicherung: alle ST3-Testdateien gegen die Fälschung.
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

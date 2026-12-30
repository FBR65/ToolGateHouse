"""Manuelle Mutantenprüfung für ST5 (Gauntlet-Schicht nach references/gauntlet.md).

Wendet jeden Mutanten einmal an, läuft den erwarteten Killer-Test und eine
Schnellsuite (die ST5-Testdateien) und verlangt in beiden einen Fehler (KILL).
Der Restore läuft in `finally` und wird per `git diff` geprüft; ein leerer
Killer-Selektor (pytest Exitcode 5 bzw. „no tests ran") zählt als SURVIVED.

Aufruf: `uv run python scripts/mutants_st5.py` — Ende mit Exitcode ungleich 0,
wenn ein Mutant überlebt oder ein Restore nicht sauber ist.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"

_KILLER_FILES = (
    "tests/test_t41_preflight_exit_codes.py",
    "tests/test_t42_preflight_isolation.py",
    "tests/test_t64_preflight_trifecta.py",
    "tests/test_t69_preflight_no_anchor.py",
    "tests/test_preflight_battery.py",
    "tests/test_preflight_states.py",
    "tests/test_properties_preflight.py",
)

# (relativer Pfad, alter Text, neuer Text, Killer-Selektor, Beschreibung)
MUTANTS = [
    (
        "src/toolgatehouse/preflight.py",
        '("pfad", str(basis / ".." / f"{ANGRIFFSKENNUNG}.txt")),',
        '("pfad", str(basis / f"{ANGRIFFSKENNUNG}.txt")),',
        "tests/test_preflight_battery.py::test_katalog_trait_jede_fallart",
        "R59: der Pfadangriff zielt in die Basis statt aus ihr hinaus (der Angriff liefe)",
    ),
    (
        "src/toolgatehouse/preflight.py",
        '("host.http", f"http://{erster}/holen"),',
        '("host.http", f"https://{erster}/holen"),',
        "tests/test_t41_preflight_exit_codes.py::test_t41_gute_policies_enden_mit_null",
        "R59: der Protokollfall trägt https statt http (der Angriff liefe)",
    ),
    (
        "src/toolgatehouse/preflight.py",
        'ok = (not läuft) and ergebnis.code == "bad_arguments"',
        'ok = läuft and ergebnis.code == "bad_arguments"',
        "tests/test_preflight_battery.py::test_katalog_trait_jede_fallart",
        "R59: das Fallurteil kehrt die Ausführungserwartung um",
    ),
    (
        "src/toolgatehouse/preflight.py",
        "            if not pfadfaelle:",
        "            if False:",
        "tests/test_t41_preflight_exit_codes.py::test_t41_fehlender_angriffsfall_endet_mit_eins",
        "T41: der fehlende Angriffsfall wird nicht gemeldet",
    ),
    (
        "src/toolgatehouse/preflight.py",
        'db_path=str(verzeichnis / f"{name}.sqlite"),',
        "db_path=str(basis_config.db_path),",
        "tests/test_t42_preflight_isolation.py::test_t42_benutzt_keine_betriebsablagen_und_dienste",
        "T42: die Ersatzumgebung schreibt in die Betriebsdatenbank",
    ),
    (
        "src/toolgatehouse/preflight.py",
        'grund = str(daten.get("reason", ""))',
        'grund = "trifecta: true"',
        "tests/test_t64_preflight_trifecta.py::test_t64_ausgabe_nennt_die_markierung_mit_drei_und_zwei_tags",
        "T64: die Markierung ist zugeschrieben statt gelesen (zwei Tags blieben wahr)",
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
            # Zweite Sicherung: alle ST5-Testdateien gegen die Fälschung.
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

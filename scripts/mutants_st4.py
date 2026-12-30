"""Manuelle Mutantenprüfung für ST4 (Gauntlet-Schicht nach references/gauntlet.md).

Wendet jeden Mutanten einmal an, läuft den erwarteten Killer-Test und eine
Schnell-Suite (gekürzt auf die ST4-Testdateien) und verlangt in beiden einen
Fehler (KILL). Der Restore läuft in `finally` und wird per `git diff` geprüft,
damit kein Mutant auf dem Datenträger bleibt. Ein leerer Killer-Selektor
(pytest Exitcode 5 bzw. „no tests ran") zählt als SURVIVED.

Aufruf: `uv run python scripts/mutants_st4.py` — Ende mit Exitcode ungleich 0,
wenn ein Mutant überlebt oder ein Restore nicht sauber ist.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UV = "/home/speedy/.local/bin/uv"

_KILLER_FILES = (
    "tests/test_t37_tools_list.py",
    "tests/test_t38_rejection_wire.py",
    "tests/test_t39_name_table.py",
    "tests/test_t40_tokens.py",
    "tests/test_t48_manifest_check.py",
    "tests/test_t68_routing.py",
    "tests/test_t76_proxy_no_writes.py",
    "tests/test_t77_timeout_wire.py",
    "tests/test_proxy_adapters.py",
    "tests/test_proxy_wiring.py",
    "tests/test_properties_proxy.py",
)

# (relativer Pfad, alter Text, neuer Text, Killer-Selektor, Beschreibung)
MUTANTS = [
    (
        "src/toolgatehouse/proxy.py",
        "if not entry.confirmed_sha256:\n            return False",
        "if not entry.confirmed_sha256:\n            return True",
        "tests/test_t37_tools_list.py::test_t37_unconfirmed_tool_is_missing_from_listing",
        "R51, T37: die Auflistung führt unbestätigte Werkzeuge",
    ),
    (
        "src/toolgatehouse/proxy.py",
        "target = self._table.get(str(external_name))",
        "target = (external_name, external_name)",
        "tests/test_t68_routing.py::test_t68_unknown_server_is_not_forwarded",
        "R54, T68: fremde Namen werden in den Kern geschickt",
    ),
    (
        "src/toolgatehouse/proxy.py",
        'if name in table:\n            raise ProxyConfigError(',
        'if name not in table:\n            raise ProxyConfigError(',
        "tests/test_properties_proxy.py::test_property_name_table_maps_every_pair_exactly",
        "R53, T39: die Kollisionsprüfung kehrt sich um (Eigenschaftstest als Killer)",
    ),
    (
        "src/toolgatehouse/proxy.py",
        "if record is None:\n            await self._send_unauthorized(send)",
        "if record is None:\n            scope[SESSION_SCOPE_KEY] = record = self._resolver('x')",
        "tests/test_t40_tokens.py::test_t40_guard_returns_401_without_token",
        "R22, T40: der Wächter reicht ohne Token durch",
    ),
    (
        "src/toolgatehouse/proxy.py",
        "if definition.definition_sha256 != expected:\n                raise ProxyConfigError(",
        "if definition.definition_sha256 == expected:\n                raise ProxyConfigError(",
        "tests/test_t48_manifest_check.py::test_t48_equal_definitions_pass_the_check",
        "R64, T48: der Manifestvergleich kehrt sich um",
    ),
    (
        "src/toolgatehouse/proxy.py",
        "text = f\"{result.code}: {text}\"",
        "text = text",
        "tests/test_t38_rejection_wire.py::test_t38_rejected_call_is_wire_error_with_code_and_ground",
        "R52, T38: die Drahtform der Abweisung verliert den Code",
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
            # Zweite Sicherung: alle ST4-Testdateien gegen die Fälschung.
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

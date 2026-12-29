"""Wächter des §19: die drei Prüfskripte liegen byteweise wie die Skillfassung.

Die Skripte sind Werkzeuge, kein Projektcode (§19); der Test verhindert, dass
eine Kopie von Hand abweicht. Auf Rechnern ohne den Skillverzeichnispfad läuft
der Test mit Grund vorbei (pytest.skip).
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL_SCRIPTS = Path.home() / ".hermes" / "skills" / "software-development" / "fresh-eyes-spec-review" / "scripts"

WAECHTER = (
    "lint_spec_structure.py",
    "check_decisions.py",
    "check_terms.py",
)


def test_waechter_match_the_skill_fassung_byte_for_byte() -> None:
    if not SKILL_SCRIPTS.exists():
        import pytest

        pytest.skip(f"Skillverzeichnis nicht vorhanden: {SKILL_SCRIPTS}")
    for name in WAECHTER:
        local = (REPO / "scripts" / name).read_bytes()
        skill = (SKILL_SCRIPTS / name).read_bytes()
        assert local == skill, (name, len(local), len(skill))

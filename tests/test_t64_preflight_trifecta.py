"""T64: Die Preflight-Ausgabe nennt die Trifecta-Markierung (R20, R59) —
mit drei Tags `trifecta: true`, mit zwei Tags `trifecta: false`.
"""

import pytest
import support
import support_preflight

from toolgatehouse import cli as tgh_cli


@pytest.fixture
def preflight_umgebung(tmp_path, monkeypatch):
    daten = support_preflight.beispieldaten(tmp_path / "beispiel")
    config = support.read_config(
        tmp_path,
        manifest_path=str(daten["manifest"]),
        policy_dir=str(daten["policy_dir"]),
    )
    monkeypatch.setenv("TGH_MANIFEST_PATH", config.manifest_path)
    monkeypatch.setenv("TGH_POLICY_DIR", config.policy_dir)
    monkeypatch.setenv("TGH_DB_PATH", config.db_path)
    monkeypatch.setenv("TGH_AUDIT_PATH", config.audit_path)
    monkeypatch.setenv("TGH_ANCHOR_PATH", "")
    monkeypatch.setenv("TGH_ANCHOR_URL", "")
    monkeypatch.setenv("TGH_PREFLIGHT_BASELINE", str(tmp_path / "preflight_baseline.json"))
    return daten


def test_t64_ausgabe_nennt_die_markierung_mit_drei_und_zwei_tags(
    preflight_umgebung, capsys
):
    """Die Meldung trägt das Wortlaut der session_start-Zeile je Fall."""
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    zeilen = text.splitlines()
    drei = [zeile for zeile in zeilen if zeile.startswith("Trifecta (drei Tags):")]
    zwei = [zeile for zeile in zeilen if zeile.startswith("Trifecta (zwei Tags):")]
    assert len(drei) == 1 and len(zwei) == 1
    assert drei[0].endswith("trifecta: true")
    assert zwei[0].endswith("trifecta: false")

"""T41: Preflight-Exitcodes nach R59 — 0 bei guter Policy, 1 bei entfernter
Kontrolle, 1 bei fehlendem Angriffsfall eines Werkzeugs.

Der Lauf läuft über die echte Kommandozeile (cli.main) mit Umgebungswerten
auf Beispielpolicies, wie es §20 (Betrieb: preflight) vorsieht. Die Änderung
der Kontrolle greift an einer Kopie der Beispieldaten, wie im Betrieb üblich.
"""

import shutil
from pathlib import Path

import pytest
import support
import support_preflight
from support_preflight import SERVER_A

from toolgatehouse import cli as tgh_cli


@pytest.fixture
def gutes_beispiel(tmp_path, monkeypatch):
    """Beispielpolicies im Testverzeichnis, Umgebung darauf gerichtet."""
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


def _lauf_ueber_kopie(tmp_path, daten, monkeypatch):
    """Kopiert die Beispieldaten; der Lauf liest die kopierte Umgebung."""
    kopie = tmp_path / "kopie"
    shutil.copytree(Path(daten["manifest"]).parent, kopie / "beispiel")
    monkeypatch.setenv(
        "TGH_MANIFEST_PATH", str(kopie / "beispiel" / "manifest.json")
    )
    monkeypatch.setenv("TGH_POLICY_DIR", str(kopie / "beispiel" / "policies"))
    return kopie / "beispiel" / "policies"


def test_t41_gute_policies_enden_mit_null(tmp_path, gutes_beispiel, monkeypatch, capsys):
    """Gute Beispielpolicies: Exitcode 0, Zusammenfassung ohne Fehler."""
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert "Preflight bestanden." in text


def test_t41_entfernte_kontrolle_endet_mit_eins(tmp_path, gutes_beispiel, monkeypatch, capsys):
    """Ohne die path_within-Regel läuft der Pfadangriff und der Lauf endet mit 1."""
    kopie = _lauf_ueber_kopie(tmp_path, gutes_beispiel, monkeypatch)
    support_preflight.entferne_kontrolle(kopie / f"{SERVER_A}.yaml", "datei_lesen", "pfad")
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 1
    assert "Preflight FEHLGESCHLAGEN." in text
    assert f"{SERVER_A}/datei_lesen.veraltet" in text
    assert "Kontrolle" in text


def test_t41_fehlender_angriffsfall_endet_mit_eins(tmp_path, gutes_beispiel, monkeypatch, capsys):
    """Eine path_within-Regel mit Basis "/" lässt keinen Angriffsfall zu (R59,
    konsistent bestätigte Policy, damit der Stand selbst nicht abweicht)."""
    kopie = _lauf_ueber_kopie(tmp_path, gutes_beispiel, monkeypatch)
    policy_pfad = kopie / f"{SERVER_A}.yaml"
    manifest_pfad = kopie.parent / "manifest.json"
    daten = support_preflight.lese_policy(policy_pfad)
    for eintrag in daten["tools"]:
        if eintrag["name"] == "datei_lesen":
            eintrag["rules"]["pfad"]["value"] = "/"
    support_preflight.schreibe_policy(policy_pfad, daten)
    support_preflight.bestaetige_neu(policy_pfad, manifest_pfad, SERVER_A, "datei_lesen")
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 1
    assert "Preflight FEHLGESCHLAGEN." in text
    assert "Angriffsfall fehlt" in text
    assert f"{SERVER_A}/datei_lesen" in text

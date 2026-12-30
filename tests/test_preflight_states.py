"""Zustandsfälle des Preflight am Betriebsbestand (R59, R11, R58, R15).

Eine ungültige Policy-Datei und ein entfernter Bestätigungsstand sind
Preflight-Fehler (T41); eine fehlende Policy-Datei und ein fehlendes Manifest
sind Betriebsfälle mit den festen Codes (R15, R58, T69).
"""

import shutil
from pathlib import Path

import pytest
import support_preflight
from support_preflight import SERVER_A, SERVER_B

from toolgatehouse import cli as tgh_cli


@pytest.fixture
def stufe(tmp_path, monkeypatch):
    daten = support_preflight.beispieldaten(tmp_path / "beispiel")
    for schluessel, wert in (
        ("TGH_MANIFEST_PATH", str(daten["manifest"])),
        ("TGH_POLICY_DIR", str(daten["policy_dir"])),
        ("TGH_DB_PATH", str(tmp_path / "betriebe.db")),
        ("TGH_AUDIT_PATH", str(tmp_path / "betrieb.jsonl")),
        ("TGH_ANCHOR_PATH", ""),
        ("TGH_ANCHOR_URL", ""),
        ("TGH_PREFLIGHT_BASELINE", str(tmp_path / "preflight_baseline.json")),
    ):
        monkeypatch.setenv(schluessel, wert)
    return daten


def umgebung_kopie(tmp_path, stufe, monkeypatch) -> Path:
    kopie = tmp_path / "kopie"
    shutil.copytree(Path(stufe["manifest"]).parent, kopie)
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(kopie / "manifest.json"))
    monkeypatch.setenv("TGH_POLICY_DIR", str(kopie / "policies"))
    return kopie


def test_ungueltige_policy_endet_mit_eins(tmp_path, stufe, monkeypatch, capsys):
    """Ein ungültiges YAML ist ein Preflight-Fehler mit deutscher Meldung (R11, T41)."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    (kopie / "policies" / f"{SERVER_A}.yaml").write_text(
        "\n  kein\n- gültiges\n  Yaml: :[", encoding="utf-8"
    )
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 1
    assert f"{SERVER_A}/datei_lesen.policy_invalid" in text
    assert "Preflight FEHLGESCHLAGEN." in text
    assert "Hinweis: Die Policy von srv-a ist ungültig" in text


def test_fehlendes_policyverzeichnis_endet_mit_null(tmp_path, stufe, monkeypatch, capsys):
    """Ohne jedes Policyverzeichnis bleibt jede Kontrolle: policy_missing je Werkzeug."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    shutil.rmtree(kopie / "policies")
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert f"{SERVER_A}/datei_lesen.policy_missing" in text
    assert f"{SERVER_B}/begruessung.policy_missing" in text
    assert f"{SERVER_B}/unsichtbar.policy_missing" in text
    assert "Preflight bestanden." in text


def test_manifest_ohne_json_endet_mit_zwei(tmp_path, stufe, monkeypatch, capsys):
    """Ein Manifest ohne JSON verhindert den Start mit Exitcode 2 (R58)."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    (kopie / "manifest.json").write_text("kein json\n", encoding="utf-8")
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "kein JSON" in fehler


def test_fehlendes_manifest_endet_mit_zwei(tmp_path, stufe, monkeypatch, capsys):
    """Ohne Manifest endet der Start mit Exitcode 2 und deutscher Meldung (R58)."""
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(tmp_path / "ohne" / "manifest.json"))
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "liess sich nicht lesen" in fehler


def test_manifest_ohne_struktur_endet_mit_zwei(tmp_path, stufe, monkeypatch, capsys):
    """Ein Manifest ohne Serverliste verhindert den Start mit Exitcode 2 (R1, R58)."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    (kopie / "manifest.json").write_text('{"falsch": true}\n', encoding="utf-8")
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "Serverliste" in fehler


def test_fehlende_policy_datei_endet_mit_null(tmp_path, stufe, monkeypatch, capsys):
    """Ohne die Policy-Datei bleibt die Kontrolle: policy_missing, der Lauf bestanden."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    (kopie / "policies" / f"{SERVER_B}.yaml").unlink()
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert f"{SERVER_B}/begruessung.policy_missing" in text
    assert f"{SERVER_B}/unsichtbar.policy_missing" in text
    assert "Preflight bestanden." in text


def test_manifest_mit_zerschnittenem_eintrag_endet_mit_zwei(tmp_path, stufe, monkeypatch, capsys):
    """Ein Manifest mit unvollständigem Werkzeugeintrag endet mit Exitcode 2 (R1, R58)."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    (kopie / "manifest.json").write_text(
        '{"servers": [{"id": "srv-a", "fetched_at": "2026-12-30T10:00:00Z",'
        ' "tools": [{"description": "ohne Name"}]}]}\n',
        encoding="utf-8",
    )
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "liess sich nicht lesen" in fehler


def test_schattenmodus_laeuft_mit_hinweis(tmp_path, stufe, monkeypatch, capsys):
    """Eine Policy im Schattenmodus lässt den Preflight laufen (R18, RIS5);
    der Lauf meldet den Modus und fährt die Angriffsfälle im Enforce-Festweg."""
    kopie = umgebung_kopie(tmp_path, stufe, monkeypatch)
    daten = support_preflight.lese_policy(kopie / "policies" / f"{SERVER_A}.yaml")
    daten["mode"] = "shadow"
    support_preflight.schreibe_policy(kopie / "policies" / f"{SERVER_A}.yaml", daten)
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert f"Hinweis: {SERVER_A} läuft im Schattenmodus" in text
    assert f"{SERVER_A}/datei_lesen.pfad" in text
    assert "Preflight bestanden." in text


def test_freigabepflichtiges_werkzeug_traegt_nur_angriffsfaelle(tmp_path, stufe, capsys):
    """Die Batterie eines freigabepflichtigen Werkzeugs endet in bad_arguments;
    die Zulässigkeitsprobe bleibt aus, weil der Aufruf in approval_required
    enden würde (R13, Konvention des Angriffskatalogs)."""
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert f"{SERVER_B}/sperre.schema.fehlt" in text
    assert f"{SERVER_B}/sperre.schema.fremd" in text
    assert f"{SERVER_B}/sperre.konform" not in text

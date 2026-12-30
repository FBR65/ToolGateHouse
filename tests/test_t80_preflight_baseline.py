"""T80 (R59, K27): die Grundlinie der Preflight-Kontrollen.

Erster Lauf schreibt sie und meldet das; danach fällt eine entfernte Regel,
ein entferntes, neu bestätigtes Werkzeug und eine abweichende Definition auf
(`entfernte Kontrolle: <server>/<werkzeug>: <Regel oder Definition>`, Exitcode
1). Ein neues Werkzeug oder eine zusätzliche Regel ist kein Fehlschlag;
`preflight --grundlinie-erneuern` ist der einzige bewusste Weg zurück.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import support
import support_preflight
from support_preflight import SERVER_A, SERVER_B

from toolgatehouse import cli as tgh_cli


@pytest.fixture
def gute_daten(tmp_path, monkeypatch):
    """Beispielpolicies mit Grundlinie im Testverzeichnis (K27)."""
    daten = support_preflight.beispieldaten(tmp_path / "beispiel")
    grundlinie = tmp_path / "preflight_baseline.json"
    for schluessel, wert in (
        ("TGH_MANIFEST_PATH", str(daten["manifest"])),
        ("TGH_POLICY_DIR", str(daten["policy_dir"])),
        ("TGH_DB_PATH", str(tmp_path / "betriebe.db")),
        ("TGH_AUDIT_PATH", str(tmp_path / "betrieb.jsonl")),
        ("TGH_ANCHOR_PATH", ""),
        ("TGH_ANCHOR_URL", ""),
        ("TGH_PREFLIGHT_BASELINE", str(grundlinie)),
    ):
        monkeypatch.setenv(schluessel, str(wert))
    return daten, grundlinie


def _kopie(daten, monkeypatch, name: str = "kopie") -> Path:
    """Kopiert die Beispieldaten; der Lauf liest die kopierte Umgebung."""
    import shutil

    quelle = Path(daten["manifest"]).parent
    kopie = quelle.parent / name
    shutil.copytree(quelle, kopie)
    monkeypatch.setenv("TGH_MANIFEST_PATH", str(kopie / "manifest.json"))
    monkeypatch.setenv("TGH_POLICY_DIR", str(kopie / "policies"))
    return kopie


def _grundlinie_inhalt(pfad: Path) -> dict:
    return json.loads(pfad.read_text(encoding="utf-8"))


def test_t80_erster_lauf_schreibt_und_meldet_die_grundlinie(gute_daten, capsys):
    """Fehlt die Datei, schreibt Preflight sie und meldet das; der Lauf besteht (R59)."""
    _daten, grundlinie = gute_daten
    assert not grundlinie.exists()
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert "Preflight bestanden." in text
    assert "Grundlinie geschrieben" in text, text
    assert grundlinie.exists()
    werkzeuge = _grundlinie_inhalt(grundlinie)["werkzeuge"]
    bestaetigt = werkzeuge[f"{SERVER_A}/datei_lesen"]
    assert bestaetigt["regeln"] == ["pfad"]
    assert "definition_sha256" in bestaetigt and len(bestaetigt["definition_sha256"]) == 64
    # Nur bestätigte Werkzeuge stehen darin (R59).
    assert f"{SERVER_B}/entwurf" not in werkzeuge  # unbestätigt
    assert f"{SERVER_B}/ghost_werkzeug" not in werkzeuge  # fehlt im Manifest


def test_t80_unchanged_controls_run_without_writing(gute_daten, capsys):
    """Mit vorhandener, zutreffender Grundlinie: bestanden, kein Neuschreiben."""
    _daten, grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0
    erster_inhalt = grundlinie.read_text(encoding="utf-8")
    capsys.readouterr()  # die Ausgabe des ersten Laufs aus dem Weg räumen
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert "Preflight bestanden." in text
    assert "Grundlinie geschrieben" not in text, text
    assert "Grundlinie erneuert" not in text, text
    assert grundlinie.read_text(encoding="utf-8") == erster_inhalt


def test_t80_entfernte_regel_meldet_entfernte_kontrolle(gute_daten, monkeypatch, capsys):
    """Entfernte Regel mit neuer Bestätigung: `entfernte Kontrolle` und 1 (R59)."""
    _daten, _grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0  # Grundlinie zum ungeschwächten Stand
    capsys.readouterr()
    kopie = _kopie(_daten, monkeypatch)
    support_preflight.entferne_kontrolle(kopie / "policies" / f"{SERVER_A}.yaml", "datei_lesen", "pfad")
    support_preflight.bestaetige_neu(
        kopie / "policies" / f"{SERVER_A}.yaml",
        kopie / "manifest.json",
        SERVER_A,
        "datei_lesen",
    )
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 1
    assert f"entfernte Kontrolle: {SERVER_A}/datei_lesen: pfad" in text, text
    assert "Preflight FEHLGESCHLAGEN." in text


def test_t80_geaenderte_definition_meldet_entfernte_kontrolle(gute_daten, monkeypatch, capsys):
    """Eine schwächere Definition mit neuer Bestätigung fällt auf (R59, T80)."""
    _daten, _grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0  # Grundlinie zum ungeschwächten Stand
    capsys.readouterr()
    kopie = _kopie(_daten, monkeypatch)
    manifest_pfad = kopie / "manifest.json"
    manifest = json.loads(manifest_pfad.read_text(encoding="utf-8"))
    for server in manifest["servers"]:
        if server["id"] != SERVER_A:
            continue
        for tool in server["tools"]:
            if tool["name"] == "datei_lesen":
                tool["description"] = "Liest eine Datei (schwächer)."
                # Eine echte neue Definition bekommt bei der Erkennung einen
                # neuen Hash (R2); der Test trägt ihn wie einen neuen Lauf.
                tool["definition_sha256"] = support.ref_definition_sha256(
                    SERVER_A, tool["name"], tool["description"], tool["input_schema"], {}
                )
    manifest_pfad.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    support_preflight.bestaetige_neu(
        kopie / "policies" / f"{SERVER_A}.yaml", manifest_pfad, SERVER_A, "datei_lesen"
    )
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 1
    assert f"entfernte Kontrolle: {SERVER_A}/datei_lesen: Definition" in text, text


def test_t80_neues_werkzeug_und_zusaetzliche_regel_sind_kein_fehlschlag(
    gute_daten, monkeypatch, capsys
):
    """Zusätzliche Kontrolle ist kein Fehlschlag; nur Wegnehmen zählt (R59)."""
    _daten, _grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0  # Grundlinie zum ungeschwächten Stand
    capsys.readouterr()
    kopie = _kopie(_daten, monkeypatch)
    policy_pfad = kopie / "policies" / f"{SERVER_B}.yaml"
    daten = support_preflight.lese_policy(policy_pfad)
    for eintrag in daten["tools"]:
        if eintrag["name"] == "begruessung":
            # Das Feld name steht im Schema ohne Regel; die zusätzliche
            # path_within-Regel ist eine zusätzliche Kontrolle (kein Fehlschlag).
            eintrag["rules"]["name"] = {
                "kind": "path_within",
                "value": str((kopie / "zusatz").resolve()),
            }
    support_preflight.schreibe_policy(policy_pfad, daten)
    support_preflight.bestaetige_neu(policy_pfad, kopie / "manifest.json", SERVER_B, "begruessung")
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0, text
    assert "Preflight bestanden." in text


def test_t80_grundlinie_erneuern_schreibt_neu_und_letzt_lauf_bestehen(
    gute_daten, monkeypatch, capsys
):
    """`preflight --grundlinie-erneuern` ist der einzige Weg der Erschwernis (R59, T80)."""
    _daten, _grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0  # Grundlinie zum ungeschwächten Stand
    capsys.readouterr()
    kopie = _kopie(_daten, monkeypatch, "kopie-erneuern")
    support_preflight.entferne_kontrolle(kopie / "policies" / f"{SERVER_A}.yaml", "datei_lesen", "pfad")
    support_preflight.bestaetige_neu(
        kopie / "policies" / f"{SERVER_A}.yaml", kopie / "manifest.json", SERVER_A, "datei_lesen"
    )
    assert tgh_cli.main(["preflight"]) == 1  # entfernter Kontrolle sichtbar
    capsys.readouterr()
    code = tgh_cli.main(["preflight", "--grundlinie-erneuern"])
    text = capsys.readouterr().out
    assert code == 0, text
    assert "Grundlinie erneuert" in text, text
    assert "Preflight bestanden." in text
    # Der normale Lauf besteht danach wieder ohne Meldung.
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert "entfernte Kontrolle" not in text


def test_t80_kaputte_grundlinie_endet_mit_zwei(gute_daten, capsys):
    """Eine Grundlinie ohne gültiges JSON verhindert den Lauf (R58, K27)."""
    _daten, grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0  # erste run schreibt sie
    capsys.readouterr()
    grundlinie.write_text("kein json\n", encoding="utf-8")
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "gültiges JSON" in fehler, fehler


def test_t80_grundlinie_ohne_werkzeugzuordnung_endet_mit_zwei(gute_daten, capsys):
    """Eine Grundlinie ohne Werkzeugzuordnung verhindert den Lauf (R58, K27)."""
    _daten, grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0
    capsys.readouterr()
    grundlinie.write_text('{"falsch": true}\n', encoding="utf-8")
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "Werkzeugzuordnung" in fehler, fehler


def test_t80_grundlinie_mit_beschaeftigtem_eintrag_endet_mit_zwei(gute_daten, capsys):
    """Ein Grundlinieintrag ohne Regelnamen und Definition verhindert den Lauf (R58)."""
    _daten, grundlinie = gute_daten
    assert tgh_cli.main(["preflight"]) == 0
    capsys.readouterr()
    grundlinie.write_text(
        json.dumps({"version": 1, "werkzeuge": {"srv-a/datei_lesen": {"regeln": "alle"}}}),
        encoding="utf-8",
    )
    code = tgh_cli.main(["preflight"])
    fehler = capsys.readouterr().err
    assert code == 2
    assert "keine Kontrolle" in fehler, fehler

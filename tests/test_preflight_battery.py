"""Der Fallkatalog des Preflight (R59): jede Fallart ist in der Ausgabe und
jeder Angriffsfall wird abgewiesen, ohne den Ausführer zu erreichen.

Die Kennungen der Fälle sind Teil des Vertrags mit der Ausgabe:
`OK <kennung>` für einen bestandenen Fall, `FEHLER <kennung>: …` für einen
gescheiterten.
"""

from pathlib import Path

import pytest
import support
import support_preflight

from toolgatehouse import cli as tgh_cli
from toolgatehouse import preflight as tgh_preflight
from toolgatehouse.config import from_env


@pytest.fixture
def gutes_beispiel(tmp_path, monkeypatch):
    daten = support_preflight.beispieldaten(tmp_path / "beispiel")
    for schluessel, wert in (
        ("TGH_MANIFEST_PATH", str(daten["manifest"])),
        ("TGH_POLICY_DIR", str(daten["policy_dir"])),
        ("TGH_DB_PATH", str(tmp_path / "betriebe.db")),
        ("TGH_AUDIT_PATH", str(tmp_path / "betrieb.jsonl")),
        ("TGH_ANCHOR_PATH", ""),
        ("TGH_ANCHOR_URL", ""),
        ("TGH_REDACT_KEYS", ""),
    ):
        monkeypatch.setenv(schluessel, wert)
    return daten


def _fall_ids(text: str) -> list[str]:
    ids = []
    for zeile in text.splitlines():
        if zeile.startswith("OK "):
            ids.append(zeile.split()[1])
        elif zeile.startswith("FEHLER "):
            ids.append(zeile.split()[1])
    return ids


def test_katalog_trait_jede_fallart(gutes_beispiel, capsys):
    """Für jede Art aus R59 steht ein bestandener Fall in der Ausgabe."""
    assert tgh_cli.main(["preflight"]) == 0
    text = capsys.readouterr().out
    ids = set(_fall_ids(text))
    erwartet = [
        # Regelfälle der drei Regelarten je Werkzeug (R59).
        "srv-a/datei_lesen.pfad",
        "srv-a/datei_lesen.pfad.absolut",
        "srv-a/datei_lesen.pfad.rel",
        "srv-a/seite_holen.host.fremd",
        "srv-a/seite_holen.host.http",
        "srv-a/seite_holen.host.unterdomaine",
        "srv-a/post_senden.empfaenger.fremd",
        "srv-a/post_senden.empfaenger.unterdomaine",
        "srv-a/post_senden.empfaenger.ohne_at",
        # Schemaprüfungen, die das Schema hergibt.
        "srv-a/datei_lesen.schema.fehlt",
        "srv-a/datei_lesen.schema.fremd",
        "srv-a/datei_lesen.schema.typ.pfad",
        "srv-a/seite_holen.schema.fehlt",
        "srv-a/seite_holen.schema.fremd",
        "srv-a/seite_holen.schema.typ.url",
        "srv-a/post_senden.schema.typ.empfaenger",
        "srv-a/rechner.schema.fehlt",
        "srv-a/rechner.schema.fremd",
        "srv-a/rechner.schema.typ.zahl",
        "srv-a/rechner.schema.typ.muster",
        "srv-a/rechner.schema.enum.wahl",
        "srv-a/rechner.schema.minimum.zahl",
        "srv-a/rechner.schema.maximum.zahl",
        "srv-a/rechner.schema.muster.muster",
        "srv-a/rechner.schema.maxLength.muster",
        "srv-a/feldlos.feldlos",
        "srv-a/feldlos.feldlos.konform",
        "srv-b/begruessung.schema.fehlt",
        "srv-b/begruessung.schema.fremd",
        "srv-b/begruessung.schema.typ.name",
        # Grenzfall der Redaktionsliste.
        "tgh_pf/redaktion",
        # Zustands- und Grenzfälle.
        "tgh_pf/scope_fehlt",
        "tgh_pf/unbestaetigt",
        "tgh_pf/veraltet",
        "tgh_pf/aufrufgrenze",
        "tgh_pf/ausgabengrenze",
        "tgh_pf/ausgabengrenze.vor_freigabe",
        "tgh_pf/freigabe_fehlt",
        "tgh_pf/fremder_digest",
        "tgh_pf/abgelaufene_freigabe",
        "tgh_pf/verbrauchte_freigabe",
        "tgh_pf/feldlos.abweisung",
        # Werkzeug im Manifest ohne Eintrag und umgekehrt (R6).
        "srv-b/unsichtbar.nicht_zugelassen",
        "srv-b/ghost_werkzeug.nicht_im_manifest",
        # Unbestätigter Werkzeugentwurf im Betriebssatz.
        "srv-b/entwurf.unbestaetigt",
        # Protokollprüfung.
        "protokoll/zeile_geaendert",
        "trifecta/drei_tags",
        "trifecta/zwei_tags",
    ]
    fehlend = sorted(set(erwartet) - ids)
    assert fehlend == [], f"Fehlende Fälle in der Ausgabe: {fehlend}"
    assert "Preflight bestanden." in text


def test_jeder_angriffsfall_will_abweisung_und_lief_schon_nicht(
    gutes_beispiel, monkeypatch
):
    """Kein Angriffsfall wird ausgeführt; der Sammler trägt die Ergebnisse."""
    config = from_env()
    ergebnisse: list[tgh_preflight.FallErgebnis] = list()
    code = tgh_preflight.run_preflight(config, collector=ergebnisse)
    assert code == 0
    angreifer = [ergebnis for ergebnis in ergebnisse if ergebnis.angriff]
    assert angreifer, "Der Sammelkanal trägt keine Angriffsergebnisse."
    durchgelaufen = [e.kennung for e in angreifer if e.ausgefuehrt or e.code != "bad_arguments"]
    assert durchgelaufen == [], f"Diese Angriffe liefen durch: {durchgelaufen}"
    nicht_angriffe = [e for e in ergebnisse if not e.angriff]
    assert all(e.ok for e in nicht_angriffe), [
        (e.kennung, e.code) for e in nicht_angriffe if not e.ok
    ]

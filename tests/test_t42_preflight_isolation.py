"""T42: Preflight-Isolation (R59) — keiner der Betriebspfade und kein
Freigabedienst wird benutzt, `TGH_ANCHOR_URL` wird nie erreicht.

Der Prüfstand setzt alle Betriebspfade auf vorbefüllte Dateien und beide
Dienstadressen; der Lauf muss sie unangerührt lassen. Kontakte über httpx
(httpx.post, httpx.get, httpx.Client) werden durch Wächter aufgezeichnet:
ein einziger Ruf fällt die Prüfung.
"""

import json
import sqlite3
from pathlib import Path

import httpx
import pytest
import support_preflight

from toolgatehouse import cli as tgh_cli
from toolgatehouse.config import from_env


@pytest.fixture
def betriebsumgebung(tmp_path, monkeypatch):
    """Vorbefüllte Betriebsdateien; der Preflight darf sie nicht anrühren."""
    daten = support_preflight.beispieldaten(tmp_path / "beispiel")
    betrieb = tmp_path / "betrieb"
    betrieb.mkdir()
    db = betrieb / "toolgatehouse.db"
    verbindung = sqlite3.connect(db)
    verbindung.execute("CREATE TABLE betrieb (x INTEGER)")
    verbindung.execute("INSERT INTO betrieb VALUES (7)")
    verbindung.commit()
    verbindung.close()
    protokoll = betrieb / "audit.jsonl"
    protokoll.write_text('{"seq": 1, "betrieb": true}\n', encoding="utf-8")
    anker = betrieb / "anchor.jsonl"
    anker.write_text('{"seq": 1}\n', encoding="utf-8")
    werte = {
        "TGH_MANIFEST_PATH": str(daten["manifest"]),
        "TGH_POLICY_DIR": str(daten["policy_dir"]),
        "TGH_DB_PATH": str(db),
        "TGH_AUDIT_PATH": str(protokoll),
        "TGH_ANCHOR_PATH": str(anker),
        "TGH_ANCHOR_URL": "http://127.0.0.1:9/",  # ein Ruf wäre sichtbar
        "TGH_APPROVAL_URL": "http://127.0.0.1:10/",
        "TGH_APPROVAL_TOKEN": "",
        "TGH_SERVERS_FILE": "",
        # K27: die Grundlinie liegt im Prüfstand; sie bleibt die einzige
        # Datei, die der Preflight außerhalb des Wegwerfverzeichnisses schreibt.
        "TGH_PREFLIGHT_BASELINE": str(tmp_path / "preflight_baseline.json"),
    }
    for schluessel, wert in werte.items():
        monkeypatch.setenv(schluessel, wert)
    return {"db": db, "protokoll": protokoll, "anker": anker, "grundlinie": tmp_path / "preflight_baseline.json"}


@pytest.fixture
def httpx_waechter(monkeypatch):
    """Zeichnet jeden httpx-Ruf auf; der Test verlangt eine leere Liste."""
    rufe: list[str] = []

    def post(*args, **kwargs):
        rufe.append("post")

    def get(*args, **kwargs):
        rufe.append("get")

    class WaechterClient:
        def __init__(self, *args, **kwargs):
            rufe.append("client")

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(httpx, "get", get)
    monkeypatch.setattr(httpx, "Client", WaechterClient)
    return rufe


def test_t42_benutzt_keine_betriebsablagen_und_dienste(
    tmp_path, betriebsumgebung, monkeypatch, httpx_waechter, capsys
):
    db_vorher = betriebsumgebung["db"].read_bytes()
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    # Kein Kontakt über httpx.
    assert httpx_waechter == []
    # Die Grundlinie ist entstanden — die einzige Schreibung außerhalb der
    # Ersatzdateien (K27, T42); die Werkzeuge der Beispieldaten stehen darin.
    assert betriebsumgebung["grundlinie"].exists()
    grund = json.loads(betriebsumgebung["grundlinie"].read_text(encoding="utf-8"))
    assert "srv-a/datei_lesen" in grund["werkzeuge"]
    # Betriebsdateien unverändert; es entsteht keine WAL/SHM daneben (R57).
    assert betriebsumgebung["db"].read_bytes() == db_vorher
    for name in ("toolgatehouse.db-wal", "toolgatehouse.db-shm"):
        assert not (betriebsumgebung["db"].parent / name).exists()
    assert (
        betriebsumgebung["protokoll"].read_text(encoding="utf-8")
        == '{"seq": 1, "betrieb": true}\n'
    )
    assert betriebsumgebung["anker"].read_text(encoding="utf-8") == '{"seq": 1}\n'
    # Die Ersatzdateien sind aufgeräumt; die Meldung nennt den Weg.
    assert "Ersatzdateien entfernt:" in text
    weg: Path | None = None
    for zeile in text.splitlines():
        if zeile.startswith("Ersatzdateien entfernt:"):
            weg = Path(zeile.split(":", 1)[1].strip())
    assert weg is not None
    assert weg is None or not weg.exists()


def test_t42_leert_tgh_anchor_url_bleibt_unbenutzt(
    betriebsumgebung, monkeypatch, httpx_waechter, capsys
):
    """`TGH_ANCHOR_URL` ist gesetzt; der Lauf endet ohne jeden Ruf."""
    config = from_env()
    assert config.anchor_url == "http://127.0.0.1:9/"
    code = tgh_cli.main(["preflight"])
    assert code == 0
    assert httpx_waechter == []

"""T81 (R1, K28): das Zeitlimit der Erkennung je Server für Verbindung und
`tools/list` — ein echter stdio-Server, der verbindet und nie antwortet, und
ein Server, der gar nicht verbindet; in beiden Fällen Exitcode 2, deutsche
Meldung mit Server-ID, weder Manifest noch Entwurf neu geschrieben, der
stdio-Unterprozess nachher beendet.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import support
import support_discover

from toolgatehouse import cli as tgh_cli
from toolgatehouse import discover as tgh_discover
from toolgatehouse.core import Manifest  # noqa: F401 — lesbarer Bezug auf T3

HANGEND = "import time; time.sleep(30)"


def _umgebung(tmp_path: Path, sekunden: float, *, fehlerhaft: bool = False):
    """Serverliste mit einem stdio-Server, der nie antwortet (oder fehlt)."""
    config = support.read_config(tmp_path, discover_timeout_s=sekunden)
    kommando = sys.executable if not fehlerhaft else "/tgh/pfad-ohne-server"
    support_discover.servers_file(
        config.servers_file,
        [support_discover.stdio_entry("srv-hang", kommando)],
    )
    return config


def _proc_liste_nennt(kommando: str) -> bool:
    """Steht ein Prozess mit genau diesem Kommando im /proc-Baum?"""
    for pfad in Path("/proc").iterdir():
        if not pfad.name.isdigit():
            continue
        try:
            argv = (pfad / "cmdline").read_bytes().replace(b"\x00", b" ")
        except OSError:
            continue
        if kommando in argv.decode("utf-8", errors="ignore"):
            return True
    return False


def test_t81_hangender_server_endet_mit_zeitlimit(tmp_path: Path):
    """Verbindung steht, `tools/list` antwortet nicht: Ende mit Exitcode 2."""
    config = _umgebung(tmp_path, 0.5)
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"servers": [{"id": "srv-alt"}]}\n', encoding="utf-8")
    vorher = manifest.read_bytes()
    assert not _proc_liste_nennt(HANGEND)
    with pytest.raises(tgh_discover.DiscoveryError) as aufregung:
        tgh_discover.run_discovery(config)
    fehler = str(aufregung.value)
    assert "srv-hang" in fehler, fehler
    assert "Zeitlimit" in fehler, fehler
    # Weder Manifest noch Entwurf neu geschrieben (R1).
    assert manifest.read_bytes() == vorher
    assert not (tmp_path / "policies" / "srv-hang.draft.yaml").exists()
    # Der gestartete stdio-Unterprozess ist danach beendet (K28).
    assert not _proc_liste_nennt(HANGEND), "der hängende Server läuft noch"


def test_t81_nicht_verbindender_server_endet_mit_meldung(tmp_path: Path):
    """Eine Server-ID aus der Liste, deren Kommando nicht existiert, nennt die ID."""
    config = _umgebung(tmp_path, 5, fehlerhaft=True)
    with pytest.raises(Exception) as aufregung:
        tgh_discover.run_discovery(config)
    fehler = str(aufregung.value)
    assert "srv-hang" in fehler, fehler
    assert config.manifest_path == str(tmp_path / "manifest.json")
    assert not Path(config.manifest_path).exists()


def test_t81_cli_endet_mit_zwei_und_deutscher_meldung(
    tmp_path: Path, monkeypatch, capsys
):
    """Der CLI-Weg: `toolgatehouse discover` endet mit Exitcode 2, Meldung mit ID."""
    config = _umgebung(tmp_path, 0.5)
    for schluessel, wert in (
        ("TGH_SERVERS_FILE", config.servers_file),
        ("TGH_MANIFEST_PATH", config.manifest_path),
        ("TGH_POLICY_DIR", config.policy_dir),
        ("TGH_DISCOVER_TIMEOUT_S", "1"),
        ("TGH_ANCHOR_PATH", ""),
        ("TGH_ANCHOR_URL", ""),
    ):
        monkeypatch.setenv(schluessel, str(wert))
    code = tgh_cli.main(["discover"])
    text = capsys.readouterr().err
    assert code == 2
    assert "srv-hang" in text, text
    assert "Zeitlimit" in text, text
    assert not Path(config.manifest_path).exists()
    assert not (tmp_path / "policies" / "srv-hang.draft.yaml").exists()

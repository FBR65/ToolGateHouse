"""T69 (R47): `preflight` und die CLI-Kommandos der Ankerfreiliste laufen
ohne jedes Ankerziel (`discover`-Anteil: test_t67_only_listed_servers).
"""

import hashlib

import pytest
import support
import support_preflight

from toolgatehouse import cli as tgh_cli
from toolgatehouse.store import Store


@pytest.fixture
def ohne_anker(tmp_path, monkeypatch):
    daten = support_preflight.beispieldaten(tmp_path / "beispiel")
    config = support.read_config(
        tmp_path,
        manifest_path=str(daten["manifest"]),
        policy_dir=str(daten["policy_dir"]),
        anchor_path="",
        anchor_url="",
    )
    for schluessel in ("TGH_ANCHOR_PATH", "TGH_ANCHOR_URL"):
        monkeypatch.delenv(schluessel, raising=False)
    for schluessel, wert in (
        ("TGH_DB_PATH", config.db_path),
        ("TGH_POLICY_DIR", config.policy_dir),
        ("TGH_MANIFEST_PATH", config.manifest_path),
        ("TGH_SERVERS_FILE", config.servers_file),
        ("TGH_AUDIT_PATH", config.audit_path),
        ("TGH_APPROVAL_TOKENS_FILE", config.approval_tokens_file),
        ("TGH_PREFLIGHT_BASELINE", str(tmp_path / "preflight_baseline.json")),
    ):
        monkeypatch.setenv(schluessel, wert)
    return config


def test_t69_preflight_laeuft_ohne_ankerziel(ohne_anker, capsys):
    """Kein Ankerziel gesetzt: der Lauf endet mit 0 und deutscher Meldung."""
    code = tgh_cli.main(["preflight"])
    text = capsys.readouterr().out
    assert code == 0
    assert "Preflight bestanden." in text


def test_t69_kommandos_laufen_ohne_ankerziel(tmp_path, ohne_anker, capsys):
    """session/token/status/confirm/verify/drop enden mit 0 ohne Ankerziel."""
    # Ein Anfragedatensatz für approval drop; die Ablage läuft ohne Ankerziel.
    lager = Store(ohne_anker.db_path)
    try:
        lager.ensure_schema()
        anfrage = lager.create_or_get_request(
            digest="d" * 32,
            subject="pruefer",
            server="srv-a",
            tool="datei_lesen",
            args_redacted="{}",
            args_sha256="a" * 64,
            request_reason="Prüfstand",
            now_iso="2026-12-30T10:00:00Z",
        )
        kennung = anfrage[0].id
    finally:
        lager.close()

    # Ein Protokollstand-In: audit verify liest die Betriebsdatei (T21, ST1).
    (tmp_path / "audit.jsonl").touch()
    assert tgh_cli.main(["policy", "status", "srv-a"]) == 0
    assert tgh_cli.main(["policy", "confirm", "srv-a", "datei_lesen"]) == 0
    code_session = tgh_cli.main(
        ["session", "add", "--subject", "pruefer", "--scopes", "srv-a:datei_lesen",
         "--max-calls", "5", "--spend-limit", "10"]
    )
    assert code_session == 0
    token = capsys.readouterr().out.strip().splitlines()[-1]
    assert len(token) == 64
    ablage = hashlib.sha256(token.encode("utf-8")).hexdigest()
    lager = Store(ohne_anker.db_path)
    try:
        sitzung = lager.get_session_by_token_sha(ablage)
        assert sitzung is not None
        sitzungs_kennung = sitzung.id
    finally:
        lager.close()
    assert tgh_cli.main(["session", "revoke", sitzungs_kennung]) == 0
    assert tgh_cli.main(["approval", "drop", kennung]) == 0
    assert tgh_cli.main(["audit", "verify"]) == 0
    assert tgh_cli.main(["token", "add", "--subject", "pruefer", "--role", "read"]) == 0

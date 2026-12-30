"""T25-Erweiterung (R49): Ankerfehler nach `denied`, `consume_failed` und
`session_start` — die Zeile bleibt allein, keine Schliesszeile, nichts läuft,
der Aufruf endet mit `audit_failed`; `audit verify --anchor` meldet die Lücke.

Echte Fälle: der HTTP-Anker hängt ab einer Eintragsnummer, bzw. die echte
Kette mit FaultySink bricht an der Zeilenart ab.
"""

from __future__ import annotations

from pathlib import Path

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    FakeApprovals,
    make_gateway,
    make_session,
    make_store,
)
from test_t25_anchor_timeout import start_server  # derselbe echte Anker-Server

from toolgatehouse import audit as tgh_audit


def test_t25_session_start_line_stays_alone_when_anchor_hangs(tmp_path: Path):
    """Der Anker hängt schon beim ersten POST: die session_start-Zeile bleibt
    allein, es folgt keine Schliesszeile, nichts läuft (R49)."""
    url, httpd, _handler = start_server(delay_s=1.0, slow_from_n=1)
    try:
        config = support.read_config(
            tmp_path, anchor_path="", anchor_url=url, anchor_timeout_s=0.2
        )
        executor = support.SpyExecutor(result={"x": 1})
        gateway = make_gateway(tmp_path, config=config, executor=executor)
        _, session = make_session(make_store(tmp_path))
        result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
        assert result.ok is False
        assert result.code == "audit_failed"
        assert executor.calls == []  # nichts läuft
        lines = support.read_audit(tmp_path / "audit.jsonl")
        decisions = [line["decision"] for line in lines]
        # Die Zeile bleibt allein: keine Schliesszeile, kein weiterer Eintrag.
        assert decisions == ["session_start"], decisions
        ok, _message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
        assert ok is True  # die Zeile steht in keiner Paarung (R48)
        # Und die fehlende Deckung ist sichtbar (R48).
        ok, message = tgh_audit.verify_anchor(
            str(tmp_path / "audit.jsonl"), url, config.anchor_timeout_s
        )
        assert ok is False
        assert "Eintrag" in message, message
    finally:
        httpd.shutdown()


def test_t25_denied_line_stays_alone_when_anchor_hangs(tmp_path: Path):
    """Ein Ankerfehler nach der Zeile `denied` (not_allowlisted) lässt die
    Zeile allein stehen; der Aufruf endet mit audit_failed (R49)."""
    url, httpd, _handler = start_server(delay_s=1.0, slow_from_n=2)
    try:
        config = support.read_config(
            tmp_path, anchor_path="", anchor_url=url, anchor_timeout_s=0.2
        )
        gateway = make_gateway(tmp_path, config=config, executor=support.SpyExecutor())
        _, session = make_session(make_store(tmp_path))
        result = gateway.call(session, DEFAULT_SERVER, "fremdes_werkzeug", {})
        assert result.ok is False
        assert result.code == "audit_failed", result.text
        lines = support.read_audit(tmp_path / "audit.jsonl")
        decisions = [line["decision"] for line in lines]
        # session_start ging durch, die denied-Zeile bleibt als letzte allein.
        assert decisions == ["session_start", "denied"], decisions
        assert lines[-1]["reason"] == "not_allowlisted"
        ok, _message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
        assert ok is True
        ok, message = tgh_audit.verify_anchor(
            str(tmp_path / "audit.jsonl"), url, config.anchor_timeout_s
        )
        assert ok is False  # die fehlende Deckung der denied-Zeile ist sichtbar
        assert "zutreffenden Eintrag" in message, message
    finally:
        httpd.shutdown()


def test_t25_consume_failed_line_stays_alone_when_anchor_fails(tmp_path: Path):
    """Scheitert der Anker nach consume_failed, bleibt die Zeile allein und der
    Aufruf endet mit audit_failed statt des Freigabecodes (R49)."""

    class LostClient(FakeApprovals):
        def consume(self, request_id: str) -> str:
            self.consumed.append(request_id)
            return "consumed"

    sink = support.FaultySink(
        str(tmp_path / "audit.jsonl"),
        anchor_path=str(tmp_path / "anchor.jsonl"),
        fail_anchor=("consume_failed",),
    )
    gateway = make_gateway(
        tmp_path,
        auditor=sink,
        approvals=LostClient(),
        policies={DEFAULT_SERVER: support.simple_policy(approval=True, cost=0.0)},
        executor=support.SpyExecutor(),
    )
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert result.ok is False
    assert result.code == "audit_failed", result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    decisions = [line["decision"] for line in lines]
    # Auf session_start folgt die consume_failed-Zeile und sonst nichts (R49).
    assert decisions == ["session_start", "consume_failed"], decisions
    assert lines[-1]["request_id"] != ""  # die Anfrage bleibt sichtbar
    ok, _message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
    assert ok is True
    ok, _message = tgh_audit.verify_anchor(
        str(tmp_path / "audit.jsonl"), str(tmp_path / "anchor.jsonl"), 2.0
    )
    assert ok is False  # die fehlende Deckung ist sichtbar (R48, T25)

"""T79 (R11): eine Policy-Datei, die während des Betriebs ungültig wird.

Der nächste Aufruf endet mit `policy_invalid` und einer Zeile `denied`; die
alte Policy gilt nicht weiter; nach Wiederherstellung der Datei läuft ein
Aufruf wieder. Der Nachlader kommt aus `policy.policy_waechter`.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from pathlib import Path

import support
import yaml
from support import DEFAULT_SERVER, DEFAULT_TOOL

from toolgatehouse import audit as tgh_audit
from toolgatehouse import policy as tgh_policy
from toolgatehouse import store as tgh_store
from toolgatehouse.core import Gateway

_DEF = "d" * 64
_CONFIRMED = support.ref_confirmation_sha256(_DEF, "srv1:t1", [], False, 0.0, {})

_GUTE_POLICY = {
    "mode": "enforce",
    "tools": [
        {
            "name": DEFAULT_TOOL,
            "scope": "srv1:t1",
            "tags": [],
            "approval": False,
            "cost": 0,
            "rules": {},
            "confirmed_sha256": _CONFIRMED,
            "confirmed_by": "frank",
            "confirmed_at": "2026-12-30T10:00:00Z",
        }
    ],
}


def _schreibe_policy(pfad: Path, dokument: dict) -> None:
    pfad.parent.mkdir(parents=True, exist_ok=True)
    pfad.write_text(yaml.safe_dump(dokument, sort_keys=False), encoding="utf-8")


def _betriebs_gateway(tmp_path: Path):
    """Kern im Betriebsweg: geladene Objekte plus Nachlader auf die Datei."""
    config = support.read_config(tmp_path)
    policy_dir = tmp_path / "policies"
    policy_pfad = policy_dir / f"{DEFAULT_SERVER}.yaml"
    _schreibe_policy(policy_pfad, _GUTE_POLICY)
    policies = tgh_policy.load_policies(str(policy_dir), [DEFAULT_SERVER])
    nachlader = tgh_policy.policy_waechter(str(policy_dir), [DEFAULT_SERVER])
    executor = support.SpyExecutor(result={"x": 1})
    auditor = tgh_audit.AuditChain(
        str(tmp_path / "audit.jsonl"), anchor_path=str(tmp_path / "anchor.jsonl")
    )
    ablage = tgh_store.Store(str(tmp_path / "sessions.db"))
    ablage.ensure_schema()
    token = secrets.token_hex(32)
    kennung = ablage.create_session(
        subject="bot",
        scopes=("srv1:t1",),
        max_calls=20,
        spend_limit=0.0,
        token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        ttl_s=3600.0,
        now=time.time(),
    )
    sitzung = ablage.get_session(kennung)
    assert sitzung is not None
    gateway = Gateway(
        config=config,
        manifest=support.make_manifest(),
        policies=policies,
        auditor=auditor,
        approvals=support.FakeApprovals(),
        sessions=ablage,
        executor=executor,
        nachlader=nachlader,
    )
    return gateway, executor, policy_pfad, sitzung


def test_t79_invalid_policy_blocks_next_call_until_restored(tmp_path):
    """R11/T79: ungültige Datei → policy_invalid und denied; danach läuft wieder."""
    gateway, executor, policy_pfad, session = _betriebs_gateway(tmp_path)
    erster = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert erster.ok is True
    assert executor.calls == [(DEFAULT_SERVER, DEFAULT_TOOL, {})]

    # Die Datei wird während des Betriebs ungültig.
    policy_pfad.write_text("\n   kein\n- gültiges\n  Yaml: :[", encoding="utf-8")
    zweiter = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert zweiter.ok is False
    assert zweiter.code == "policy_invalid", zweiter.text
    assert executor.calls == [
        (DEFAULT_SERVER, DEFAULT_TOOL, {})
    ], "die alte Policy gilt nicht weiter; nichts läuft"

    # Nach der Wiederherstellung läuft ein Aufruf wieder.
    _schreibe_policy(policy_pfad, _GUTE_POLICY)
    dritter = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert dritter.ok is True
    assert executor.calls == [
        (DEFAULT_SERVER, DEFAULT_TOOL, {}),
        (DEFAULT_SERVER, DEFAULT_TOOL, {}),
    ]

    zeilen = support.read_audit(tmp_path / "audit.jsonl")
    decisions = [zeile["decision"] for zeile in zeilen]
    # Die abgewiesenen Aufrufe tragen die Zeile denied (R43, R49); der erste
    # und der wiederhergestellte Aufruf laufen mit allowed/tool_result.
    assert decisions == [
        "session_start",
        "allowed",
        "tool_result",
        "evidence",
        "denied",
        "allowed",
        "tool_result",
        "evidence",
    ], decisions
    abgewiesen = zeilen[4]
    assert abgewiesen["reason"] == "policy_invalid"
    ok, message = tgh_audit.verify_chain(str(tmp_path / "audit.jsonl"))
    assert ok is True, message


def test_t79_policy_file_deleted_during_operation(tmp_path):
    """R11: eine gelöschte Policy-Datei ist eine Änderung; der Aufruf endet
    danach mit policy_missing bis eine Datei wieder existiert."""
    gateway, _executor, policy_pfad, session = _betriebs_gateway(tmp_path)
    erster = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert erster.ok is True
    policy_pfad.unlink()
    zweiter = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert zweiter.ok is False
    assert zweiter.code == "policy_missing", zweiter.text
    zeilen = support.read_audit(tmp_path / "audit.jsonl")
    assert zeilen[-1]["decision"] == "denied"
    assert zeilen[-1]["reason"] == "policy_missing"


def test_t79_broken_nachlader_fails_closed(tmp_path, monkeypatch):
    """R11 fail-closed: ein Nachlader, der nicht liefert, beendet den Aufruf
    mit policy_invalid und einer Zeile denied."""
    gateway, executor, _policy_pfad, session = _betriebs_gateway(tmp_path)

    def kaputt():
        raise OSError("Platte weg")

    monkeypatch.setattr(gateway, "_nachlader", kaputt)
    zweiter = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {})
    assert zweiter.ok is False
    assert zweiter.code == "policy_invalid", zweiter.text
    assert "nachladen" in zweiter.text, zweiter.text
    assert executor.calls == [], "ein gescheiterter Nachladen-Aufruf läuft nicht"
    zeilen = support.read_audit(tmp_path / "audit.jsonl")
    assert zeilen[-1]["decision"] == "denied"
    assert zeilen[-1]["reason"] == "policy_invalid"


def test_t79_waechter_survives_read_errors_and_recovers(tmp_path, monkeypatch):
    """policy_waechter: ein Lesefehler verändert die Merker nicht; der nächste
    Abruf versucht es erneut, bis die Datei wieder lesbar ist (R11)."""
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir(parents=True, exist_ok=True)
    policy_pfad = tgh_policy.policy_path(str(policy_dir), DEFAULT_SERVER)
    policy_pfad.write_text("mode: enforce\ntools: []\n", encoding="utf-8")
    lader = tgh_policy.policy_waechter(str(policy_dir), [DEFAULT_SERVER])
    assert lader() is not None  # erster Abruf: der leere Merker lädt frisch
    assert lader() is None  # unverändert
    original = tgh_policy.load_policy

    def kaputt(*args, **kwargs):
        raise OSError("Platte weg")

    monkeypatch.setattr(tgh_policy, "load_policy", kaputt)
    policy_pfad.write_text("mode: shadow\ntools: []\n", encoding="utf-8")
    assert lader() is None  # Lesefehler: Merker zurückgesetzt, kein Abbild
    monkeypatch.setattr(tgh_policy, "load_policy", original)
    # Nach dem Heilen liest der Waechter dieselbe Datei noch einmal, weil der
    # Merker auf dem Stand vor dem Fehler liegt.
    assert lader() is not None
    assert lader() is None

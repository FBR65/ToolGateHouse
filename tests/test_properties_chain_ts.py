"""Eigenschaftstests (hypothesis) zu `ts` nach R43: Format, streigende Folge
und geordnete Rotation in derselben Sekunde (R43, R48, T53).
"""

import itertools
import re
import tempfile
from datetime import datetime
from pathlib import Path

import hypothesis as hyp
import hypothesis.strategies as st
import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store

from toolgatehouse import audit as tgh_audit

_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")


@hyp.settings(max_examples=8, deadline=None)
@hyp.given(n=st.integers(min_value=1, max_value=12))
def test_property_ts_matches_r43_and_rises_strictly(n: int):
    """Je Zeile das Format aus R43 und streigende Folge (R43)."""
    with tempfile.TemporaryDirectory() as raw:
        basis = Path(raw)
        chain = tgh_audit.AuditChain(
            str(basis / "kette.jsonl"), anchor_path=str(basis / "anker.jsonl")
        )
        line = {
            "subject": "prop",
            "session": "s",
            "server": "srv1",
            "tool": "t1",
            "request_id": "",
            "args_redacted": {},
            "result": "",
            "decision": "denied",
            "reason": "missing_scope",
        }
        for _ in range(n):
            chain.write(dict(line))
        stamps = [zeile["ts"] for zeile in support.read_audit(basis / "kette.jsonl")]
        assert len(stamps) == n
        for stamp in stamps:
            assert _TS.match(stamp), stamp
        for vorher, nachher in itertools.pairwise(stamps):
            vorher_dt = datetime.strptime(vorher, "%Y-%m-%dT%H:%M:%S.%fZ")
            nachher_dt = datetime.strptime(nachher, "%Y-%m-%dT%H:%M:%S.%fZ")
            assert nachher_dt > vorher_dt, (vorher, nachher)


@hyp.settings(max_examples=8, deadline=None)
@hyp.given(
    alt=st.integers(min_value=1, max_value=5),
    neu=st.integers(min_value=1, max_value=5),
)
def test_property_rotation_in_same_second_stays_ordered(alt: int, neu: int):
    """Zwei Segmente derselben Uhrzeit bleiben im Anker geordnet (R48, T53)."""
    with tempfile.TemporaryDirectory() as raw:
        basis = Path(raw)
        alt_anker = basis / "anchor-a.jsonl"
        alt_kette = basis / "chain-a.jsonl"
        gateway_alt = make_gateway(
            basis,
            audit_path=alt_kette,
            anchor_path=alt_anker,
            executor=support.SpyExecutor(error=ValueError("alt")),
        )
        _, sitzung = make_session(make_store(basis))
        for _ in range(alt):
            gateway_alt.call(sitzung, DEFAULT_SERVER, DEFAULT_TOOL, {})
        neu_anker = basis / "anchor-b.jsonl"
        neu_kette = basis / "chain-b.jsonl"
        gateway_neu = make_gateway(
            basis,
            audit_path=neu_kette,
            anchor_path=neu_anker,
            executor=support.SpyExecutor(error=ValueError("neu")),
        )
        for _ in range(neu):
            gateway_neu.call(sitzung, DEFAULT_SERVER, DEFAULT_TOOL, {})

        stichwort = "alt"  # beide Segmente unterscheiden sich im Fehlertext
        alt_zeilen = [
            zeile for zeile in support.read_audit(alt_kette) if stichwort in zeile["result"]
        ]
        assert alt_zeilen, "Das alte Segment trägt keine eigenen tool_result-Zeilen."
        erste_neu = support.read_audit(neu_kette)[0]["ts"]
        letzte_alt = alt_zeilen[-1]["ts"]
        assert letzte_alt < erste_neu, (letzte_alt, erste_neu)

        zeilen = [
            line
            for line in alt_anker.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        zeilen += [
            line for line in neu_anker.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        gemischt = basis / "anchor-gemischt.jsonl"
        gemischt.write_text("\n".join(zeilen) + "\n", encoding="utf-8")
        ok, message = tgh_audit.verify_anchor(str(neu_kette), str(gemischt), 2.0)
        assert ok is True, message

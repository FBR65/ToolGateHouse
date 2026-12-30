"""Eigenschaftstests ST2: Digest-Gleichheit, Anzeige-Formeln und Verbrauch (R30, R34, R31)."""

from __future__ import annotations

import hashlib
import shutil
from contextlib import contextmanager
from pathlib import Path
from tempfile import mkdtemp

import support
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from starlette.testclient import TestClient
from support import ref_args_sha256, ref_digest
from support_approval import make_app, make_runtime, post_request

SERVER = support.DEFAULT_SERVER
TOOL = support.DEFAULT_TOOL


@contextmanager
def runtime_env():
    """Laufzeit und TestClient in einem Wegwerfverzeichnis (ohne pytest-Fabriken)."""
    directory = Path(mkdtemp(prefix="tgh-prop-"))
    try:
        runtime = make_runtime(directory)
        app = make_app(runtime)
        page = TestClient(app, follow_redirects=False)
        yield runtime, page
    finally:
        runtime.store.close()
        shutil.rmtree(directory, ignore_errors=True)


@st.composite
def payload_strategy(draw):
    """Zufällige Anfrage-Payloads; Argumente sind Objekte (API1, R29)."""
    args = st.dictionaries(
        st.text(alphabet="abcdefgh", min_size=0, max_size=8),
        st.one_of(
            st.integers(-1000, 1000),
            st.text(alphabet="abcdef123456 ", max_size=40),
            st.lists(st.integers(-50, 50), max_size=5),
            st.floats(allow_nan=False, allow_infinity=False, width=32),
        ),
        max_size=4,
    )
    subject = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=12))
    server = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=12))
    tool = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=12))
    return {"subject": subject, "server": server, "tool": tool, "args": draw(args)}


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=25)
@given(payload_strategy())
def test_property_service_digest_matches_reference_formula(payload):
    """R30: der Digest des Dienstes ist die Referenzformel; args_sha256 ebenso (T26)."""
    with runtime_env() as (_runtime, page):
        body = post_request(page, **payload).json()
        assert body["digest"] == ref_digest(**payload)
        assert body["state"] == "pending"


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=25)
@given(payload_strategy())
def test_property_equal_payloads_share_same_id(payload):
    """R29: gleiche Kennwerte liefern dieselbe Anfrage; der Digest bleibt derselbe (T26)."""
    with runtime_env() as (_runtime, page):
        one = post_request(page, **payload).json()
        two = post_request(page, **payload).json()
        assert one["id"] == two["id"]
        assert one["digest"] == two["digest"]
        assert two["state"] == "pending"


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=25)
@given(st.text(min_size=0, max_size=300))
def test_property_display_hash8_is_sha_of_full_value(value):
    """R34: hash8 ist sha256 des vollen Einzelwertes, gekürzt auf acht Hexzeichen."""
    from toolgatehouse.approval import args_display

    display = args_display({"feld": value})["feld"]
    expected = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    if isinstance(display, dict):
        assert display["hash8"] == expected
        assert display["length"] == len(value)
        if display["redacted"]:
            assert display["value"] == "[redacted]"
        else:
            assert len(value) > 200
    else:
        assert display == value
        assert len(value) <= 200


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=25)
@given(args=st.dictionaries(
    st.text(alphabet="aeghk", min_size=1, max_size=8),
    st.one_of(
        st.integers(-10 ** 6, 10 ** 6),
        st.text(max_size=12),
        st.lists(st.integers(-9, 9), max_size=4),
        st.booleans(),
        st.floats(allow_nan=False, allow_infinity=False, width=32),
    ),
    max_size=4,
))
def test_property_args_sha_matches_reference(args):
    """R30: args_sha256 der Ablage ist die unabhängige Referenzformel."""
    with runtime_env() as (runtime, page):
        body = post_request(page, args=args).json()
        rows = support_rows(runtime)
        assert len(rows) == 1
        assert rows[0][0] == ref_args_sha256(args)
        assert body["digest"] == ref_digest(rows[0][1], rows[0][2], rows[0][3], args)
        assert rows[0][4] == body["digest"]


def support_rows(runtime):
    from support_approval import sqlite_state

    return sqlite_state(
        str(runtime.config.db_path),
        "SELECT args_sha256, subject, server, tool, digest FROM approvals ORDER BY created_at",
    )

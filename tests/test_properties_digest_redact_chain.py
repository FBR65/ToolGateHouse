"""Eigenschaftstests (hypothesis): Digest, Pfadprüfung, Redaktion, Kette (R30, R45, R44-R48)."""

import json
import tempfile
from pathlib import Path

import support
from hypothesis import given, settings
from hypothesis import strategies as st

from toolgatehouse import audit as tgh_audit
from toolgatehouse import core as tgh

# ---------------------------------------------------------------------------
# Digest-Eigenschaften (R30, R8)
# ---------------------------------------------------------------------------

scalars = st.one_of(
    st.integers(min_value=-10**6, max_value=10**6),
    st.text(min_size=1, max_size=20, alphabet="abcXYZ019:-_"),
    st.booleans(),
    st.none(),
)


@st.composite
def arg_maps(draw):
    keys = st.sampled_from(["a", "b", "c", "pfad", "url", "to"])
    chosen = draw(st.lists(keys, min_size=1, max_size=5, unique=True))
    return {key: draw(scalars) for key in chosen}


@given(args=arg_maps(), other_args=arg_maps())
def test_digest_identical_for_identical_args_and_distinct_otherwise(args, other_args):
    d1 = tgh.digest_for("bot", "srv", "tool", args)
    d2 = tgh.digest_for("bot", "srv", "tool", dict(args))
    assert d1 == d2
    assert len(d1) == 32
    if args != other_args:
        d3 = tgh.digest_for("bot", "srv", "tool", other_args)
        assert d1 != d3


@given(args=arg_maps())
def test_digest_and_args_sha_match_the_independent_reference(args):
    d = tgh.digest_for("bot", "srv", "tool", args)
    s = tgh.args_sha256_for(args)
    assert s == support.ref_args_sha256(args)
    assert d == support.ref_digest("bot", "srv", "tool", args)
    assert len(s) == 64 and len(d) == 32


# ---------------------------------------------------------------------------
# Redaktions-Eigenschaften (R45)
# ---------------------------------------------------------------------------

json_values = st.recursive(
    st.one_of(scalars, st.text(min_size=1, max_size=8, alphabet="abc .:-_")),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(min_size=1, max_size=10, alphabet="abcD_"), children, max_size=4),
    ),
    max_leaves=12,
)


@given(value=json_values)
def test_redaction_is_idempotent(value):
    once = tgh.redact_value(value, extra_keys=("card",))
    twice = tgh.redact_value(once, extra_keys=("card",))
    assert once == twice


@given(value=st.text(min_size=201, max_size=600))
def test_long_strings_truncated_to_limit_with_hint(value):
    out = tgh.truncate_text(value, limit=200)
    assert out.startswith(value[:200])
    assert "gekürzt" in out
    assert str(len(value)) in out


# ---------------------------------------------------------------------------
# Pfad- und Empfänger-Eigenschaften (R7 Treffermethoden)
# ---------------------------------------------------------------------------


@st.composite
def paths(draw):
    parts = draw(
        st.lists(
            st.text(min_size=1, max_size=12, alphabet="abcdefgh"),
            min_size=1,
            max_size=5,
        )
    )
    return "/" + "/".join(part for part in parts)


@given(base_path=paths(), sub=paths())
def test_path_within_accepts_inside_and_rejects_outside(base_path, sub):
    inside = base_path + sub
    assert tgh.path_within_ok(inside, base_path) is True
    other = "/etc" + sub
    if other == base_path or other.startswith(base_path + "/") or base_path == "/etc":
        return  # Zufallstreffer der Wortwahl überspringen
    assert tgh.path_within_ok(other, base_path) is False


@given(domain=st.sampled_from(["EXAMPLE.COM", "example.com", "EXAMPLE.com"]))
def test_domain_allow_is_case_insensitive_and_rejects_subdomains(domain):
    assert tgh.domain_allowed(f"user@{domain}", ["example.com"]) is True
    assert tgh.domain_allowed(f"user@sub.{domain}", ["example.com"]) is False


# ---------------------------------------------------------------------------
# Kette: Längen-Eigenschaft und Fälschung (R44, R46, R48)
# ---------------------------------------------------------------------------


@settings(max_examples=8, deadline=None)
@given(n=st.integers(min_value=1, max_value=6))
def test_chain_of_n_lines_verifies_and_tamper_fails(n):
    with tempfile.TemporaryDirectory() as raw:
        base = Path(raw)
        chain = tgh_audit.AuditChain(
            str(base / f"prop-{n}.jsonl"),
            anchor_path=str(base / f"prop-{n}-anchor.jsonl"),
        )
        for i in range(n):
            chain.write(
                {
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
            )
        path = base / f"prop-{n}.jsonl"
        ok, message = tgh_audit.verify_chain(str(path))
        assert ok is True, message
        ok, message = tgh_audit.verify_anchor(
            str(path), str(base / f"prop-{n}-anchor.jsonl"), 2.0
        )
        assert ok is True, message

        # Eine geänderte Zeile in der Mitte macht die Prüfung falsch.
        raw_lines = [
            line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        idx = len(raw_lines) // 2
        entry = json.loads(raw_lines[idx])
        entry["reason"] = "budget"
        raw_lines[idx] = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        path.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
        ok, _message = tgh_audit.verify_chain(str(path))
        assert ok is False

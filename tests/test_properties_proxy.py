"""Eigenschaften der ST4-Helfer: Werkzeugtabelle und Drahtform (hypothesis)."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from toolgatehouse.core import CallResult
from toolgatehouse.proxy import ProxyConfigError

import support_proxy

_SERVER_IDS = st.sampled_from(["srv-a", "srv-b", "s1", "gateway-1", "t"])
_TOOLS = st.sampled_from(["t1", "t2", "probe_one", "lese", "werkzeug9", "x"])


_UNIQUE_PAIRS = st.lists(
    st.tuples(_SERVER_IDS, _TOOLS),
    min_size=1,
    max_size=8,
    unique_by=lambda pair: f"{pair[0]}__{pair[1]}",
)


@given(_UNIQUE_PAIRS)
def test_property_name_table_maps_every_pair_exactly(pairs):
    """Die Tabelle trägt je Paar den Namen `server__tool` und löst ihn zurück."""
    table = support_proxy.build_name_table(pairs)
    assert len(table) == len(set(f"{server}__{tool}" for server, tool in pairs))
    for server, tool in pairs:
        name = f"{server}__{tool}"
        assert table[name] == (server, tool)


@given(_UNIQUE_PAIRS)
def test_property_name_table_binds_names_injectively(pairs):
    """Verschiedene Paare ergeben verschiedene Namen; keine Vergessung (R53)."""
    table = support_proxy.build_name_table(pairs)
    assert sorted(f"{server}__{tool}" for server, tool in pairs) == sorted(table)


def test_property_name_table_refuses_duplicates():
    """Doppelt vergebene Namen enden in einer deutschen Verweigerung."""
    try:
        support_proxy.build_name_table([("s-x", "t1"), ("s-x", "t1")])
    except ProxyConfigError:
        pass
    else:
        raise AssertionError("Die doppelte Vergabe ist nicht abgebrochen.")


@given(
    code=st.sampled_from(
        [
            "not_allowlisted",
            "policy_missing",
            "missing_scope",
            "unconfirmed",
            "approval_required",
            "store_busy",
        ]
    ),
    ground=st.text(min_size=1, max_size=60),
)
def test_property_wire_rejection_keeps_code_and_ground(code, ground):
    """Je Abweisungscode trägt die Drahtform `Code: Grund` als isError (R52)."""
    result = CallResult(ok=False, code=code, text=ground)
    wire = support_proxy.wire_result(result)
    assert wire.is_error is True
    assert wire.content[0].text == f"{code}: {ground}"

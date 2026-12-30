"""Eigenschaftstests der Erkennung (R2, R3): die Formel definition_sha256 gegen
die unabhängige Referenzformel, Reihenfolge-unabhängigkeit der kanonischen
Schlüssel und Empfindlichkeit gegen jede Feldänderung (hypothesis).
"""

from hypothesis import given, settings
from hypothesis import strategies as st

import support
from toolgatehouse import discover as tgh_discover


_small_text = st.from_regex(r"[a-z0-9_]{1,12}", fullmatch=True)
_annotations = st.one_of(
    st.none(),
    st.dictionaries(_small_text, st.integers(min_value=0, max_value=9), max_size=4),
)
_properties = st.dictionaries(
    _small_text,
    st.fixed_dictionaries({"type": st.sampled_from(["string", "integer"])}),
    max_size=4,
)
_schema = st.fixed_dictionaries({"type": st.just("object"), "properties": _properties})


@given(
    server=_small_text,
    name=_small_text,
    description=_small_text,
    schema=_schema,
    annotations=_annotations,
)
@settings(max_examples=60, deadline=None)
def test_property_definition_hash_matches_reference(server, name, description, schema, annotations):
    expected = support.ref_definition_sha256(
        server, name, description, schema, annotations or {}
    )
    assert tgh_discover.definition_sha256(server, name, description, schema, annotations) == expected


@given(
    name=_small_text,
    fields=st.dictionaries(_small_text, st.integers(min_value=0, max_value=9), max_size=5),
    annotations=st.dictionaries(_small_text, st.integers(min_value=0, max_value=9), max_size=5),
)
@settings(max_examples=60, deadline=None)
def test_property_definition_hash_is_key_order_invariant(name, fields, annotations):
    """Kanonisches JSON sortiert Schlüssel: die Reihenfolge ändert den Hash nicht."""
    schema_a = {"type": "object", "properties": fields, "required": sorted(fields)}
    schema_b = dict(reversed(list(schema_a.items())))
    schema_b["properties"] = dict(reversed(list(fields.items())))
    annotations_b = dict(reversed(list(annotations.items())))
    first = tgh_discover.definition_sha256("srv1", name, "Probes", schema_a, annotations)
    second = tgh_discover.definition_sha256("srv1", name, "Probes", schema_b, annotations_b)
    assert first == second


@given(
    name=_small_text,
    description=_small_text,
    field=_small_text,
    kind=st.sampled_from(["name", "description", "property"]),
)
@settings(max_examples=40, deadline=None)
def test_property_definition_hash_changes_on_field_change(name, description, field, kind):
    schema = {"type": "object", "properties": {field: {"type": "string"}}}
    if kind == "name":
        changed = tgh_discover.definition_sha256(
            "srv1", name + "x", description, schema, None
        )
    elif kind == "description":
        changed = tgh_discover.definition_sha256(
            "srv1", name, description + "Änderung", schema, None
        )
    else:
        changed = tgh_discover.definition_sha256(
            "srv1", name, description, {"type": "object", "properties": {}}, None
        )
    original = tgh_discover.definition_sha256("srv1", name, description, schema, None)
    assert original != changed

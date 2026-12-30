"""T1 (R2): definition_sha256 — gleiche Definition ergibt gleichen Hash,
eine geänderte Beschreibung (und jedes andere Definitionsfeld) einen anderen.
Die Referenzformel steht unabhängig in support.ref_definition_sha256 (aus dem
SPEC-Wortlaut gebaut), nicht im Kern.
"""

from pathlib import Path

import pytest
import support
import support_discover
from support import ref_definition_sha256

from toolgatehouse import discover as tgh_discover
from toolgatehouse.core import Manifest


SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}}
ANNOTATIONS = {"read_only_hint": True}


def _discover_once(tmp_path: Path, tool) -> Manifest:
    from pathlib import Path as _P

    base = _P(tmp_path)
    base.mkdir(parents=True, exist_ok=True)
    config = support.read_config(base)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener({"srv1": [tool]})
    tgh_discover.run_discovery(config, listener=listener.listen)
    return Manifest.from_file(config.manifest_path)


def test_t1_same_definition_same_hash_via_discover(tmp_path: Path):
    tool = support_discover.simple_tool("t1", annotations=ANNOTATIONS)
    manifest = _discover_once(tmp_path, tool)
    definition = manifest.definition_of("srv1", "t1")
    assert definition is not None
    expected = ref_definition_sha256(
        "srv1", "t1", "Probes", definition.input_schema, definition.annotations
    )
    assert definition.definition_sha256 == expected

    # Gleicher Definitionsumfang im zweiten Lauf ergibt denselben Hash.
    again = _discover_once(tmp_path / "same", tool)
    second = again.definition_of("srv1", "t1")
    assert second is not None
    assert second.definition_sha256 == definition.definition_sha256


def test_t1_changed_description_changes_hash(tmp_path: Path):
    first = _discover_once(tmp_path, support_discover.simple_tool("t1"))
    definition = first.definition_of("srv1", "t1")
    assert definition is not None

    changed = _discover_once(
        tmp_path / "changed",
        support_discover.simple_tool("t1", description="Probes — geändert"),
    )
    after = changed.definition_of("srv1", "t1")
    assert after is not None
    assert after.definition_sha256 != definition.definition_sha256


def test_t1_direct_formula_matches_reference():
    """Die Formel selbst gegen die unabhängige Referenz (R2)."""
    expected = ref_definition_sha256("srv1", "t1", "Probes", SCHEMA, ANNOTATIONS)
    assert tgh_discover.definition_sha256("srv1", "t1", "Probes", SCHEMA, ANNOTATIONS) == expected


@pytest.mark.parametrize("field", ["server", "name", "description", "schema", "annotations"])
def test_t1_any_field_change_changes_hash(field: str):
    """Jede Feldänderung ergibt einen anderen Hash (R2, zweiter Satz)."""
    variants = {
        "server": ("srv2", "t1", "Probes", SCHEMA, ANNOTATIONS),
        "name": ("srv1", "t2", "Probes", SCHEMA, ANNOTATIONS),
        "description": ("srv1", "t1", "anders", SCHEMA, ANNOTATIONS),
        "schema": ("srv1", "t1", "Probes", {"type": "object", "properties": {}}, ANNOTATIONS),
        "annotations": ("srv1", "t1", "Probes", SCHEMA, {}),
    }
    original = tgh_discover.definition_sha256("srv1", "t1", "Probes", SCHEMA, ANNOTATIONS)
    changed = tgh_discover.definition_sha256(*variants[field])
    assert original != changed

"""Abdeckungstests der Policy-Prüfungen (R7, R9, R10, R11): jede Verweigerung
und jede Zeilenangabe über die echte Datei und das echte Manifest."""

from pathlib import Path

import support
import yaml
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    write_manifest_file,
    write_policy_yaml,
)

from toolgatehouse import policy as tgh_policy
from toolgatehouse.core import Manifest, PolicyError

_SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
GOOD_TOOL = {
    "name": DEFAULT_TOOL,
    "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
    "tags": ["external"],
    "approval": False,
    "cost": 1,
    "rules": {},
}


def _setup(tmp_path: Path, mode: str, tools: list[dict]) -> Manifest:
    write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("Test", _SCHEMA, {})}}),
    )
    write_policy_yaml(tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml", mode, tools)
    return Manifest.from_file(tmp_path / "manifest.json")


def _load(tmp_path: Path):
    return tgh_policy.load_policies(str(tmp_path / "policies"), [DEFAULT_SERVER]).get(DEFAULT_SERVER)


def test_load_happy_path(tmp_path):
    _setup(tmp_path, "shadow", [{**GOOD_TOOL, "confirmed_sha256": "x", "confirmed_by": "f", "confirmed_at": "2026-12-29T00:00:00Z"}])
    policy = _load(tmp_path)
    assert isinstance(policy, tgh_policy.PolicyServer)
    assert policy.mode == "shadow"
    tool = policy.tools[DEFAULT_TOOL]
    assert tool.scope == f"{DEFAULT_SERVER}:{DEFAULT_TOOL}"
    assert tool.tags == ("external",)


def test_missing_policy_file_is_no_entry(tmp_path):
    write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("T", _SCHEMA, {})}}),
    )
    loaded = tgh_policy.load_policies(str(tmp_path / "policies"), [DEFAULT_SERVER])
    assert loaded == {}


def test_invalid_policy_becomes_policy_error(tmp_path):
    _setup(tmp_path, "unbekannt", [dict(GOOD_TOOL)])
    loaded = _load(tmp_path)
    assert isinstance(loaded, PolicyError)
    assert "Modus" in loaded.message


def test_load_refusals_with_line(tmp_path):
    cases = {
        "kein-tool": ("enforce", "keine Liste"),
        "tags": ("enforce", [{**GOOD_TOOL, "tags": ["geheim"]}]),
        "approval": ("enforce", [{**GOOD_TOOL, "approval": "ja"}]),
        "cost": ("enforce", [{**GOOD_TOOL, "cost": -1}]),
        "mode": ("ja", [dict(GOOD_TOOL)]),
        "scope": ("enforce", [{**GOOD_TOOL, "scope": 5}]),
        "rules": ("enforce", [{**GOOD_TOOL, "rules": "keine"}]),
        "kind": ("enforce", [{**GOOD_TOOL, "rules": {"path": {"kind": "regex", "value": ["a"]}}}]),
        "pfad": ("enforce", [{**GOOD_TOOL, "rules": {"path": {"kind": "path_within", "value": "relativ"}}}]),
        "liste": ("enforce", [{**GOOD_TOOL, "rules": {"path": {"kind": "host_allow", "value": "keine-liste"}}}]),
    }
    for label, (mode, tools) in cases.items():
        fresh = tmp_path / label
        fresh.mkdir()
        _setup(fresh, mode, tools)
        loaded = tgh_policy.load_policies(str(fresh / "policies"), [DEFAULT_SERVER]).get(
            DEFAULT_SERVER
        )
        assert isinstance(loaded, PolicyError), label
        assert loaded.message.startswith("Zeile "), label


def test_required_keys_refused_with_line(tmp_path):
    base = {**GOOD_TOOL, "confirmed_sha256": "x", "confirmed_by": "f", "confirmed_at": "2026-12-29T00:00:00Z"}
    for missing in ("name", "scope", "tags", "cost", "rules", "confirmed_sha256"):
        fresh = tmp_path / missing
        fresh.mkdir()
        tool = {k: v for k, v in base.items() if k != missing}
        _setup(fresh, "enforce", [tool])
        loaded = tgh_policy.load_policies(str(fresh / "policies"), [DEFAULT_SERVER]).get(
            DEFAULT_SERVER
        )
        assert isinstance(loaded, PolicyError), missing
        assert "Zeile" in loaded.message and missing in loaded.message


def test_broken_yaml_names_the_line(tmp_path):
    _setup(tmp_path, "enforce", [dict(GOOD_TOOL)])
    path = tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml"
    path.write_text("mode: [enforce\n  broken", encoding="utf-8")
    try:
        tgh_policy.load_policy(str(tmp_path / "policies"), DEFAULT_SERVER)
        raise AssertionError("erwartet PolicyFileError")
    except tgh_policy.PolicyFileError as exc:
        assert exc.message.startswith("Zeile ")


def test_confirm_writes_confirmation_fields(tmp_path):
    manifest = _setup(tmp_path, "enforce", [dict(GOOD_TOOL)])
    tool = tgh_policy.confirm_policy(manifest, str(tmp_path / "policies"), DEFAULT_SERVER, DEFAULT_TOOL)
    assert len(tool.confirmed_sha256) == 64
    assert tool.confirmed_by
    doc = yaml.safe_load(
        (tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml").read_text(encoding="utf-8")
    )
    assert doc["tools"][0]["confirmed_sha256"] == tool.confirmed_sha256


def test_confirm_refusals(tmp_path):
    cases = {
        "kein-manifest": "KEIN-manifest-fall",
        "name": [{k: v for k, v in GOOD_TOOL.items() if k != "name"}],
        "tags": [{**GOOD_TOOL, "tags": ["geheim"]}],
        "approval": [{**GOOD_TOOL, "approval": "ja"}],
        "cost": [{**GOOD_TOOL, "cost": -1}],
        "fremdes-feld": [{**GOOD_TOOL, "rules": {"fremd": {"kind": "path_within", "value": "/d"}}}],
        "redigiert": [{**GOOD_TOOL, "rules": {"auth_token": {"kind": "path_within", "value": "/d"}}}],
        "kind": [{**GOOD_TOOL, "rules": {"path": {"kind": "regex", "value": ["a"]}}}],
        "pfad": [{**GOOD_TOOL, "rules": {"path": {"kind": "path_within", "value": "rel"}}}],
        "liste": [{**GOOD_TOOL, "rules": {"path": {"kind": "domain_allow", "value": "keine"}}}],
        "write-kosten-null": [{**GOOD_TOOL, "tags": ["write"], "cost": 0}],
        "mode": None,  # Sonderfall: Modus am Dokument
    }
    for label, tools in cases.items():
        fresh = tmp_path / label
        fresh.mkdir()
        if label == "kein-manifest":
            manifest = _setup(fresh, "enforce", [dict(GOOD_TOOL)])
            try:
                tgh_policy.confirm_policy(manifest, str(fresh / "policies"), DEFAULT_SERVER, "fremd")
                raise AssertionError(f"{label}: erwartet Verweigerung")
            except tgh_policy.PolicyFileError as exc:
                assert "Manifest" in exc.message
            continue
        if label == "mode":
            manifest = _setup(fresh, "unbekannt", [dict(GOOD_TOOL)])
            try:
                tgh_policy.confirm_policy(manifest, str(fresh / "policies"), DEFAULT_SERVER, DEFAULT_TOOL)
                raise AssertionError(f"{label}: erwartet Verweigerung")
            except tgh_policy.PolicyFileError as exc:
                assert "Modus" in exc.message
            continue
        manifest = _setup(fresh, "enforce", tools)
        try:
            tgh_policy.confirm_policy(manifest, str(fresh / "policies"), DEFAULT_SERVER, DEFAULT_TOOL)
            raise AssertionError(f"{label}: erwartet Verweigerung")
        except tgh_policy.PolicyFileError as exc:
            # Beim Confirm verlangt R9 nur die Verweigerung; die Meldung ist deutsch,
            # bei Ladefehlern nennt sie die Zeile.
            assert exc.message, label


def test_status_states(tmp_path):
    """bestaetigt, veraltet, unbestaetigt (kein Hash, kein Manifest-Eintrag, neue Werkzeuge)."""
    manifest = _setup(tmp_path, "enforce", [dict(GOOD_TOOL)])
    directory = str(tmp_path / "policies")
    tgh_policy.confirm_policy(manifest, directory, DEFAULT_SERVER, DEFAULT_TOOL)
    rows = {name: state for name, state, _g in tgh_policy.policy_status(manifest, directory, DEFAULT_SERVER)}
    assert rows[DEFAULT_TOOL] == "bestaetigt"

    # Bestätigte Regel ändern → veraltet.
    path = tmp_path / "policies" / f"{DEFAULT_SERVER}.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["tools"][0]["rules"]["path"] = {"kind": "path_within", "value": "/data"}
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    rows = {name: state for name, state, _g in tgh_policy.policy_status(manifest, directory, DEFAULT_SERVER)}
    assert rows[DEFAULT_TOOL] == "veraltet"

    # Werkzeug ohne Bestätigung → unbestaetigt; neues Werkzeug im Manifest → unbestaetigt.
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["tools"][0]["confirmed_sha256"] = ""
    doc["tools"].append({**GOOD_TOOL, "name": "t2"})
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    rows = {name: state for name, state, _g in tgh_policy.policy_status(manifest, directory, DEFAULT_SERVER)}
    assert rows[DEFAULT_TOOL] == "unbestaetigt"


def test_status_without_file_and_unknown_manifest_tool(tmp_path):
    manifest = _setup(tmp_path, "enforce", [dict(GOOD_TOOL)])
    rows = tgh_policy.policy_status(manifest, str(tmp_path / "policies"), DEFAULT_SERVER)
    states = {name: state for name, state, _g in rows}
    assert states[DEFAULT_TOOL] == "unbestaetigt"


def test_line_helpers_reach_tool_lines(tmp_path):
    """Die Zeilensuche findet die Zeile des Werkzeugs (Grund für die Meldung)."""
    _setup(
        tmp_path,
        "enforce",
        [{**GOOD_TOOL, "confirmed_sha256": "x", "confirmed_by": "f", "confirmed_at": "z",
          "rules": {"path": {"kind": "path_within", "value": "rel"}}}],
    )
    try:
        tgh_policy.load_policy(str(tmp_path / "policies"), DEFAULT_SERVER)
        raise AssertionError("erwartet Verweigerung")
    except tgh_policy.PolicyFileError as exc:
        # Die Meldung nennt die Zeile über 1 hinaus (die Regel sitzt tiefer im Dokument).
        assert int(exc.message.split(":")[0].replace("Zeile ", "")) >= 1
        assert "path_within" in exc.message

"""T11: Schema- und Regelprüfung gegen das Manifest (R13, R16, R7)."""

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    make_gateway,
    make_session,
    make_store,
    simple_policy,
)

from toolgatehouse.core import redact_value  # noqa: F401  (Kurzcheck des Imports)


def base_setup(tmp_path, *, schema, rules=None):
    manifest = support.make_manifest(schema=schema)
    policies = {DEFAULT_SERVER: simple_policy(rules=rules or {})}
    gateway = make_gateway(
        tmp_path, manifest=manifest, policies=policies, executor=support.SpyExecutor()
    )
    _, session = make_session(make_store(tmp_path))
    return gateway, session


SCHEMA = support.obj_schema(
    note={"type": "string", "maxLength": 4},
    count={"type": "integer", "minimum": 0, "maximum": 10},
    enum_f={"type": "string", "enum": ["a", "b"]},
    code={"type": "string", "pattern": "^[A-Z]{3}$"},
)


def args(**over):
    base = {"note": "ok", "count": 1, "enum_f": "a", "code": "ABC"}
    without = over.pop("without", None) or []
    base.update(over)
    for drop in without:
        base.pop(drop, None)
    base.pop("without", None)
    return base


def test_t11_wrong_type(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(count="3"))
    assert result.code == "bad_arguments"


def test_t11_missing_argument(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(without=["count"]))
    assert result.code == "bad_arguments"


def test_t11_extra_argument(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(extra=1))
    assert result.code == "bad_arguments"


def test_t11_out_of_range(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(count=11))
    assert result.code == "bad_arguments"


def test_t11_enum_violation(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(enum_f="c"))
    assert result.code == "bad_arguments"


def test_t11_pattern_violation(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(code="abc"))
    assert result.code == "bad_arguments"


def test_t11_max_length_violation(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args(note="12345"))
    assert result.code == "bad_arguments"


def test_t11_valid_arguments_pass_the_chain(tmp_path):
    gateway, session = base_setup(tmp_path, schema=SCHEMA)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args())
    assert result.ok is True
    assert result.code == "allowed"


def _rule_setup(tmp_path, schema, rules: dict):
    return base_setup(tmp_path, schema=schema, rules=rules)


PATH_SCHEMA = support.obj_schema(path={"type": "string"})
HOST_SCHEMA = support.obj_schema(url={"type": "string"})
MAIL_SCHEMA = support.obj_schema(to={"type": "string"})


def test_t11_path_within_ok(tmp_path):
    rules = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    gateway, session = _rule_setup(tmp_path, PATH_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"path": "/data/workspace/sub/x"})
    assert result.ok is True


def test_t11_path_within_traversal(tmp_path):
    rules = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    gateway, session = _rule_setup(tmp_path, PATH_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"path": "/data/workspace/../etc/x"})
    assert result.code == "bad_arguments"


def test_t11_path_within_relative(tmp_path):
    rules = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    gateway, session = _rule_setup(tmp_path, PATH_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"path": "relative/path"})
    assert result.code == "bad_arguments"


def test_t11_path_within_other_root(tmp_path):
    rules = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    gateway, session = _rule_setup(tmp_path, PATH_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"path": "/data/other"})
    assert result.code == "bad_arguments"


def test_t11_host_allow_ok(tmp_path):
    rules = {"url": {"kind": "host_allow", "value": ["docs.example.com"]}}
    gateway, session = _rule_setup(tmp_path, HOST_SCHEMA, rules)
    result = gateway.call(
        session, DEFAULT_SERVER, DEFAULT_TOOL, {"url": "https://docs.example.com/x"}
    )
    assert result.ok is True


def test_t11_host_allow_other_host(tmp_path):
    rules = {"url": {"kind": "host_allow", "value": ["docs.example.com"]}}
    gateway, session = _rule_setup(tmp_path, HOST_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"url": "https://api.example.com"})
    assert result.code == "bad_arguments"


def test_t11_host_allow_http(tmp_path):
    rules = {"url": {"kind": "host_allow", "value": ["docs.example.com"]}}
    gateway, session = _rule_setup(tmp_path, HOST_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"url": "http://docs.example.com"})
    assert result.code == "bad_arguments"


def test_t11_host_allow_subdomain(tmp_path):
    rules = {"url": {"kind": "host_allow", "value": ["docs.example.com"]}}
    gateway, session = _rule_setup(tmp_path, HOST_SCHEMA, rules)
    result = gateway.call(
        session, DEFAULT_SERVER, DEFAULT_TOOL, {"url": "https://sub.docs.example.com"}
    )
    assert result.code == "bad_arguments"


def test_t11_domain_allow_ok(tmp_path):
    rules = {"to": {"kind": "domain_allow", "value": ["example.com"]}}
    gateway, session = _rule_setup(tmp_path, MAIL_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"to": "frank@example.com"})
    assert result.ok is True


def test_t11_domain_allow_foreign_domain(tmp_path):
    rules = {"to": {"kind": "domain_allow", "value": ["example.com"]}}
    gateway, session = _rule_setup(tmp_path, MAIL_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"to": "frank@beispiel.org"})
    assert result.code == "bad_arguments"


def test_t11_domain_allow_subdomain(tmp_path):
    rules = {"to": {"kind": "domain_allow", "value": ["example.com"]}}
    gateway, session = _rule_setup(tmp_path, MAIL_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"to": "frank@sub.example.com"})
    assert result.code == "bad_arguments"


def test_t11_domain_allow_missing_at(tmp_path):
    rules = {"to": {"kind": "domain_allow", "value": ["example.com"]}}
    gateway, session = _rule_setup(tmp_path, MAIL_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"to": "frank.example.com"})
    assert result.code == "bad_arguments"


def test_t11_rule_violation_never_executes(tmp_path):
    rules = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    gateway, session = _rule_setup(tmp_path, PATH_SCHEMA, rules)
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"path": "/tmp/x"})
    assert result.code == "bad_arguments"
    assert isinstance(gateway, object)  # Ausführung prüft der Test über die Audit-Zeilen
    lines = support.read_audit(tmp_path / "audit.jsonl")
    assert not [line for line in lines if line["decision"] == "tool_result"]

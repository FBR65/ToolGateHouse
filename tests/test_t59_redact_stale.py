"""T59: Erweiterte Redaktionsliste macht bestätigte Regeln veraltet (R11, R45)."""

from pathlib import Path

import support
from support import (
    DEFAULT_SERVER,
    DEFAULT_TOOL,
    make_gateway,
    make_session,
    make_store,
)

from toolgatehouse import core as tgh
from toolgatehouse import policy as tgh_policy


def _confirmed_policy(tmp_path: Path, *, extra_redact: tuple[str, ...] = ()):
    """Policy-Datei mit bestätigter Regel auf dem Feld `card`, das Schema kennt es."""
    schema = {
        "type": "object",
        "properties": {"card": {"type": "string"}, "note": {"type": "string"}},
        "required": ["card", "note"],
    }
    manifest_path = support.write_manifest_file(
        tmp_path / "manifest.json",
        support.build_manifest_dict({DEFAULT_SERVER: {DEFAULT_TOOL: ("Test", schema, {})}}),
    )
    manifest = tgh.Manifest.from_file(manifest_path)
    policies = tmp_path / "policies"
    support.write_policy_yaml(
        policies / f"{DEFAULT_SERVER}.yaml",
        "enforce",
        [
            {
                "name": DEFAULT_TOOL,
                "scope": f"{DEFAULT_SERVER}:{DEFAULT_TOOL}",
                "tags": ["write"],
                "approval": False,
                "cost": 2.0,
                "rules": {"card": {"kind": "path_within", "value": "/data/karten"}},
            }
        ],
    )
    tgh_policy.confirm_policy(manifest, str(policies), DEFAULT_SERVER, DEFAULT_TOOL, extra_redact)
    return manifest, policies


def test_t59_rule_on_now_redacted_field_is_policy_stale(tmp_path):
    manifest, policies = _confirmed_policy(tmp_path, extra_redact=())
    # Basis: mit alter Liste läuft der Aufruf.
    config_old = support.read_config(tmp_path, policy_dir=str(policies), redact_keys=())
    policies_obj = tgh_policy.load_policies(str(policies), [DEFAULT_SERVER])
    gateway = make_gateway(
        tmp_path, config=config_old, manifest=manifest, policies=policies_obj
    )
    store = make_store(tmp_path)
    _, session = make_session(store, max_calls=10, spend_limit=10.0)
    ok = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"card": "/data/karten/x", "note": "a"})
    assert ok.ok is True, ok.text

    # Nun wird TGH_REDACT_KEYS um `card` erweitert; ein Neustart meldet policy_stale.
    config_new = support.read_config(
        tmp_path, policy_dir=str(policies), redact_keys=("card",)
    )
    policies_new = tgh_policy.load_policies(str(policies), [DEFAULT_SERVER])
    gateway_new = make_gateway(
        tmp_path, config=config_new, manifest=manifest, policies=policies_new
    )
    result = gateway_new.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"card": "/data/karten/x", "note": "a"})
    assert result.ok is False
    assert result.code == "policy_stale"


def test_t59_list_entry_hits_exact_lowercase_name_only(tmp_path):
    from toolgatehouse.core import redact_value

    value = {"Card": "4111", "card_holder": "Frank", "holder": "Frank"}
    red = redact_value(value, extra_keys=("card",))
    assert red["Card"] == "[redacted]"  # kleingeschriebene exakte Gleichheit
    assert red["card_holder"] == "Frank"  # kein Zusatztreffer auf Präfix
    assert red["holder"] == "Frank"

"""T5 und T62 (R8, R10, R13): Nach Änderung einer Regel oder der Definition
meldet policy status veraltet und das Gateway verweigert mit policy_stale.
T62 läuft die Änderung der Definition durch einen echten zweiten Erkennungslauf.
"""

from pathlib import Path

import support
import support_discover
import yaml
from support import make_gateway, make_session, make_store

from toolgatehouse import discover as tgh_discover
from toolgatehouse import policy as tgh_policy
from toolgatehouse.core import Manifest


def _discover_and_confirm(tmp_path: Path, *, description: str = "Probes"):
    """Erkennung, Entwurf als Policy übernommen, Werkzeug bestätigt."""
    config = support.read_config(tmp_path)
    support_discover.servers_file(config.servers_file, [support_discover.stdio_entry("srv1")])
    listener = support_discover.RecordingListener(
        {"srv1": [support_discover.simple_tool("t1", description=description)]}
    )
    tgh_discover.run_discovery(config, listener=listener.listen)
    paths = support_discover.paths_of(config)
    draft = paths.policy_dir / "srv1.draft.yaml"
    policy_path = paths.policy_dir / "srv1.yaml"
    policy_path.write_text(draft.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = Manifest.from_file(config.manifest_path)
    tgh_policy.confirm_policy(manifest, str(config.policy_dir), "srv1", "t1")
    return config, policy_path


def _status(config) -> dict[str, str]:
    manifest = Manifest.from_file(config.manifest_path)
    rows = tgh_policy.policy_status(manifest, str(config.policy_dir), "srv1")
    return {name: state for name, state, _ground in rows}


def _gateway_call(config, tmp_path: Path) -> str:
    """Echter Kern-Aufruf (Gateway mit geladener Policy); gibt den Code zurück."""
    manifest = Manifest.from_file(config.manifest_path)
    policies = tgh_policy.load_policies(str(config.policy_dir), ["srv1"])
    store = make_store(tmp_path)
    try:
        gateway = make_gateway(
            tmp_path,
            config=config,
            manifest=manifest,
            policies=policies,
            sessions=store,
        )
        _token, session_record = make_session(store, scopes=("srv1:t1",))
        result = gateway.call(session_record, "srv1", "t1", {"path": "/data/workspace"})
    finally:
        store.close()
    return result.code


def test_t5_rule_change_reports_veraltet_and_gateway_stale(tmp_path: Path):
    config, policy_path = _discover_and_confirm(tmp_path)
    doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    doc["tools"][0]["rules"] = {"path": {"kind": "path_within", "value": "/data/workspace"}}
    policy_path.write_text(
        yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )

    assert _status(config) == {"t1": "veraltet"}
    assert _gateway_call(config, tmp_path) == "policy_stale"


def test_t62_changed_definition_reports_veraltet_and_gateway_stale(tmp_path: Path):
    config, policy_path = _discover_and_confirm(tmp_path)

    # Zweiter Erkennungslauf: der Server liefert eine geänderte Definition
    # (andere Beschreibung); das Manifest wird neu geschrieben, die bestätigte
    # Policy bleibt unberührt (R3).
    listener = support_discover.RecordingListener(
        {"srv1": [support_discover.simple_tool("t1", description="Probes — geändert")]}
    )
    result = tgh_discover.run_discovery(config, listener=listener.listen)
    assert policy_path.read_text(encoding="utf-8").count("confirmed_sha256:") == 1
    assert result.drafts == ()

    assert _status(config) == {"t1": "veraltet"}
    assert _gateway_call(config, tmp_path) == "policy_stale"


def test_t5_unchanged_stays_bestaetigt_after_repeated_run(tmp_path: Path):
    config, _policy_path = _discover_and_confirm(tmp_path)
    listener = support_discover.RecordingListener({"srv1": [support_discover.simple_tool("t1")]})
    tgh_discover.run_discovery(config, listener=listener.listen)
    assert _status(config) == {"t1": "bestaetigt"}
    assert _gateway_call(config, tmp_path) == "allowed"

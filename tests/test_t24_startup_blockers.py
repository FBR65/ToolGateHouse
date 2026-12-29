"""T24, T65, T73: Startblockierende Konfiguration wirft audit_failed (R47, R58, R61, R37)."""

import pytest

import support
from support import make_manifest, simple_policy
from toolgatehouse import core as tgh


def _gateway(tmp_path, config):
    return tgh.Gateway(
        config=config,
        manifest=make_manifest(),
        policies={support.DEFAULT_SERVER: simple_policy()},
        auditor=object(),
        approvals=object(),
        sessions=object(),
        executor=object(),
    )


def test_t24_missing_anchor_target_raises_audit_failed(tmp_path):
    config = support.read_config(tmp_path, anchor_path="", anchor_url="")
    with pytest.raises(tgh.ToolGateError) as exc:
        _gateway(tmp_path, config)
    assert exc.value.code == "audit_failed"


def test_t24_both_anchor_targets_raise(tmp_path):
    config = support.read_config(
        tmp_path, anchor_path=str(tmp_path / "a.jsonl"), anchor_url="https://127.0.0.1:9/file"
    )
    with pytest.raises(tgh.ToolGateError) as exc:
        _gateway(tmp_path, config)
    assert exc.value.code == "audit_failed"


def test_t24_empty_gateway_token_raises(tmp_path):
    config = support.read_config(tmp_path, approval_token="")
    with pytest.raises(tgh.ToolGateError) as exc:
        _gateway(tmp_path, config)
    assert exc.value.code == "audit_failed"


def test_t24_host_process_keeps_running_after_raises(tmp_path):
    """R58: der Wirtsprozess läuft weiter."""
    config = support.read_config(tmp_path, anchor_path="", anchor_url="")
    with pytest.raises(tgh.ToolGateError):
        _gateway(tmp_path, config)
    # Danach konstruiert ein gültiger Start erwartbar.
    ok_config = support.read_config(tmp_path)
    assert _gateway(tmp_path, ok_config) is not None


def test_t65_approval_url_http_outside_loopback(tmp_path):
    config = support.read_config(tmp_path, approval_url="http://10.0.0.8:8600")
    with pytest.raises(tgh.ToolGateError) as exc:
        _gateway(tmp_path, config)
    assert exc.value.code == "audit_failed"


def test_t65_approval_url_https_outside_loopback_is_allowed(tmp_path):
    config = support.read_config(tmp_path, approval_url="https://approvals.example.com:8600")
    assert _gateway(tmp_path, config) is not None


def test_t73_anchor_url_http_outside_loopback(tmp_path):
    config = support.read_config(
        tmp_path, anchor_path="", anchor_url="http://192.168.1.5:9001/anchor"
    )
    with pytest.raises(tgh.ToolGateError) as exc:
        _gateway(tmp_path, config)
    assert exc.value.code == "audit_failed"


def test_t73_anchor_url_https_outside_loopback_is_allowed(tmp_path):
    config = support.read_config(
        tmp_path, anchor_path="", anchor_url="https://192.168.1.5:9001/anchor"
    )
    assert _gateway(tmp_path, config) is not None

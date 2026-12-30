"""T50, T70, T71, T75 (R47, R37, R61, R58): der Proxy startet nicht ohne anker,
bei beiden Ankerzielen, mit leerem TGH_APPROVAL_TOKEN und mit http-Adressen
ausserhalb von Loopback; die Meldung ist deutsch, der Abgang Exitcode 2."""

from __future__ import annotations

import pytest
import support
import support_proxy

from toolgatehouse import proxy as tgh_proxy
from toolgatehouse.core import ToolGateError

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH

HTTP_ENTRIES = [{"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"}]


def _base_config(tmp_path, **overrides):
    support_proxy.write_tree(
        tmp_path,
        servers_entries=HTTP_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA)}},
        policies_builder=lambda md: ({}),
    )
    return support.read_config(tmp_path, **overrides)


def test_t50_proxy_refuses_start_without_anchor_target(tmp_path):
    """Ohne jedes Ankerziel verweigert der Proxy den Start (R47, T50)."""
    config = _base_config(tmp_path, anchor_path="", anchor_url="")
    with pytest.raises(ToolGateError) as excinfo:
        tgh_proxy.run_proxy(config, transport="http")
    assert excinfo.value.code == "audit_failed"
    assert "Ankerziel" in excinfo.value.message


def test_t75_proxy_refuses_start_with_both_anchor_targets(tmp_path):
    """Sind beide Ankerziele gesetzt, startet der Proxy nicht (T75)."""
    config = _base_config(
        tmp_path, anchor_url="https://127.0.0.1:9000/anchor"
    )
    assert config.anchor_path != ""
    with pytest.raises(ToolGateError) as excinfo:
        tgh_proxy.run_proxy(config, transport="http")
    assert excinfo.value.code == "audit_failed"
    assert "beide" in excinfo.value.message


def test_t70_proxy_refuses_start_with_empty_approval_token(tmp_path):
    """Ein leeres TGH_APPROVAL_TOKEN verweigert den Start (R37, T70)."""
    config = _base_config(tmp_path, approval_token="")
    with pytest.raises(ToolGateError) as excinfo:
        tgh_proxy.run_proxy(config, transport="http")
    assert excinfo.value.code == "audit_failed"
    assert "TGH_APPROVAL_TOKEN" in excinfo.value.message


def test_t71_proxy_refuses_start_with_http_approval_url_outside_loopback(tmp_path):
    """TGH_APPROVAL_URL mit http ausserhalb von Loopback verweigert den Start (T71)."""
    config = _base_config(tmp_path, approval_url="http://192.0.2.10:8600")
    with pytest.raises(ToolGateError) as excinfo:
        tgh_proxy.run_proxy(config, transport="http")
    assert excinfo.value.code == "audit_failed"
    assert "Loopback" in excinfo.value.message or "https" in excinfo.value.message


def test_t71_proxy_refuses_start_with_http_anchor_url_outside_loopback(tmp_path):
    """TGH_ANCHOR_URL mit http ausserhalb von Loopback verweigert den Start (T71)."""
    config = _base_config(tmp_path, anchor_path="", anchor_url="http://example.com/anchor")
    with pytest.raises(ToolGateError) as excinfo:
        tgh_proxy.run_proxy(config, transport="http")
    assert excinfo.value.code == "audit_failed"
    assert "Loopback" in excinfo.value.message or "https" in excinfo.value.message


def test_t50_subprocess_exit_2_without_anchor(tmp_path):
    """Der echte Prozess endet für den fehlenden Anker mit Exitcode 2 (T50)."""
    support_proxy.write_tree(
        tmp_path,
        servers_entries=[],
        tools={},
        policies_builder=lambda md: ({}),
    )
    env = support_proxy.proxy_env(
        tmp_path, TGH_ANCHOR_PATH="", TGH_ANCHOR_URL=""
    )
    proc = support_proxy.run_proxy_cli(tmp_path, env=env)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Ankerziel" in proc.stderr


def test_t70_subprocess_exit_2_with_empty_token(tmp_path):
    """Der echte Prozess endet für das leere Token mit Exitcode 2 (T70)."""
    support_proxy.write_tree(
        tmp_path,
        servers_entries=[],
        tools={},
        policies_builder=lambda md: ({}),
    )
    proc = support_proxy.run_proxy_cli(
        tmp_path, env=support_proxy.proxy_env(tmp_path, TGH_APPROVAL_TOKEN="")
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "TGH_APPROVAL_TOKEN" in proc.stderr


def test_t71_subprocess_exit_2_with_non_loopback_url(tmp_path):
    """Der echte Prozess endet für die Fremdadresse mit Exitcode 2 (T71)."""
    support_proxy.write_tree(
        tmp_path,
        servers_entries=[],
        tools={},
        policies_builder=lambda md: ({}),
    )
    proc = support_proxy.run_proxy_cli(
        tmp_path, env=support_proxy.proxy_env(tmp_path, TGH_APPROVAL_URL="http://192.0.2.10:8600")
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "https" in proc.stderr or "Loopback" in proc.stderr

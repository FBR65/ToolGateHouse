"""Ergänzende Tests: Konfigurationsvorgaben aus Abschnitt 9 und Umgebungslesung."""

from toolgatehouse import config as tgh_config
from toolgatehouse import core as tgh


def test_config_defaults_match_section_9():
    config = tgh_config.Config()
    assert config.db_path == "./toolgatehouse.db"
    assert config.policy_dir == "./policies"
    assert config.manifest_path == "./manifest.json"
    assert config.servers_file == "./servers.yaml"
    assert config.audit_path == "./audit.jsonl"
    assert config.anchor_path == ""
    assert config.anchor_url == ""
    assert config.approval_url == "http://127.0.0.1:8600"
    assert config.approval_host == "127.0.0.1"
    assert config.approval_port == 8600
    assert config.approval_tokens_file == "./approval-tokens.yaml"
    assert config.approval_token == ""
    assert config.approval_ttl_s == 300
    assert config.cookie_ttl_s == 28800
    assert config.session_ttl_s == 3600
    assert config.max_calls == 20
    assert config.spend_limit == 0.0
    assert config.redact_keys == ()
    assert config.proxy_host == "127.0.0.1"
    assert config.proxy_port == 8700
    assert config.log_level == "info"
    assert config.session_token == ""
    assert config.anchor_timeout_s == 2.0
    assert config.arg_limit_bytes == 65536
    assert config.tool_timeout_s == 60.0
    assert config.approval_timeout_s == 5.0
    assert config.preflight_baseline == "./preflight_baseline.json"  # K27
    assert config.discover_timeout_s == 30  # K28


def test_from_env_reads_all_keys_and_parses(monkeypatch):
    values = {
        "TGH_DB_PATH": "/tmp/db.sqlite",
        "TGH_POLICY_DIR": "/tmp/policies",
        "TGH_MANIFEST_PATH": "/tmp/manifest.json",
        "TGH_SERVERS_FILE": "/tmp/servers.yaml",
        "TGH_AUDIT_PATH": "/tmp/audit.jsonl",
        "TGH_ANCHOR_PATH": "/tmp/anchor.jsonl",
        "TGH_ANCHOR_URL": "",
        "TGH_APPROVAL_URL": "https://approvals.example.com",
        "TGH_APPROVAL_HOST": "0.0.0.0",
        "TGH_APPROVAL_PORT": "8701",
        "TGH_APPROVAL_TOKENS_FILE": "/tmp/tokens.yaml",
        "TGH_APPROVAL_TOKEN": "tok",
        "TGH_APPROVAL_TTL_S": "60",
        "TGH_COOKIE_TTL_S": "600",
        "TGH_SESSION_TTL_S": "120",
        "TGH_MAX_CALLS": "7",
        "TGH_SPEND_LIMIT": "12.5",
        "TGH_REDACT_KEYS": "Card, card",
        "TGH_PROXY_HOST": "127.0.0.1",
        "TGH_PROXY_PORT": "8700",
        "TGH_LOG_LEVEL": "debug",
        "TGH_SESSION_TOKEN": "st",
        "TGH_ANCHOR_TIMEOUT_S": "1.5",
        "TGH_ARG_LIMIT_BYTES": "4096",
        "TGH_TOOL_TIMEOUT_S": "0.05",
        "TGH_APPROVAL_TIMEOUT_S": "0.1",
        "TGH_PREFLIGHT_BASELINE": "/tmp/grundlinie.json",
        "TGH_DISCOVER_TIMEOUT_S": "7",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    config = tgh_config.from_env()
    assert config.db_path == "/tmp/db.sqlite"
    assert config.approval_port == 8701
    assert config.max_calls == 7
    assert config.spend_limit == 12.5
    assert config.redact_keys == ("card",)  # nur klein, ohne Leerzeichen, keine Doppelten
    assert config.anchor_timeout_s == 1.5
    assert config.tool_timeout_s == 0.05
    assert config.preflight_baseline == "/tmp/grundlinie.json"  # K27
    assert config.discover_timeout_s == 7  # K28


def test_k28_discover_timeout_rejects_broken_values(monkeypatch):
    """K28: 0, Negatives, Brüche und Nichtzahlen beenden mit config-Fehler (R58)."""
    import pytest

    for schlecht in ("0", "-3", "1.5", "keine-zahl"):
        monkeypatch.setenv("TGH_DISCOVER_TIMEOUT_S", schlecht)
        with pytest.raises(tgh.ToolGateError):
            tgh_config.from_env()


def test_from_env_rejects_broken_numbers(monkeypatch):
    monkeypatch.setenv("TGH_MAX_CALLS", "zwanzig")
    import pytest

    with pytest.raises(tgh.ToolGateError):
        tgh_config.from_env()


def test_loopback_rules():
    assert tgh.is_loopback_host("127.0.0.1")
    assert tgh.is_loopback_host("127.42.0.3")
    assert tgh.is_loopback_host("localhost")
    assert tgh.is_loopback_host("::1")
    assert not tgh.is_loopback_host("10.0.0.1")
    assert not tgh.is_loopback_host("0.0.0.0")
    assert not tgh.is_loopback_host("example.com")

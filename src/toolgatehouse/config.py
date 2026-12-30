"""Konfiguration: alle Umgebungsvariablen mit Präfix TGH_ nach Abschnitt 9 (K1 bis K28)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from .core import ToolGateError

_ENV_PREFIX = "TGH_"


@dataclass(frozen=True)
class Config:
    """Die 28 Schlüssel aus Abschnitt 9 mit ihren Vorgaben (K1 bis K28)."""

    db_path: str = "./toolgatehouse.db"  # K1
    policy_dir: str = "./policies"  # K2
    manifest_path: str = "./manifest.json"  # K3
    servers_file: str = "./servers.yaml"  # K4
    audit_path: str = "./audit.jsonl"  # K5
    anchor_path: str = ""  # K6
    anchor_url: str = ""  # K7
    approval_url: str = "http://127.0.0.1:8600"  # K8
    approval_host: str = "127.0.0.1"  # K9
    approval_port: int = 8600  # K10
    approval_tokens_file: str = "./approval-tokens.yaml"  # K11
    approval_token: str = ""  # K12
    approval_ttl_s: int = 300  # K13
    cookie_ttl_s: int = 28800  # K26
    session_ttl_s: int = 3600  # K14
    max_calls: int = 20  # K15
    spend_limit: float = 0.0  # K16
    redact_keys: tuple[str, ...] = ()  # K17
    proxy_host: str = "127.0.0.1"  # K18
    proxy_port: int = 8700  # K19
    log_level: str = "info"  # K20
    session_token: str = ""  # K21
    anchor_timeout_s: float = 2.0  # K22
    arg_limit_bytes: int = 65536  # K23
    tool_timeout_s: float = 60.0  # K24
    approval_timeout_s: float = 5.0  # K25
    preflight_baseline: str = "./preflight_baseline.json"  # K27
    discover_timeout_s: int = 30  # K28
    terms_dir: str = "./terms"  # K1 der Sinnschicht
    sinn_pruefer: str = ""  # K2 der Sinnschicht
    sinn_check_timeout_s: float = 2.0  # K3 der Sinnschicht
    sinn_evidence_max_bytes: int = 8192  # K6 der Sinnschicht
    sinn_answer_min: int = 100  # K7 der Sinnschicht
    sinn_facts_url: str = ""  # K4 der Sinnschicht
    sinn_facts_token: str = ""  # K11 der Sinnschicht
    sinn_facts_timeout_s: float = 2.0  # K5 der Sinnschicht


def _read(env: Mapping[str, str], key: str, default: str) -> str:
    value = env.get(key)
    if value is None or value == "":
        return default
    return value


def _read_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw.replace(" ", ""))
    except ValueError as exc:
        raise ToolGateError(
            "config", f"Konfigurationsfehler: {key} ist keine Zahl ({raw})."
        ) from exc
    if value < 0:
        raise ToolGateError("config", f"Konfigurationsfehler: {key} ist negativ ({raw}).")
    return value


def _read_int(env: Mapping[str, str], key: str, default: int) -> int:
    value = _read_float(env, key, float(default))
    if value != int(value):
        raise ToolGateError(
            "config", f"Konfigurationsfehler: {key} ist keine ganze Zahl ({env.get(key)})."
        )
    return int(value)


def _read_positive_int(env: Mapping[str, str], key: str, default: int) -> int:
    """Ganze Zahl ab 1 (K28); 0, Negatives und Brüche enden mit config-Fehler."""
    value = _read_int(env, key, default)
    if value < 1:
        raise ToolGateError(
            "config", f"Konfigurationsfehler: {key} ist kleiner als 1 ({env.get(key)})."
        )
    return value


def _read_redact_keys(env: Mapping[str, str]) -> tuple[str, ...]:
    raw = env.get("TGH_REDACT_KEYS", "")
    keys: list[str] = []
    for name in raw.split(","):
        clean = name.strip().lower()
        if clean and clean not in keys:
            keys.append(clean)
    return tuple(keys)


def from_env(env: Mapping[str, str] | None = None) -> Config:
    """Liest alle TGH_-Variablen; unbekannte Zahlen enden mit config-Fehler."""
    env = os.environ if env is None else env
    return Config(
        db_path=_read(env, "TGH_DB_PATH", "./toolgatehouse.db"),
        policy_dir=_read(env, "TGH_POLICY_DIR", "./policies"),
        manifest_path=_read(env, "TGH_MANIFEST_PATH", "./manifest.json"),
        servers_file=_read(env, "TGH_SERVERS_FILE", "./servers.yaml"),
        audit_path=_read(env, "TGH_AUDIT_PATH", "./audit.jsonl"),
        anchor_path=env.get("TGH_ANCHOR_PATH", "").strip(),
        anchor_url=env.get("TGH_ANCHOR_URL", "").strip(),
        approval_url=env.get("TGH_APPROVAL_URL", "").strip() or "http://127.0.0.1:8600",
        approval_host=env.get("TGH_APPROVAL_HOST", "").strip() or "127.0.0.1",
        approval_port=_read_int(env, "TGH_APPROVAL_PORT", 8600),
        approval_tokens_file=_read(env, "TGH_APPROVAL_TOKENS_FILE", "./approval-tokens.yaml"),
        approval_token=env.get("TGH_APPROVAL_TOKEN", ""),
        approval_ttl_s=_read_int(env, "TGH_APPROVAL_TTL_S", 300),
        cookie_ttl_s=_read_int(env, "TGH_COOKIE_TTL_S", 28800),
        session_ttl_s=_read_int(env, "TGH_SESSION_TTL_S", 3600),
        max_calls=_read_int(env, "TGH_MAX_CALLS", 20),
        spend_limit=_read_float(env, "TGH_SPEND_LIMIT", 0.0),
        redact_keys=_read_redact_keys(env),
        proxy_host=env.get("TGH_PROXY_HOST", "").strip() or "127.0.0.1",
        proxy_port=_read_int(env, "TGH_PROXY_PORT", 8700),
        log_level=_read(env, "TGH_LOG_LEVEL", "info"),
        session_token=env.get("TGH_SESSION_TOKEN", ""),
        anchor_timeout_s=_read_float(env, "TGH_ANCHOR_TIMEOUT_S", 2.0),
        arg_limit_bytes=_read_int(env, "TGH_ARG_LIMIT_BYTES", 65536),
        tool_timeout_s=_read_float(env, "TGH_TOOL_TIMEOUT_S", 60.0),
        approval_timeout_s=_read_float(env, "TGH_APPROVAL_TIMEOUT_S", 5.0),
        preflight_baseline=_read(env, "TGH_PREFLIGHT_BASELINE", "./preflight_baseline.json"),
        discover_timeout_s=_read_positive_int(env, "TGH_DISCOVER_TIMEOUT_S", 30),
        terms_dir=_read(env, "SINN_TERMS_DIR", "./terms"),
        sinn_pruefer=env.get("SINN_PRUEFER", "").strip(),
        sinn_check_timeout_s=_read_float(env, "SINN_CHECK_TIMEOUT_S", 2.0),
        sinn_evidence_max_bytes=_read_positive_int(env, "SINN_EVIDENCE_MAX_BYTES", 8192),
        sinn_answer_min=_read_int(env, "SINN_ANSWER_MIN", 100),
        sinn_facts_url=env.get("SINN_FACTS_URL", "").strip(),
        sinn_facts_token=env.get("SINN_FACTS_TOKEN", ""),
        sinn_facts_timeout_s=_read_float(env, "SINN_FACTS_TIMEOUT_S", 2.0),
    )

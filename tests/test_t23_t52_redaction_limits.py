"""T23 und T52: Redaktion nach R45 und Wertgrenze nach R65."""

import support
from support import DEFAULT_SERVER, DEFAULT_TOOL, make_gateway, make_session, make_store, simple_policy


def test_t23_secret_key_is_redacted_in_nested_objects_and_lists(tmp_path):
    schema = support.simple_schema(note="string", inner="object", list="array")
    gateway = make_gateway(tmp_path, manifest=support.make_manifest(schema=schema),
                           executor=support.SpyExecutor())
    _, session = make_session(make_store(tmp_path))
    args = {
        "note": "ok",
        "inner": {
            "auth_token": "GEHEIM-123",
            "text": "lesbar",
            "deep": {"client_secret": "top-secret"},
        },
        "list": [{"api_key": "KEY-XYZ"}, {"plain": "lesbar"}],
    }
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, args)
    assert result.ok is True, result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    allowed = [line for line in lines if line["decision"] == "allowed"][0]
    red = allowed["args_redacted"]
    file_text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    # Der geheime Wert steht nicht in der Datei.
    for secret in ("GEHEIM-123", "top-secret", "KEY-XYZ"):
        assert secret not in file_text
    assert red["inner"]["auth_token"] == "[redacted]"
    assert red["inner"]["deep"]["client_secret"] == "[redacted]"
    assert red["list"][0]["api_key"] == "[redacted]"
    assert red["list"][1]["plain"] == "lesbar"
    assert red["inner"]["text"] == "lesbar"


def test_t23_redact_keys_hits_exact_lowercased_name_only(tmp_path):
    schema = support.simple_schema(**{"card": "string", "card_holder": "string"})
    config = support.read_config(tmp_path, redact_keys=("card",))
    gateway = make_gateway(tmp_path, config=config,
                           manifest=support.make_manifest(schema=schema),
                           executor=support.SpyExecutor())
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(
        session, DEFAULT_SERVER, DEFAULT_TOOL, {"card": "4111-1111", "card_holder": "Frank"}
    )
    assert result.ok is True, result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    allowed = [line for line in lines if line["decision"] == "allowed"][0]
    red = allowed["args_redacted"]
    assert red["card"] == "[redacted]"
    assert red["card_holder"] == "Frank"


def test_t23_builtin_matches_case_insensitive_substring(tmp_path):
    schema = support.simple_schema(**{"Password": "string", "PASS_TOKEN": "string"})
    gateway = make_gateway(tmp_path, manifest=support.make_manifest(schema=schema),
                           executor=support.SpyExecutor())
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(
        session, DEFAULT_SERVER, DEFAULT_TOOL, {"Password": "GEHEIM", "PASS_TOKEN": "X"}
    )
    assert result.ok is True, result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    allowed = [line for line in lines if line["decision"] == "allowed"][0]
    assert allowed["args_redacted"]["Password"] == "[redacted]"
    assert allowed["args_redacted"]["PASS_TOKEN"] == "[redacted]"
    assert "GEHEIM" not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


LONG = "A" * 300


def _gateway_with_text_field(tmp_path, *, arg_limit=65536):
    schema = support.simple_schema(**{"text": "string"})
    config = support.read_config(tmp_path, arg_limit_bytes=arg_limit)
    manifest = support.make_manifest(schema=schema)
    return make_gateway(
        tmp_path, config=config, manifest=manifest, executor=support.SpyExecutor()
    )


def test_t52_arguments_over_limit_are_bad_arguments(tmp_path):
    gateway = _gateway_with_text_field(tmp_path, arg_limit=200)
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"text": LONG})
    assert result.ok is False
    assert result.code == "bad_arguments"


def test_t52_long_value_truncated_in_audit_line(tmp_path):
    gateway = _gateway_with_text_field(tmp_path)
    _, session = make_session(make_store(tmp_path))
    result = gateway.call(session, DEFAULT_SERVER, DEFAULT_TOOL, {"text": LONG})
    assert result.ok is True, result.text
    lines = support.read_audit(tmp_path / "audit.jsonl")
    allowed = [line for line in lines if line["decision"] == "allowed"][0]
    shown = allowed["args_redacted"]["text"]
    assert shown.startswith("A" * 200)
    assert "gekürzt" in shown
    assert "300" in shown  # Hinweis nennt die Gesamtlänge

"""T6, T66 (R11, R58): eine fehlerhafte Policy-Datei verhindert den Start des
Proxys mit Exitcode 2; die Meldung nennt die Zeile und ist deutsch."""

from __future__ import annotations

import support_proxy

SERVER_A = support_proxy.SERVER_A
SCHEMA = support_proxy.SCHEMA_PATH

STDIO_ENTRIES = [
    {"id": SERVER_A, "transport": "stdio", "command": "wird-nicht-gestartet", "args": []}
]


def _valid_policy_lines(name: str = "t1") -> str:
    return (
        "mode: enforce\n"
        "tools:\n"
        f"  - name: {name}\n"
        f"    scope: {SERVER_A}:{name}\n"
        "    tags: []\n"
        "    approval: false\n"
        "    cost: 0\n"
        "    rules: {}\n"
        "    confirmed_sha256: \"\"\n"
        "    confirmed_by: \"\"\n"
        "    confirmed_at: \"\"\n"
    )


def _start_expecting_exit_2(tmp_path, policy_text: str):
    support_proxy.write_tree(
        tmp_path,
        servers_entries=STDIO_ENTRIES,
        tools={SERVER_A: {"t1": ("Lese eins", SCHEMA)}},
        policies_builder=lambda md: ({}),
    )
    policy_path = tmp_path / "policies" / f"{SERVER_A}.yaml"
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir(parents=True, exist_ok=True)
    policy_path.write_text(policy_text, encoding="utf-8")
    proc = support_proxy.run_proxy_cli(tmp_path)
    return proc


def test_t6_broken_yaml_prevents_start_with_line_number(tmp_path):
    """Fehlerhaftes YAML verhindert den Start; die Meldung nennt die Zeile (T6)."""
    proc = _start_expecting_exit_2(
        tmp_path, "mode: [unclosed\n  tools: broken here\n"
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Zeile" in proc.stderr
    assert "YAML" in proc.stderr


def test_t66_unknown_mode_prevents_start_with_line_number(tmp_path):
    """Ein unbekannter Modus verweigert den Start mit Zeilenangabe (T66)."""
    text = _valid_policy_lines().replace("mode: enforce", "mode: streh")
    proc = _start_expecting_exit_2(tmp_path, text)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Zeile" in proc.stderr
    assert "unbekannter Modus" in proc.stderr


def test_t66_unknown_tag_prevents_start_with_line_number(tmp_path):
    """Ein Tag ausserhalb der Aufzählung verweigert den Start mit Zeilenangabe (T66)."""
    text = _valid_policy_lines().replace("    tags: []", "    tags: [geheim]")
    proc = _start_expecting_exit_2(tmp_path, text)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Zeile" in proc.stderr
    assert "tags" in proc.stderr


def test_t66_text_approval_prevents_start_with_line_number(tmp_path):
    """approval als Text verweigert den Start mit Zeilenangabe (T66)."""
    text = _valid_policy_lines().replace("    approval: false", '    approval: "ja"')
    proc = _start_expecting_exit_2(tmp_path, text)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Zeile" in proc.stderr
    assert "approval" in proc.stderr


def test_t66_negative_cost_prevents_start_with_line_number(tmp_path):
    """Ein negativer cost verweigert den Start mit Zeilenangabe (T66)."""
    text = _valid_policy_lines().replace("    cost: 0", "    cost: -1")
    proc = _start_expecting_exit_2(tmp_path, text)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Zeile" in proc.stderr
    assert "cost" in proc.stderr

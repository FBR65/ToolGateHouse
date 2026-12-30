"""Helfer für die ST5-Tests: Beispielpolicies für den Preflight (T41, §20).

Der Aufbau nutzt die unabhängigen Referenzformeln aus support.py, damit die
Bestätigungen nicht vom Kern abhängen. Die Werkzeuge decken die Regelarten
aus R7 (path_within, host_allow,domain_allow), alle Schemaprüfungen, die ein
Schema hergibt, ein feldloses Werkzeug, einen unbestätigten Entwurf und
Abweichungen (Werkzeug im Manifest ohne Policy-Eintrag, Eintrag ohne
Manifest) ab.

Änderungen an den erzeugten Dateien (Kontrolle entfernen, Wert "/" setzen)
laufen über `yaml.safe_load` und `write_policy_yaml`, damit der Test nur die
Kontrolle berührt, nicht den Prüfstand.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import support
from support import (
    write_manifest_file,
    write_policy_yaml,
)

SERVER_A = "srv-a"
SERVER_B = "srv-b"

# (Name, Beschreibung, Schema, Regeln, Tags, Freigabe, Kosten)
_TOOLS_A: list[dict[str, Any]] = [
    {
        "name": "datei_lesen",
        "description": "Liest eine Datei im Arbeitsbereich.",
        "schema": support.simple_schema(pfad="string"),
        "rules": {"pfad": {"kind": "path_within", "value": ""}},  # Wert wird beigefügt
        "tags": (),
        "approval": False,
        "cost": 1,
    },
    {
        "name": "seite_holen",
        "description": "Holt eine Seite von einem erlaubten Host.",
        "schema": support.simple_schema(url="string"),
        "rules": {"url": {"kind": "host_allow", "value": ["docs.example.com"]}},
        "tags": ("external",),
        "approval": False,
        "cost": 2,
    },
    {
        "name": "post_senden",
        "description": "Sendet eine Nachricht an eine erlaubte Domäne.",
        "schema": support.simple_schema(empfaenger="string"),
        "rules": {"empfaenger": {"kind": "domain_allow", "value": ["example.com"]}},
        "tags": ("external", "write"),
        "approval": False,
        "cost": 3,
    },
    {
        "name": "rechner",
        "description": "Rechnet mit geprüften Werten.",
        "schema": {
            "type": "object",
            "properties": {
                # Aufzählung und Typ allein: das Aufzählungsfeld trägt keinen Typfall.
                "zahl": {"type": "integer", "minimum": 1, "maximum": 3},
                "wahl": {"type": "string", "enum": ["ja", "nein"], "maxLength": 4},
                "muster": {"type": "string", "pattern": "^tgh-[a-z]+$", "maxLength": 10},
            },
            "required": ["zahl", "wahl", "muster"],
        },
        "rules": {},
        "tags": (),
        "approval": False,
        "cost": 0,
    },
    {
        "name": "feldlos",
        "description": "Werkzeug ohne aufgezählte Felder.",
        "schema": {"type": "object"},
        "rules": {},
        "tags": (),
        "approval": False,
        "cost": 0,
    },
]

_TOOLS_B_CONFIRMED = [
    {
        "name": "begruessung",
        "description": "Grüsst einen Namen.",
        "schema": support.simple_schema(name="string"),
        "rules": {},
        "tags": (),
        "approval": False,
        "cost": 2,
    },
    {
        "name": "entwurf",
        "description": "Unbestätigter Entwurf.",
        "schema": support.simple_schema(text="string"),
        "rules": {},
        "tags": (),
        "approval": False,
        "cost": 0,
        "confirmed": False,
    },
    {
        # Freigabepflichtig: die Batterie läuft, die Konformprobe bleibt aus (R13).
        "name": "sperre",
        "description": "Freigabepflichtig gesperrtes Werkzeug.",
        "schema": support.simple_schema(name2="string"),
        "rules": {},
        "tags": ("private",),
        "approval": True,
        "cost": 2,
    },
    {
        # In der Policy, aber nicht im Manifest (R6).
        "name": "ghost_werkzeug",
        "description": "Steht in der Policy, fehlt im Manifest.",
        "schema": support.simple_schema(x="string"),
        "rules": {},
        "tags": (),
        "approval": False,
        "cost": 0,
    },
]

# Im Manifest, aber nicht in der Policy-Datei (abgewiesen, R6).
_MANIFEST_ONLY_B = {
    "name": "unsichtbar",
    "description": "Im Manifest, ohne Policy-Eintrag.",
    "schema": support.simple_schema(y="string"),
}


def _definition_eintrag(server: str, tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": tool["name"],
        "description": tool["description"],
        "input_schema": tool["schema"],
        "annotations": {},
        "definition_sha256": support.ref_definition_sha256(
            server, tool["name"], tool["description"], tool["schema"], {}
        ),
    }


def _policy_eintrag(
    server: str, tool: dict[str, Any], scope: str
) -> dict[str, Any]:
    definition_sha256 = support.ref_definition_sha256(
        server, tool["name"], tool["description"], tool["schema"], {}
    )
    confirmed = tool.get("confirmed", True)
    return {
        "name": tool["name"],
        "scope": scope,
        "tags": list(tool["tags"]),
        "approval": tool["approval"],
        "cost": tool["cost"],
        "rules": tool["rules"],
        "confirmed_sha256": (
            support.ref_confirmation_sha256(
                definition_sha256,
                scope,
                list(tool["tags"]),
                tool["approval"],
                float(tool["cost"]),
                tool["rules"],
            )
            if confirmed
            else ""
        ),
        "confirmed_by": "frank" if confirmed else "",
        "confirmed_at": "2026-12-30T10:00:00Z" if confirmed else "",
    }


def beispieldaten(ziel: Path, *, pfadbasis: Path | None = None) -> dict[str, Path]:
    """Schreibt Manifest und die zwei Policy-Dateien nach `ziel`; liefert die Pfade.

    `pfadbasis` ist das Basisverzeichnis der path_within-Regel der
    datei_lesen-Regel; ohne ihn gilt `ziel/arbeitsplatz`.
    """
    basis = (pfadbasis or ziel / "arbeitsplatz").resolve()
    tool_tools = [dict(tool) for tool in _TOOLS_A]
    for entry in tool_tools:
        if entry["name"] == "datei_lesen":
            entry["rules"] = {
                "pfad": {"kind": "path_within", "value": str(basis)}
            }
    # ghost_werkzeug steht allein in der Policy-Datei und fehlt im Manifest (R6,
    # Probe nicht_im_manifest); unsichtbar liegt nur im Manifest (R6, Probe
    # nicht_zugelassen).
    manifest_b_werkzeuge = [
        tool for tool in _TOOLS_B_CONFIRMED if tool["name"] != "ghost_werkzeug"
    ]
    manifest = {
        "servers": [
            {
                "id": SERVER_A,
                "fetched_at": "2026-12-30T10:00:00Z",
                "tools": [_definition_eintrag(SERVER_A, tool) for tool in tool_tools],
            },
            {
                "id": SERVER_B,
                "fetched_at": "2026-12-30T10:00:00Z",
                "tools": [
                    *[(_definition_eintrag(SERVER_B, tool)) for tool in manifest_b_werkzeuge],
                    _definition_eintrag(SERVER_B, _MANIFEST_ONLY_B),
                ],
            },
        ]
    }
    policies = {
        SERVER_A: [_policy_eintrag(SERVER_A, tool, f"{SERVER_A}:{tool['name']}") for tool in tool_tools],
        SERVER_B: [
            _policy_eintrag(SERVER_B, tool, f"{SERVER_B}:{tool['name']}")
            for tool in _TOOLS_B_CONFIRMED
        ],
    }
    ziel.mkdir(parents=True, exist_ok=True)
    manifest_path = write_manifest_file(ziel / "manifest.json", manifest)
    policy_dir = ziel / "policies"
    write_policy_yaml(policy_dir / f"{SERVER_A}.yaml", "enforce", policies[SERVER_A])
    write_policy_yaml(policy_dir / f"{SERVER_B}.yaml", "enforce", policies[SERVER_B])
    return {
        "manifest": manifest_path,
        "policy_dir": policy_dir,
        "srv_a": policy_dir / f"{SERVER_A}.yaml",
        "srv_b": policy_dir / f"{SERVER_B}.yaml",
    }


def lese_policy(pfad: Path) -> dict[str, Any]:
    import yaml

    return yaml.safe_load(pfad.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def schreibe_policy(pfad: Path, daten: dict[str, Any]) -> None:
    import yaml

    pfad.write_text(
        yaml.safe_dump(daten, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )


def bestaetige_neu(policy_pfad: Path, manifest_pfad: Path, server: str, werkzeug: str) -> None:
    """Setzt confirmed_sha256 aus den Werten des Eintrags neu (unabhängige Formel).

    So bleibt der Prüfstand konsistent, wenn der Test die Werte einer Regel
    absichtlich ändert (T41-3: entartete Basis, T41-2: entfernte Kontrolle ohne
    Neubestätigung), und verlässt sich dabei nicht auf den Kern.
    """
    dokument = lese_policy(policy_pfad)
    import json

    manifest_dict = json.loads(manifest_pfad.read_text(encoding="utf-8"))
    definitionen = {
        eintrag["id"]: {tool["name"]: tool for tool in eintrag["tools"]}
        for eintrag in manifest_dict["servers"]
    }
    for eintrag in dokument["tools"]:
        if not isinstance(eintrag, dict) or eintrag.get("name") != werkzeug:
            continue
        definition = definitionen[server][werkzeug]
        eintrag["confirmed_sha256"] = support.ref_confirmation_sha256(
            definition["definition_sha256"],
            eintrag["scope"],
            eintrag["tags"],
            bool(eintrag.get("approval", False)),
            float(eintrag["cost"]),
            eintrag["rules"],
        )
    schreibe_policy(policy_pfad, dokument)


def entferne_kontrolle(pfad: Path, werkzeug: str, feld: str) -> None:
    """Entfernt die Regel eines Werkzeugs (entfernte Kontrolle, T41)."""
    daten = lese_policy(pfad)
    for eintrag in daten["tools"]:
        if eintrag["name"] == werkzeug:
            eintrag["rules"].pop(feld, None)
    schreibe_policy(pfad, daten)

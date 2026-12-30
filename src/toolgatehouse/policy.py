"""Policy: YAML laden und prüfen, Bestätigung schreiben, Status melden (R7 bis R12).

Geladene, geprüfte Objekte (PolicyServer) gehen an den Kern; eine ungültige
Datei wird als PolicyError markiert, damit jeder Aufruf mit policy_invalid
endet (R11, R15). Die deutsche Meldung nennt die Zeile.
"""

from __future__ import annotations

import datetime as _dt
import getpass
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from .core import (
    PolicyError,
    PolicyServer,
    PolicyTool,
    ToolDefinition,
    confirmation_hash,
    is_redacted_name,
    term_ground,
)

_VALID_TAGS = frozenset({"private", "untrusted", "external", "write"})
_VALID_MODES = frozenset({"enforce", "shadow"})
_VALID_KINDS = frozenset({"path_within", "host_allow", "domain_allow"})

REQUIRED_TOOL_KEYS = ("name", "scope", "tags", "cost", "rules")
REQUIRED_CONFIRM_KEYS = ("confirmed_sha256", "confirmed_by", "confirmed_at")


class PolicyFileError(Exception):
    """Ungültige Policy-Datei; die deutsche Meldung nennt die Zeile (R11)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


# ---------------------------------------------------------------------------
# Zeilen der YAML-Struktur
# ---------------------------------------------------------------------------


def _compose(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        text = handle.read()
    return yaml.compose(text, Loader=yaml.SafeLoader)


def _walk_lines(node: Any) -> list[tuple[Any, Any]]:
    """Alle (Sclüssel, Wert)-Paare einer Mapping-Struktur einschliesslich Knoten."""
    pairs: list[tuple[Any, Any]] = []
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            pairs.append((key, value))
            pairs.extend(_walk_lines(value))
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            pairs.extend(_walk_lines(item))
    return pairs


def _line_of(root: Any, key: str) -> int:
    """Zeile des ersten Knotens mit dem Schlüsselnamen oder 1."""
    for key_node, _value in _walk_lines(root):
        if isinstance(key_node, yaml.ScalarNode) and str(key_node.value) == key:
            return int(key_node.start_mark.line) + 1
    return 1


def _line_of_tool_key(root: Any, tool_name: str, key: str | None) -> int:
    """Zeile eines Werkzeugschlüssels: erst das Werkzeug, dann der Feldname."""
    for key_node, value in _walk_lines(root):
        if (
            isinstance(key_node, yaml.ScalarNode)
            and str(key_node.value) == "name"
            and isinstance(value, yaml.ScalarNode)
            and str(value.value) == tool_name
        ):
            if key is None:
                return int(key_node.start_mark.line) + 1
            mapping = _enclosing_mapping(root, key_node)
            if mapping is not None:
                for sub_key, sub_value in mapping.value:
                    if (
                        isinstance(sub_key, yaml.ScalarNode)
                        and str(sub_key.value) == key
                    ):
                        return int(sub_key.start_mark.line) + 1
            return int(key_node.start_mark.line) + 1
    return _line_of(root, key) if key else 1


def _enclosing_mapping(root: Any, target: Any) -> Any:
    """Findet die Zuordnung, deren Wert der Zielknoten ist."""
    if isinstance(root, yaml.MappingNode):
        for _key, value in root.value:
            if value is target:
                return root
            found = _enclosing_mapping(value, target)
            if found is not None:
                return found
    elif isinstance(root, yaml.SequenceNode):
        for item in root.value:
            found = _enclosing_mapping(item, target)
            if found is not None:
                return found
    return None


# ---------------------------------------------------------------------------
# Laden und prüfen
# ---------------------------------------------------------------------------


def policy_path(policy_dir: str, server_id: str) -> Path:
    return Path(policy_dir) / f"{server_id}.yaml"


def load_policy(policy_dir: str, server_id: str) -> PolicyServer:
    """Liest und prüft die Policy-Datei; Fehler enden mit Zeile (R11)."""
    path = policy_path(policy_dir, server_id)
    if not path.exists():
        raise FileNotFoundError(str(path))
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        line = 1
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line = mark.line + 1
        raise PolicyFileError(f"Zeile {line}: das YAML liess sich nicht lesen ({exc}).") from exc
    composer = _compose(path)
    tools, mode = _validated(doc, composer)
    return PolicyServer(server_id=server_id, mode=mode, tools=tools)


def _invalid(composer: Any, message: str, *, tool: str | None = None, key: str | None = None) -> PolicyFileError:
    line = _line_of_tool_key(composer, tool, key) if tool else _line_of(composer, key or "mode")
    return PolicyFileError(f"Zeile {line}: {message}")


def _validated(doc: Any, composer: Any) -> tuple[dict[str, PolicyTool], str]:
    if not isinstance(doc, Mapping):
        raise _invalid(composer, "die Datei ist keine Zuordnung.", key="mode")
    mode = doc.get("mode", "enforce")
    if mode not in _VALID_MODES:
        raise _invalid(composer, f"unbekannter Modus {mode!r}.", key="mode")
    raw_tools = doc.get("tools", [])
    if not isinstance(raw_tools, list):
        raise _invalid(composer, "tools ist keine Liste.", key="tools")
    tools: dict[str, PolicyTool] = {}
    for entry in raw_tools:
        tool = _validated_tool(entry, composer)
        tools[tool.name] = tool
    return tools, str(mode)


def _validated_tool(entry: Any, composer: Any) -> PolicyTool:
    if not isinstance(entry, Mapping):
        raise _invalid(composer, "ein Werkzeug ist keine Zuordnung.", key="name")
    name = entry.get("name")
    for key in REQUIRED_TOOL_KEYS:
        if key not in entry:
            raise _invalid(
                composer, f"der Pflichtwert {key} fehlt.", tool=str(name), key=key
            )
    for key in REQUIRED_CONFIRM_KEYS:
        if key not in entry:
            raise _invalid(
                composer, f"das Feld {key} fehlt.", tool=str(name), key=key
            )
    tool_name = str(name)
    scope = entry["scope"]
    if not isinstance(scope, str) or not scope:
        raise _invalid(composer, "scope ist keine Zeichenkette.", tool=tool_name, key="scope")
    tags_raw = entry["tags"]
    if not isinstance(tags_raw, list) or any(
        not isinstance(tag, str) or tag not in _VALID_TAGS for tag in tags_raw
    ):
        raise _invalid(
            composer, "tags ist keine Teilmenge aus private, untrusted, external, write.",
            tool=tool_name, key="tags",
        )
    approval = entry.get("approval", False)
    if not isinstance(approval, bool):
        raise _invalid(
            composer, "approval ist kein Wahrheitswert.", tool=tool_name, key="approval"
        )
    cost = entry["cost"]
    if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
        raise _invalid(
            composer, "cost ist keine Zahl ab 0.", tool=tool_name, key="cost"
        )
    rules = entry["rules"]
    if not isinstance(rules, Mapping):
        raise _invalid(composer, "rules ist keine Zuordnung.", tool=tool_name, key="rules")
    checked_rules: dict[str, dict[str, Any]] = {}
    for field_name, rule in rules.items():
        if not isinstance(field_name, str):
            raise _invalid(
                composer, "ein Regel-Feldname ist keine Zeichenkette.",
                tool=tool_name, key=str(field_name),
            )
        if not isinstance(rule, Mapping):
            raise _invalid(
                composer, f"die Regel zu {field_name} ist keine Zuordnung.",
                tool=tool_name, key=field_name,
            )
        kind = rule.get("kind")
        if kind not in _VALID_KINDS:
            raise _invalid(
                composer, f"unbekannte Regelart {kind!r} bei {field_name}.",
                tool=tool_name, key=field_name,
            )
        value = rule.get("value")
        if kind == "path_within":
            if not isinstance(value, str) or not value.startswith("/"):
                raise _invalid(
                    composer, f"path_within verlangt einen absoluten Pfad bei {field_name}.",
                    tool=tool_name, key=field_name,
                )
        else:
            if (
                not isinstance(value, list)
                or not value
                or any(not isinstance(item, str) for item in value)
            ):
                raise _invalid(
                    composer, f"{kind} verlangt eine Liste von Hostnamen oder Domains bei {field_name}.",
                    tool=tool_name, key=field_name,
                )
        checked_rules[field_name] = {"kind": kind, "value": value}

    confirmed = entry.get("confirmed_sha256")
    confirmed_str = "" if confirmed is None else str(confirmed)
    terms_raw = entry.get("terms", [])
    if not isinstance(terms_raw, list) or any(not isinstance(item, str) for item in terms_raw):
        raise _invalid(
            composer, "terms ist keine Liste von Term-IDs.", tool=tool_name, key="terms"
        )
    hashes_raw = entry.get("term_sha256", {})
    if not isinstance(hashes_raw, Mapping):
        raise _invalid(
            composer, "term_sha256 ist keine Zuordnung.", tool=tool_name, key="term_sha256"
        )
    for term_id in terms_raw:
        if term_id not in hashes_raw:
            raise _invalid(
                composer,
                f"zu der Term-ID {term_id} fehlt der Hash in term_sha256.",
                tool=tool_name, key="term_sha256",
            )
    gebunden = tuple((term_id, str(hashes_raw[term_id])) for term_id in terms_raw)
    return PolicyTool(
        name=tool_name,
        scope=scope,
        tags=tuple(tags_raw),
        approval=approval,
        cost=float(cost),
        rules=checked_rules,
        confirmed_sha256=confirmed_str,
        confirmed_by=str(entry.get("confirmed_by", "") or ""),
        confirmed_at=str(entry.get("confirmed_at", "") or ""),
        terms=gebunden,
    )


def load_policies(
    policy_dir: str, server_ids: Sequence[str]
) -> dict[str, PolicyServer | PolicyError]:
    """Liest je Server die Policy; Fehlende Dateien fehlen im Ergebnis
    (policy_missing), ungültige werden zu PolicyError (policy_invalid, R11)."""
    out: dict[str, PolicyServer | PolicyError] = {}
    for server_id in server_ids:
        path = policy_path(policy_dir, server_id)
        if not path.exists():
            continue
        try:
            out[server_id] = load_policy(policy_dir, server_id)
        except PolicyFileError as exc:
            out[server_id] = PolicyError(server_id=server_id, message=exc.message)
    return out


def policy_waechter(
    policy_dir: str, server_ids: Sequence[str]
) -> Callable[[], dict[str, PolicyServer | PolicyError] | None]:
    """Erzeugt die Nachladeschelle des Betriebs (R11, T79).

    Der Wirtsprozess gibt sie dem Kern; sie liefert None, solange sich keine
    Policy-Datei geändert hat, sonst die frisch geladenen Objekte (ungültige
    Dateien darin als PolicyError, damit jeder Aufruf policy_invalid endet).
    Ein Fehlschlag des Lesens verändert die Merker nicht; der nächste Aufruf
    versucht es erneut.
    """
    merker: dict[str, tuple[int, int] | None] = {}

    def stamp(pfad: Path) -> tuple[int, int] | None:
        try:
            umgang = pfad.stat()
        except OSError:
            return None
        return (umgang.st_mtime_ns, umgang.st_size)

    def seite() -> dict[str, PolicyServer | PolicyError] | None:
        vorher = dict(merker)
        geaendert = False
        for server_id in server_ids:
            stand = stamp(policy_path(policy_dir, server_id))
            if merker.get(server_id) != stand:
                geaendert = True
                merker[server_id] = stand
        if not geaendert:
            return None
        try:
            return load_policies(policy_dir, server_ids)
        except OSError:
            merker.clear()
            merker.update(vorher)
            return None

    return seite


# ---------------------------------------------------------------------------
# Bestätigung (R8, R9) und Status (R10)
# ---------------------------------------------------------------------------


def _validate_for_confirm(
    mode: Any,
    definition: ToolDefinition,
    entry: Mapping[str, Any],
    extra_redact_keys: Sequence[str],
) -> tuple[str | None, str | None]:
    """Die Verweigergründe aus R9 als (Meldung, Feld); None heisst angenommen."""
    for key in REQUIRED_TOOL_KEYS:
        if key not in entry:
            return f"der Pflichtwert {key} fehlt.", key
    if mode not in _VALID_MODES:
        return f"unbekannter Modus {mode!r}.", "mode"
    tags_raw = entry.get("tags")
    if not isinstance(tags_raw, list) or any(
        not isinstance(tag, str) or tag not in _VALID_TAGS for tag in tags_raw
    ):
        return "tags ist keine Teilmenge aus private, untrusted, external, write.", "tags"
    approval = entry.get("approval", False)
    if not isinstance(approval, bool):
        return "approval ist kein Wahrheitswert.", "approval"
    cost = entry.get("cost")
    if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
        return "cost ist keine Zahl ab 0.", "cost"
    rules = entry.get("rules")
    if not isinstance(rules, Mapping):
        return "rules ist keine Zuordnung.", "rules"
    schema = definition.input_schema or {}
    fields = schema.get("properties", {}) if isinstance(schema, Mapping) else {}
    for field_name, rule in rules.items():
        if not isinstance(field_name, str) or field_name not in fields:
            return (
                f"die Regel sitzt auf dem Feld {field_name}, das nicht im Schema steht.", field_name
            )
        if not isinstance(rule, Mapping):
            return f"die Regel zu {field_name} ist keine Zuordnung.", field_name
        kind = rule.get("kind")
        if kind not in _VALID_KINDS:
            return f"unbekannte Regelart {kind!r} bei {field_name}.", field_name
        value = rule.get("value")
        if kind == "path_within":
            if not isinstance(value, str) or not value.startswith("/"):
                return f"path_within verlangt einen absoluten Pfad bei {field_name}.", field_name
        else:
            if (
                not isinstance(value, list)
                or not value
                or any(not isinstance(item, str) for item in value)
            ):
                return (
                    f"{kind} verlangt eine Liste von Hostnamen oder Domains bei {field_name}.",
                    field_name,
                )
        if is_redacted_name(field_name, extra_redact_keys):
            return (
                f"die Regel auf {field_name} sitzt auf einem redigierten Feldnamen.", field_name
            )
    if "write" in tags_raw and float(cost) == 0:
        return "der Tag write verlangt Kosten über 0.", "cost"
    return None, None


def confirm_policy(
    manifest_obj: Any,
    policy_dir: str,
    server_id: str,
    tool_name: str,
    extra_redact_keys: tuple[str, ...] = (),
    terms_dir: str | None = None,
) -> PolicyTool:
    """Setzt confirmed_* aus Manifest und aktueller Datei (R9, R4, R5)."""
    from . import terms as _terms

    path = policy_path(policy_dir, server_id)
    if not path.exists():
        raise PolicyFileError(f"Es existiert keine Policy-Datei für {server_id}.")
    definition = manifest_obj.definition_of(server_id, tool_name)
    if definition is None:
        raise PolicyFileError(
            f"Das Manifest enthält kein Werkzeug {tool_name} auf {server_id}."
        )
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    entry = _tool_entry(doc, tool_name)
    if entry is None:
        raise PolicyFileError(
            f"Die Policy-Datei enthält kein Werkzeug {tool_name}."
        )
    mode = doc.get("mode", "enforce") if isinstance(doc, Mapping) else None
    failure, key = _validate_for_confirm(mode, definition, entry, extra_redact_keys)
    if failure is not None:
        composer = _compose(path)
        raise _invalid(composer, failure, tool=tool_name, key=key)
    terms_raw = entry.get("terms", [])
    if not isinstance(terms_raw, list) or any(not isinstance(item, str) for item in terms_raw):
        composer = _compose(path)
        raise _invalid(composer, "terms ist keine Liste von Term-IDs.", tool=tool_name, key="terms")
    if len(set(terms_raw)) != len(terms_raw):
        composer = _compose(path)
        raise _invalid(composer, "terms führt eine Term-ID doppelt.", tool=tool_name, key="terms")
    basis = terms_dir if terms_dir is not None else _terms.terms_dir_from_env()
    try:
        gebunden = _terms.terme_fuer_policy(basis, list(terms_raw))
    except _terms.TermsError as exc:
        composer = _compose(path)
        raise _invalid(composer, exc.message, tool=tool_name, key="terms") from exc
    scope = entry["scope"]
    tags = list(entry["tags"])
    approval = bool(entry.get("approval", False))
    cost = float(entry["cost"])
    rules = {name: dict(rule) for name, rule in entry["rules"].items()}
    term_liste = [{"id": term_id, "term_sha256": wert} for term_id, wert in gebunden.items()]
    entry["term_sha256"] = dict(gebunden)
    entry["confirmed_sha256"] = confirmation_hash(
        definition.definition_sha256, scope, tags, approval, cost, rules, terms=term_liste
    )
    entry["confirmed_by"] = getpass.getuser()
    entry["confirmed_at"] = _dt.datetime.now(_dt.UTC).replace(
        microsecond=0
    ).isoformat().replace("+00:00", "Z")
    _tool_entry(doc, tool_name, replace=entry)
    path.write_text(
        yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    return PolicyTool(
        name=tool_name,
        scope=scope,
        tags=tuple(tags),
        approval=approval,
        cost=cost,
        rules=rules,
        confirmed_sha256=entry["confirmed_sha256"],
        confirmed_by=entry["confirmed_by"],
        confirmed_at=entry["confirmed_at"],
        terms=tuple((term_id, wert) for term_id, wert in gebunden.items()),
    )


def _tool_entry(
    doc: Any, tool_name: str, replace: Mapping[str, Any] | None = None
) -> dict[str, Any] | None:
    """Werkzeugzeile zum Namen; ein Eintrag ohne name wird als Kandidat
    zurückgegeben, damit `policy confirm` den fehlenden Pflichtwert benennt
    (R9, T8) statt das Werkzeug als unbelegt zu melden."""
    if not isinstance(doc, Mapping) or not isinstance(doc.get("tools"), list):
        return None
    unlabeled: tuple[int, Mapping[str, Any]] | None = None
    for index, entry in enumerate(doc["tools"]):
        if not isinstance(entry, Mapping):
            continue
        if entry.get("name") == tool_name:
            if replace is not None:
                doc["tools"][index] = dict(replace)
            return dict(entry)
        if "name" not in entry and unlabeled is None:
            unlabeled = (index, entry)
    if unlabeled is not None and replace is None:
        return dict(unlabeled[1])
    return None


def policy_status(
    manifest_obj: Any,
    policy_dir: str,
    server_id: str,
    extra_redact_keys: tuple[str, ...] = (),
    terms_dir: str | None = None,
) -> list[tuple[str, str, str]]:
    """Meldet je Werkzeug bestaetigt, veraltet oder unbestaetigt mit Grund (R10, R6)."""
    from . import terms as _terms

    terms_dir_from_env = _terms.terms_dir_from_env
    path = policy_path(policy_dir, server_id)
    out: list[tuple[str, str, str]] = []
    if not path.exists():
        servers = manifest_obj.servers.get(server_id, {})
        for name in sorted(servers):
            out.append((name, "unbestaetigt", "keine Policy-Datei"))
        return out
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw_tools = doc.get("tools", []) if isinstance(doc, Mapping) else []
    servers = manifest_obj.servers.get(server_id, {})
    for entry in raw_tools:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name", ""))
        definition = servers.get(name)
        if definition is None:
            out.append((name, "unbestaetigt", "kein Manifest-Eintrag"))
            continue
        confirmed = str(entry.get("confirmed_sha256", "") or "")
        if not confirmed:
            out.append((name, "unbestaetigt", "nicht bestätigt"))
            continue
        hashes = entry.get("term_sha256", {}) if isinstance(entry, Mapping) else {}
        if not isinstance(hashes, Mapping):
            hashes = {}
        gebunden = tuple(
            (term_id, str(hashes.get(term_id, "")))
            for term_id in (entry.get("terms", []) or [])
            if isinstance(term_id, str)
        )
        ground = term_ground(
            PolicyTool(
                name=name,
                scope=str(entry.get("scope", "")),
                tags=tuple(entry.get("tags", [])),
                approval=bool(entry.get("approval", False)),
                cost=float(entry.get("cost", 0.0)),
                rules={},
                confirmed_sha256=confirmed,
                confirmed_by="",
                confirmed_at="",
                terms=gebunden,
            ),
            terms_dir if terms_dir is not None else terms_dir_from_env(),
        )
        if ground:
            out.append((name, "veraltet", ground))
            continue
        expected = confirmation_hash(
            definition.definition_sha256,
            entry.get("scope", ""),
            entry.get("tags", []),
            bool(entry.get("approval", False)),
            float(entry.get("cost", 0.0)),
            entry.get("rules", {}),
            terms=[{"id": term_id, "term_sha256": wert} for term_id, wert in gebunden],
        )
        if confirmed == expected:
            out.append((name, "bestaetigt", ""))
        else:
            out.append((name, "veraltet", "Bestätigung passt nicht zu Definition und Regeln"))
    # Neue Werkzeuge im Manifest bleiben unbestaetigt (R10).
    named = {item[0] for item in out}
    for name in sorted(set(servers) - named):
        out.append((name, "unbestaetigt", "fehlt in der Policy-Datei"))
    return out

"""Kommandozeile: session add/revoke, audit verify, policy confirm/status (R56, R58).

Exitcodes: 0 Erfolg, 1 ungültige Prüfung, 2 Konfigurations- und Dateifehler;
Meldungen sind deutsch und laufen auf die Standardfehlerausgabe.
"""

from __future__ import annotations

import argparse
import hashlib
import secrets
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from . import audit as _audit
from . import policy as _policy
from .config import Config, from_env
from .core import ToolGateError
from .policy import PolicyFileError
from .proxy import PROXY_TRANSPORTS
from .store import Store


def main(argv: Sequence[str] | None = None) -> int:
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)
        handler = args.handler
        config = from_env()
        if handler == _session_add:
            return _session_add(parser, config, args)
        if handler == _session_revoke:
            return _session_revoke(parser, config, args)
        if handler == _audit_verify:
            return _audit_verify(parser, config, args)
        if handler == _discover:
            return _discover(parser, config, args)
        if handler == _policy_confirm:
            return _policy_confirm(parser, config, args)
        if handler == _policy_status:
            return _policy_status(parser, config, args)
        if handler == _token_add:
            return _token_add(parser, config, args)
        if handler == _approval:
            return _approval(parser, config, args)
        if handler == _proxy:
            return _proxy(parser, config, args)
        if handler == _preflight:
            return _preflight(parser, config, args)
        parser.error("Es ist kein gültiges Kommando gegeben.")
        return 2
    except ToolGateError as exc:
        print(exc.message, file=sys.stderr)
        return 2
    except PolicyFileError as exc:
        print(f"Die Policy-Datei ist fehlerhaft: {exc.message}", file=sys.stderr)
        return 2
    except yaml.YAMLError as exc:
        print(f"Das YAML liess sich nicht lesen: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"Die Datei liess sich nicht lesen: {exc}", file=sys.stderr)
        return 2


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="toolgatehouse",
        description="Least-Privilege-Gateway für Werkzeuge von KI-Agenten.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="KOMMANDO")

    session = commands.add_parser("session", help="Sitzungen anlegen und widerrufen")
    session_commands = session.add_subparsers(dest="action", required=True, metavar="AKTION")

    session_add = session_commands.add_parser("add", help="Sitzung anlegen und Token ausgeben")
    session_add.add_argument("--subject", required=True, help="Subjekt der Sitzung")
    session_add.add_argument(
        "--scopes", action="append", default=[], required=True, help="Scope, mehrfach erlaubt"
    )
    session_add.add_argument("--max-calls", type=int, default=None, help="Aufrufgrenze (Vorgabe K15)")
    session_add.add_argument(
        "--spend-limit", type=float, default=None, help="Ausgabengrenze (Vorgabe K16)"
    )
    session_add.set_defaults(handler=_session_add)

    session_revoke = session_commands.add_parser("revoke", help="Sitzung widerrufen")
    session_revoke.add_argument("session_id", help="Kennung der Sitzung")
    session_revoke.set_defaults(handler=_session_revoke)

    audit = commands.add_parser("audit", help="Protokoll prüfen")
    audit_commands = audit.add_subparsers(dest="action", required=True, metavar="AKTION")
    audit_verify = audit_commands.add_parser("verify", help="Kette und Anker prüfen")
    audit_verify.add_argument(
        "--anchor", action="store_true", help="zusätzlich die volle Ankerdeckung verlangen"
    )
    audit_verify.set_defaults(handler=_audit_verify)

    discover = commands.add_parser(
        "discover", help="Werkzeuge erkennen: Manifest und Entwürfe schreiben"
    )
    discover.set_defaults(handler=_discover)

    policy = commands.add_parser("policy", help="Policies bestätigen und melden")
    policy_commands = policy.add_subparsers(dest="action", required=True, metavar="AKTION")
    policy_confirm = policy_commands.add_parser("confirm", help="Werkzeug bestätigen")
    policy_confirm.add_argument("server", help="Serverkennung")
    policy_confirm.add_argument("tool", help="Werkzeugname")
    policy_confirm.set_defaults(handler=_policy_confirm)
    policy_status = policy_commands.add_parser("status", help="Bestätigungsstand melden")
    policy_status.add_argument("server", help="Serverkennung")
    policy_status.set_defaults(handler=_policy_status)

    token = commands.add_parser("token", help="Freigabe-Token ausgeben")
    token_commands = token.add_subparsers(dest="action", required=True, metavar="AKTION")
    token_add = token_commands.add_parser(
        "add", help="Token aus 32 Zufallsbytes erzeugen und den sha256 ablegen"
    )
    token_add.add_argument("--subject", required=True, help="Subjekt des Tokens")
    token_add.add_argument("--role", required=True, help="Rolle: gateway, read oder approve")
    token_add.set_defaults(handler=_token_add)

    approval_cmd = commands.add_parser(
        "approval",
        help="Freigabedienst starten (ohne weiteres Wort) oder 'drop KENNUNG' heben",
    )
    approval_cmd.add_argument(
        "aktion", nargs="?", default="", help='''"drop" — eine Anfrage aufheben'''
    )
    approval_cmd.add_argument(
        "kennung", nargs="?", default="", help="Kennung der Anfrage bei 'drop'"
    )
    approval_cmd.set_defaults(handler=_approval)

    proxy_cmd = commands.add_parser(
        "proxy",
        help="MCP-Proxy starten (stdio oder Streamable HTTP unter /mcp)",
    )
    proxy_cmd.add_argument(
        "--transport",
        choices=PROXY_TRANSPORTS,
        default="http",
        help="Transportform des Proxys (Vorgabe http)",
    )
    proxy_cmd.set_defaults(handler=_proxy)

    preflight_cmd = commands.add_parser(
        "preflight",
        help="Erzeugte Angriffsfälle gegen den Kern fahren (Ersatzaufbau, R59)",
    )
    preflight_cmd.add_argument(
        "--grundlinie-erneuern",
        action="store_true",
        help="die Grundlinie der Kontrollen neu schreiben (R59, K27, T80)",
    )
    preflight_cmd.set_defaults(handler=_preflight)
    return parser


# ---------------------------------------------------------------------------
# Kommandos
# ---------------------------------------------------------------------------


def _session_add(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    store = Store(config.db_path)
    try:
        store.ensure_schema()
        token = secrets.token_bytes(32).hex()
        now = time.time()
        session_id = store.create_session(
            subject=args.subject,
            scopes=tuple(args.scopes),
            max_calls=args.max_calls if args.max_calls is not None else config.max_calls,
            spend_limit=(
                args.spend_limit if args.spend_limit is not None else config.spend_limit
            ),
            token_sha256=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            ttl_s=float(config.session_ttl_s),
            now=now,
        )
    finally:
        store.close()
    print(f"Sitzung {session_id} wurde angelegt (gültig für {config.session_ttl_s} s).")
    print(token)
    return 0


def _session_revoke(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    store = Store(config.db_path)
    try:
        store.ensure_schema()
        revoked = store.revoke_session(args.session_id, time.time())
    finally:
        store.close()
    if not revoked:
        print(f"Die Sitzung {args.session_id} wurde nicht gefunden.", file=sys.stderr)
        return 2
    print(f"Die Sitzung {args.session_id} wurde widerrufen.")
    return 0


def _audit_verify(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    if args.anchor:
        if bool(config.anchor_path) and bool(config.anchor_url):
            print(
                "Es sind beide Ankerziele gesetzt; prüfen ist nicht eindeutig.", file=sys.stderr
            )
            return 2
        if not config.anchor_path and not config.anchor_url:
            print("Es ist kein Ankerziel gesetzt; --anchor braucht eines.", file=sys.stderr)
            return 2
        target = config.anchor_path or config.anchor_url
        ok, message = _audit.verify_anchor(
            config.audit_path, target, config.anchor_timeout_s
        )
    else:
        ok, message = _audit.verify_chain(config.audit_path)
    if ok:
        print(message)
        return 0
    print(message, file=sys.stderr)
    return 1


def _discover(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    """R56: Werkzeuge erkennen und Manifest samt Entwürfe schreiben."""
    from . import discover as _discover_mod

    result = _discover_mod.run_discovery(config)
    total = sum(result.tool_counts.values())
    server_count = len(result.tool_counts)
    print(f"Die Erkennung hat {total} Werkzeuge auf {server_count} Servern erkannt.")
    print(f"Manifest: {result.manifest_path}")
    for server_id, count in result.tool_counts.items():
        print(f"Erkannt je Server: {server_id} = {count}")
    for draft in result.drafts:
        print(f"Entwurf geschrieben: {draft}")
    if not result.drafts:
        print(
            "Es ist kein Entwurf geschrieben; es fehlt kein Werkzeug gegenüber der Policy."
        )
    return 0


def _policy_confirm(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    from .core import Manifest

    manifest = Manifest.from_file(config.manifest_path)
    tool = _policy.confirm_policy(
        manifest,
        config.policy_dir,
        args.server,
        args.tool,
        config.redact_keys,
    )
    print(f"Das Werkzeug {args.tool} auf {args.server} ist durch {tool.confirmed_by} bestätigt.")
    return 0


def _policy_status(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    from .core import Manifest

    manifest = Manifest.from_file(config.manifest_path)
    rows = _policy.policy_status(
        manifest, config.policy_dir, args.server, config.redact_keys
    )
    if not rows:
        print(f"Für {args.server} ist kein Werkzeug bekannt.")
        return 0
    for name, state, reason in rows:
        suffix = f" ({reason})" if reason else ""
        print(f"{name}: {state}{suffix}")
    return 0


def _token_add(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    """R35: Token aus 32 zufälligen Bytes; nur sein sha256 landet in der Datei (Rechte 600)."""
    from .approval import APPROVAL_ROLES

    if args.role not in APPROVAL_ROLES:
        print(
            f"Die Rolle {args.role} ist unbekannt; erlaubt sind"
            f" {', '.join(APPROVAL_ROLES)}.",
            file=sys.stderr,
        )
        return 2
    token = secrets.token_bytes(32).hex()
    sha256_value = hashlib.sha256(token.encode("utf-8")).hexdigest()
    _write_tokens_file(config.approval_tokens_file, sha256_value, args.subject, args.role)
    print(
        f"Das Token für {args.subject} ({args.role}) ist abgelegt;"
        " es wird nur einmal ausgegeben."
    )
    print(token)
    return 0


def _write_tokens_file(path: str, sha256_value: str, subject: str, role: str) -> None:
    """R35: die Liste trägt nur Hashes mit Subjekt und Rolle; Rechte 600."""
    import os

    entries: list[dict[str, Any]] = []
    source = Path(path)
    if source.exists():
        try:
            loaded = yaml.safe_load(source.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ToolGateError(
                "config", f"Das Token-YAML liess sich nicht lesen: {exc}"
            ) from exc
        if isinstance(loaded, list):
            entries = [entry for entry in loaded if isinstance(entry, dict)]
    entries.append({"sha256": sha256_value, "subject": subject, "role": role})
    document = yaml.safe_dump(entries, sort_keys=False)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(document)
    os.chmod(path, 0o600)


def _approval(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    """R56: startet den Freigabedienst oder hebt eine Anfrage auf (R62)."""
    if args.aktion == "":
        return _approval_serve(config)
    if args.aktion == "drop":
        if not args.kennung:
            print("approval drop braucht die Kennung einer Anfrage.", file=sys.stderr)
            return 2
        return _approval_drop(config, args.kennung)
    print(
        f"Das Unterkommando {args.aktion} ist unbekannt; ohne es startet der Dienst.",
        file=sys.stderr,
    )
    return 2


def _approval_drop(config: Config, request_id: str) -> int:
    """R62: setzt die Anfrage auf expired; danach erzeugt R29 eine neue Anfrage."""
    store = Store(config.db_path)
    try:
        store.ensure_schema()
        dropped = store.drop_request(request_id)
    finally:
        store.close()
    if not dropped:
        print(f"Die Anfrage {request_id} wurde nicht gefunden.", file=sys.stderr)
        return 2
    print(f"Die Anfrage {request_id} wurde aufgehoben (expired).")
    return 0


def _approval_serve(config: Config) -> int:
    """R27: uvicorn startet die App toolgatehouse.approval:app."""
    import uvicorn

    from . import approval

    uvicorn.run(approval.app, host=config.approval_host, port=config.approval_port)
    return 0


def _proxy(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    """R56, R50: startet den MCP-Proxy über stdio oder Streamable HTTP."""
    from . import proxy as _proxy_mod

    _proxy_mod.run_proxy(config, transport=args.transport)
    return 0


def _preflight(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    """R56, R59: erzeugte Angriffsfälle gegen den Kern; 0 bestanden, 1 sonst, 2 Startfehler."""
    from . import preflight as _preflight_mod

    erneuern = bool(getattr(args, "grundlinie_erneuern", False))
    return _preflight_mod.run_preflight(config, grundlinie_erneuern=erneuern)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

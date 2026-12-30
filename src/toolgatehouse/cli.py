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
        if handler == _policy_confirm:
            return _policy_confirm(parser, config, args)
        if handler == _policy_status:
            return _policy_status(parser, config, args)
        if handler == _token_add:
            return _token_add(parser, config, args)
        if handler == _approval:
            return _approval(parser, config, args)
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
    raise NotImplementedError("ST2 GREEN: _token_add")


def _approval(parser: argparse.ArgumentParser, config: Config, args: argparse.Namespace) -> int:
    """R56: startet den Freigabedienst oder hebt eine Anfrage auf (R62)."""
    raise NotImplementedError("ST2 GREEN: _approval")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

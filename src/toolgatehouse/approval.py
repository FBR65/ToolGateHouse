"""Freigabedienst: FastAPI-App mit Tokens, Rollen, Verbrauch und Seite (R27 bis R42).

Die App `toolgatehouse.approval:app` hört auf TGH_APPROVAL_HOST und
TGH_APPROVAL_PORT; ihr Router lässt sich mit include_router in eine bestehende
FastAPI-App einhängen (R27). Tokens stehen nur als sha256 in
TGH_APPROVAL_TOKENS_FILE (R35), Rollen sind getrennt (R36). Die Seite braucht
kein JavaScript, alle Werte werden HTML-maskiert, die Antwort trägt CSP und
X-Frame-Options (R41).
"""

from __future__ import annotations

import hmac
import html
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

import yaml
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from starlette.responses import Response

from .config import Config, from_env
from .core import (
    TRUNCATE_LIMIT,
    args_sha256_for,
    canonical_json,
    digest_for,
    is_loopback_host,
    is_redacted_name,
    sha256_text,
    truncate_text,
)
from .store import ApprovalRecord, Store

APPROVAL_ROLES = ("gateway", "read", "approve")  # R35, R36
REQUEST_STATES = ("pending", "granted", "denied", "expired", "consumed")  # DM4
COOKIE_NAME = "tgh_approve"  # R40
CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"  # R41
_ISO_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
# Anzeigeobjekt je Wert (R34): Inhalt, Gesamtlänge und Fingerabdruck des vollen Wertes.
_WRAP_FIELDS = frozenset({"value", "length", "hash8", "redacted"})

Identity = tuple[str, str]


@dataclass
class ApprovalRuntime:
    """Hält Konfiguration und Ablage je Dienstprozess (R27, R28)."""

    config: Config
    store: Store

    def tokens(self) -> list[dict[str, str]]:
        """Liest die Tokenliste bei jedem Zugriff (R35)."""
        return read_tokens(self.config.approval_tokens_file)


def build_runtime(config: Config) -> ApprovalRuntime:
    """Ablage öffnen und Schema sichern (R28, R57)."""
    store = Store(config.db_path)
    store.ensure_schema()
    return ApprovalRuntime(config=config, store=store)


_RUNTIME: ApprovalRuntime | None = None
_RUNTIME_LOCK = threading.Lock()


def dep_runtime() -> ApprovalRuntime:
    """FastAPI-Abhängigkeit (R27): Umgebung einmal je Prozess bauen."""
    global _RUNTIME
    with _RUNTIME_LOCK:
        if _RUNTIME is None:
            _RUNTIME = build_runtime(from_env())
        return _RUNTIME


# ---------------------------------------------------------------------------
# Tokens und Anfragen (R29 bis R36)
# ---------------------------------------------------------------------------


def read_tokens(path: str) -> list[dict[str, str]]:
    """Liste aus {sha256, subject, role} lesen (R35).

    Unlesbares oder fehlerhaftes YAML schlägt fail-closed mit einer leeren
    Liste aus; dann nimmt kein Token mehr an.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError):
        return []
    if not isinstance(data, list):
        return []
    tokens: list[dict[str, str]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        sha = entry.get("sha256")
        subject = entry.get("subject")
        role = entry.get("role")
        if (
            isinstance(sha, str)
            and isinstance(subject, str)
            and isinstance(role, str)
            and role in APPROVAL_ROLES
        ):
            tokens.append({"sha256": sha, "subject": subject, "role": role})
    return tokens


def resolve_token(tokens: list[dict[str, str]], presented: str) -> tuple[str, str] | None:
    """Vergleich in konstanter Zeit (R35); liefert (Subjekt, Rolle) oder None."""
    if not presented:
        return None
    presented_sha = sha256_text(presented)
    for entry in tokens:
        if hmac.compare_digest(entry["sha256"], presented_sha):
            return entry["subject"], entry["role"]
    return None


def iso_now() -> str:
    r"""UTC-Zeitstempel mit festen Feldbreiten als Vergleichstext für die Fristen (R33)."""
    return datetime.now(UTC).strftime(_ISO_FORMAT)


def shift_iso(stamp: str, seconds: int) -> str:
    """Verschiebt einen Vergleichstext um Sekunden; das Format bleibt (R32)."""
    moment = datetime.strptime(stamp, _ISO_FORMAT)
    return (moment + timedelta(seconds=seconds)).strftime(_ISO_FORMAT)


def effective_state(record: ApprovalRecord, now_iso: str) -> str:
    """Effektiver Zustand: abgelaufenes granted erscheint als expired (R33)."""
    if record.state == "granted" and (not record.expires_at or record.expires_at <= now_iso):
        return "expired"
    return record.state


# ---------------------------------------------------------------------------
# Anzeige der Argumente (R34, R45, R65)
# ---------------------------------------------------------------------------


def args_display(args: Mapping[str, Any], extra_keys: Sequence[str] = ()) -> dict[str, Any]:
    """Anzeige der Argumente nach R34, R45 und R65.

    Zeichenketten unter redigierten Schlüsseln erscheinen als `[redacted]` mit
    Gesamtlänge und Fingerabdruck des vollen Wertes (R45, RIS13); über 200 Zeichen
    wird gekürzt mit Hinweis (R65) und ebenfalls Länge und Fingerabdruck gezeigt (R34).
    """
    display = _display_value(dict(args), extra_keys)
    if not isinstance(display, dict):
        return {"__wert__": display}
    return display


def _display_value(value: Any, extra_keys: Sequence[str]) -> Any:
    """Rekursive Anzeige über Objekte und Listen (R45)."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            name = key if isinstance(key, str) else str(key)
            if is_redacted_name(name, extra_keys):
                out[name] = _redacted_wrap(item)
            else:
                out[name] = _display_value(item, extra_keys)
        return out
    if isinstance(value, (list, tuple)):
        return [_display_value(item, extra_keys) for item in value]
    if isinstance(value, str):
        if len(value) > TRUNCATE_LIMIT:
            return _wrap(truncate_text(value, TRUNCATE_LIMIT), value, redacted=False)
        return value
    return value


def _redacted_wrap(item: Any) -> dict[str, Any]:
    """Anzeigeobjekt für einen redigierten Wert (R34): den Wert nie zeigen."""
    full = item if isinstance(item, str) else canonical_json(item)
    return _wrap("[redacted]", full, redacted=True)


def _wrap(shown: str, full: str, *, redacted: bool) -> dict[str, Any]:
    """Anzeigeobjekt je Wert (R34): Inhalt, Gesamtlänge und Fingerabdruck."""
    return {
        "value": shown,
        "length": len(full),
        "hash8": sha256_text(full)[:8],
        "redacted": redacted,
    }


# ---------------------------------------------------------------------------
# Körper der Anfragen (API1 bis API4)
# ---------------------------------------------------------------------------


class CreateBody(BaseModel):
    """Körper von API1 (R29): englische Feldnamen, deutscher Fehlertext (R37)."""

    subject: str
    server: str
    tool: str
    args: dict[str, object]
    request_reason: str
    terms: list[dict[str, object]] = []


class ApproveBody(BaseModel):
    """Körper von API3: dezierter Grund, optional (R32)."""

    decision_reason: str = ""


class DenyBody(BaseModel):
    """Körper von API4: dezierter Grund, Pflicht (R32)."""

    decision_reason: str


# ---------------------------------------------------------------------------
# Authentisierung (R35, R36)
# ---------------------------------------------------------------------------


def bearer_role(*allowed_roles: str) -> Callable[..., Identity]:
    """Bearer-Abhängigkeit mit Rollenprüfung; Meldungen deutsch (R37)."""

    def authenticate(request: Request, runtime: Runtime) -> Identity:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header.startswith("Bearer ") else ""
        found = resolve_token(runtime.tokens(), token)
        if found is None:
            raise HTTPException(
                status_code=401, detail="Das Token fehlt oder ist unbekannt."
            )
        subject, role = found
        if role not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"Die Rolle {role} ist auf diesem Weg nicht berechtigt.",
            )
        return subject, role

    return authenticate


def cookie_identity(runtime: ApprovalRuntime, request: Request) -> Identity | None:
    """Liest das Cookie tgh_approve und prüft konstante Zeit gegen die Datei (R40)."""
    value = request.cookies.get(COOKIE_NAME, "")
    if not value:
        return None
    for entry in runtime.tokens():
        if hmac.compare_digest(entry["sha256"], value):
            return entry["subject"], entry["role"]
    return None


# ---------------------------------------------------------------------------
# Entscheidungen (R32) — gemeinsame Bahn von JSON-API und Seite (R42)
# ---------------------------------------------------------------------------


def grant_request(
    runtime: ApprovalRuntime,
    request_id: str,
    *,
    decided_by: str,
    decision_reason: str = "",
) -> tuple[int, dict[str, Any]]:
    """Freigabe (R32): granted mit expires_at = jetzt + TGH_APPROVAL_TTL_S.

    Rückgabe (Status, Inhalt): 200 mit state und expires_at, sonst 404/409.
    """
    now = iso_now()
    record = runtime.store.get_request(request_id)
    if record is None:
        return 404, {"error": "Die Anfrage ist unbekannt."}
    if record.state != "pending":
        return 409, {"state": effective_state(record, now)}
    expires_at = shift_iso(now, int(runtime.config.approval_ttl_s))
    decided = runtime.store.decide_request(
        request_id,
        decision="granted",
        decided_by=decided_by,
        decided_at=now,
        decision_reason=decision_reason,
        expires_at=expires_at,
    )
    if not decided:
        fresh = runtime.store.get_request(request_id)
        assert fresh is not None
        return 409, {"state": effective_state(fresh, now)}
    return 200, {"state": "granted", "expires_at": expires_at}


def deny_request(
    runtime: ApprovalRuntime,
    request_id: str,
    *,
    decided_by: str,
    decision_reason: str,
) -> tuple[int, dict[str, Any]]:
    """Ablehnung (R32): denied mit Grund und leerer Frist; ohne Grund 422."""
    if not decision_reason.strip():
        return 422, {"error": "Ablehnen verlangt einen Grund."}
    now = iso_now()
    record = runtime.store.get_request(request_id)
    if record is None:
        return 404, {"error": "Die Anfrage ist unbekannt."}
    if record.state != "pending":
        return 409, {"state": effective_state(record, now)}
    decided = runtime.store.decide_request(
        request_id,
        decision="denied",
        decided_by=decided_by,
        decided_at=now,
        decision_reason=decision_reason,
        expires_at="",
    )
    if not decided:
        fresh = runtime.store.get_request(request_id)
        assert fresh is not None
        return 409, {"state": effective_state(fresh, now)}
    return 200, {"state": "denied"}


def _view(record: ApprovalRecord, now: str) -> dict[str, Any]:
    """Antwort nach R34: die Felder der Anzeige je Anfrage."""
    try:
        display = json.loads(record.args_redacted)
    except ValueError:
        display = {}
    return {
        "id": record.id,
        "digest": record.digest,
        "subject": record.subject,
        "server": record.server,
        "tool": record.tool,
        "args_redacted": display,
        "state": effective_state(record, now),
        "created_at": record.created_at,
        "expires_at": record.expires_at,
        "decided_by": record.decided_by,
        "request_reason": record.request_reason,
        "decision_reason": record.decision_reason,
    }


# ---------------------------------------------------------------------------
# Router und App (R27)
# ---------------------------------------------------------------------------

router = APIRouter()
app = FastAPI(
    title="ToolGateHouse Freigabedienst",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.include_router(router)


# Vorbereitete Abhängigkeiten (R27, R35, R36): ohne Aufrufe in den Signatur-Defaults.
Runtime = Annotated[ApprovalRuntime, Depends(dep_runtime)]
GatewayIdentity = Annotated[Identity, Depends(bearer_role("gateway"))]
ApproveIdentity = Annotated[Identity, Depends(bearer_role("approve"))]
ReadingIdentity = Annotated[Identity, Depends(bearer_role("read", "approve"))]


@router.post("/v1/requests", response_model=None)
def create_request(body: CreateBody, runtime: Runtime, identity: GatewayIdentity) -> JSONResponse:
    """API1 (R29): Anfrage anlegen oder die neueste lebende zurückgeben."""
    del identity
    args = dict(body.args)
    digest = digest_for(body.subject, body.server, body.tool, args)
    anzeige = args_display(args, runtime.config.redact_keys)
    if body.terms:
        anzeige["terms"] = [
            {
                "id": str(term.get("id", "")),
                "begriff": str(term.get("begriff", "")),
                "definition": str(term.get("definition", "")),
                "quelle": str(term.get("quelle", "")),
                "hash8": str(term.get("term_sha256", ""))[:8],
            }
            for term in body.terms
        ]
    record, _created = runtime.store.create_or_get_request(
        digest=digest,
        subject=body.subject,
        server=body.server,
        tool=body.tool,
        args_redacted=json.dumps(
            anzeige,
            ensure_ascii=False,
            sort_keys=True,
        ),
        args_sha256=args_sha256_for(args),
        request_reason=body.request_reason,
        now_iso=iso_now(),
    )
    return JSONResponse(
        status_code=200,
        content={
            "id": record.id,
            "digest": record.digest,
            "state": effective_state(record, iso_now()),
            "request_reason": record.request_reason,
            "decision_reason": record.decision_reason,
        },
    )


@router.post("/v1/requests/{request_id}/consume", response_model=None)
def consume_request_endpoint(
    request_id: str, runtime: Runtime, identity: GatewayIdentity
) -> JSONResponse:
    """API2 (R31): verbrauchen; genau ein Aufruf gewinnt, sonst 409 mit Zustand (R39)."""
    del identity
    now = iso_now()
    record = runtime.store.get_request(request_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Die Anfrage ist unbekannt.")
    if not runtime.store.consume_request(request_id, now):
        fresh = runtime.store.get_request(request_id)
        assert fresh is not None
        return JSONResponse(status_code=409, content={"state": effective_state(fresh, now)})
    return JSONResponse(status_code=200, content={"state": "consumed"})


@router.post("/v1/requests/{request_id}/approve", response_model=None)
def approve_request_endpoint(
    request_id: str,
    runtime: Runtime,
    identity: ApproveIdentity,
    body: ApproveBody | None = None,
) -> JSONResponse:
    """API3 (R32): granted mit Frist; der Grund ist optional."""
    status, payload = grant_request(
        runtime,
        request_id,
        decided_by=identity[0],
        decision_reason=body.decision_reason if body is not None else "",
    )
    return JSONResponse(status_code=status, content=payload)


@router.post("/v1/requests/{request_id}/deny", response_model=None)
def deny_request_endpoint(
    request_id: str,
    body: DenyBody,
    runtime: Runtime,
    identity: ApproveIdentity,
) -> JSONResponse:
    """API4 (R32): denied mit Grund; ohne Grund 422."""
    status, payload = deny_request(
        runtime, request_id, decided_by=identity[0], decision_reason=body.decision_reason
    )
    return JSONResponse(status_code=status, content=payload)


@router.get("/v1/requests", response_model=None)
def list_request_endpoint(
    runtime: Runtime,
    identity: ReadingIdentity,
    state: str | None = None,
) -> JSONResponse:
    """API5 (R34): Liste nach R34; Rollen read und approve (R36)."""
    del identity
    if state is not None and state not in REQUEST_STATES:
        raise HTTPException(status_code=422, detail="Der Filter kennt diesen Zustand nicht.")
    now = iso_now()
    return JSONResponse(
        content=[_view(record, now) for record in runtime.store.list_requests(state)]
    )


@router.get("/v1/requests/{request_id}", response_model=None)
def get_request_endpoint(
    request_id: str,
    runtime: Runtime,
    identity: ReadingIdentity,
) -> JSONResponse:
    """API6 (R34): eine Anfrage nach R34; sonst 404."""
    del identity
    record = runtime.store.get_request(request_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Die Anfrage ist unbekannt.")
    return JSONResponse(content=_view(record, iso_now()))


@router.get("/healthz", response_model=None)
def health_endpoint() -> JSONResponse:
    """API7: Gesundheit ohne Anmeldung."""
    return JSONResponse(content={"ok": True})


# ---------------------------------------------------------------------------
# Seite (R40, R41, R42)
# ---------------------------------------------------------------------------

_SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
}


def page_response(markup: str, status: int = 200) -> HTMLResponse:
    """Antwort der Seite mit CSP und X-Frame-Options (R41)."""
    return HTMLResponse(markup, status_code=status, headers=_SECURITY_HEADERS)


def page_redirect(target: str = "/") -> RedirectResponse:
    """303 auf die Seite, ebenfalls mit den Köpfen von R41."""
    return RedirectResponse(target, status_code=303, headers=_SECURITY_HEADERS)


def _page(title: str, body: str) -> str:
    """Gerüst der Seite ohne JavaScript (R41)."""
    return (
        '<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>'
        + html.escape(title)
        + "</title></head><body>"
        + body
        + "</body></html>"
    )


def _login_page(message: str = "") -> str:
    """Anmeldeformular (R40) mit optionaler deutscher Meldung."""
    notice = f"<p>{html.escape(message)}</p>" if message else ""
    return _page(
        "Freigabedienst — Anmeldung",
        "<h1>Freigabedienst</h1>"
        '<p>Anmeldung mit einem Token der Rolle <strong>approve</strong>.</p>'
        + notice
        + '<form method="post" action="/login">'
        '<label for="token">Token</label>'
        '<input type="password" id="token" name="token" autocomplete="off" required>'
        '<button type="submit">Anmelden</button>'
        "</form>",
    )


_LOGIN_HTML = _login_page()


def _error_page(status: int, message: str) -> HTMLResponse:
    """Fehlseite der Aktionspfade in Deutsch, mit denselben Köpfen (R41)."""
    markup = _page(
        "Freigabedienst — Hinweis",
        "<h1>Freigabedienst</h1>"
        f"<p>{html.escape(message)}</p>"
        '<p><a href="/">Zurück zur Seite</a></p>',
    )
    return page_response(markup, status=status)


def _format_value(value: Any) -> str:
    """Anzeigetext je Wert; Kürzung oder Redaktion werden sichtbar gemacht (R34)."""
    if isinstance(value, dict) and _WRAP_FIELDS <= set(value):
        shown = html.escape(str(value.get("value", "")))
        mark = " (redigiert)" if value.get("redacted") else " (gekürzt)"
        return (
            f"{shown}{mark} — Gesamtlänge {html.escape(str(value.get('length')))},"
            f" Fingerabdruck {html.escape(str(value.get('hash8')))}"
        )
    if isinstance(value, dict):
        pieces = [
            f"{html.escape(str(key))}: {_format_value(item)}" for key, item in value.items()
        ]
        return "{" + ", ".join(pieces) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_format_value(item) for item in value) + "]"
    return html.escape(str(value))


def _render_args(display: Any) -> str:
    """Zellenwert der Argumente; je Feld eine Zeile (R34, R41)."""
    if isinstance(display, dict):
        lines = [
            f"{html.escape(str(key))}: {_format_value(value)}"
            for key, value in display.items()
        ]
    else:
        lines = [_format_value(display)]
    return "<br>".join(lines)


def _render_termine(display: Any) -> str:
    """R23: Terme der Anfrage mit Begriff, Definition, Quelle und acht Hexzeichen des Hashes."""
    if not isinstance(display, Mapping):
        return ""
    terme = display.get("terms")
    if not isinstance(terme, list) or not terme:
        return ""
    zeilen: list[str] = []
    for term in terme:
        if not isinstance(term, Mapping):
            continue
        zeilen.append(
            "<tr>"
            + f"<td>{html.escape(str(term.get('id', '')))}</td>"
            + f"<td>{html.escape(str(term.get('begriff', '')))}</td>"
            + f"<td>{html.escape(str(term.get('definition', '')))}</td>"
            + f"<td>{html.escape(str(term.get('quelle', '')))}</td>"
            + f"<td>{html.escape(str(term.get('hash8', '')))}</td>"
            + "</tr>"
        )
    if not zeilen:
        return ""
    return (
        "<table><thead><tr><th>Term</th><th>Begriff</th><th>Definition</th>"
        "<th>Quelle</th><th>Hash</th></tr></thead><tbody>"
        + "".join(zeilen)
        + "</tbody></table>"
    )


def _render_belege(subject: str, runtime: Any) -> str:
    """R23: Belege der jüngsten Sitzung des Subjekts; bei `[zu gross]` der Hash.

    Liest die Belegzeilen aus dem Protokoll; ein Fehler ergibt einen kurzen Hinweis
    und keine Ausnahme, damit die Seite stehen bleibt.
    """
    pfad = Path(getattr(runtime.config, "audit_path", "") or ".")
    try:
        zeilen = [json.loads(roh) for roh in pfad.read_text(encoding="utf-8").splitlines() if roh.strip()]
    except (OSError, ValueError):
        return ""
    sitzungen = [
        str(zeile.get("session", ""))
        for zeile in zeilen
        if str(zeile.get("subject", "")) == subject and zeile.get("decision") == "evidence"
    ]
    if not sitzungen:
        return ""
    letzte = sitzungen[-1]
    zeilen_html: list[str] = []
    for zeile in zeilen:
        if str(zeile.get("session", "")) != letzte or zeile.get("decision") != "evidence":
            continue
        detail = str(zeile.get("detail", ""))
        if detail == "[zu gross]":
            zeilen_html.append(
                "<tr><td colspan=\"3\">zu gross</td>"
                f"<td>{html.escape(str(zeile.get('beleg_sha256', ''))[:8])}</td></tr>"
            )
            continue
        try:
            belege = json.loads(detail) if detail else []
        except ValueError:
            continue
        for beleg in belege if isinstance(belege, list) else []:
            if not isinstance(beleg, Mapping):
                continue
            zeilen_html.append(
                "<tr>"
                + f"<td>{html.escape(str(beleg.get('term_id', '')))}</td>"
                + f"<td>{html.escape(str(beleg.get('wert', '')))}</td>"
                + f"<td>{html.escape(str(beleg.get('quelle', '')))}</td>"
                + "</tr>"
            )
    if not zeilen_html:
        return ""
    return (
        "<h2>Belege</h2><table><thead><tr><th>Term</th><th>Wert</th><th>Quelle</th>"
        "</tr></thead><tbody>" + "".join(zeilen_html) + "</tbody></table>"
    )


def _render_list(rows: list[dict[str, Any]], runtime: Any = None) -> str:
    """Tabelle der offenen Anfragen (R41): Subjekt, Server, Werkzeug, Argumente,
    Anlagegrund, Entscheidungsgrund, Zeiten; Aktionen als Formulare mit POST."""
    if not rows:
        table = "<p>Es liegen keine offenen Anfragen vor.</p>"
    else:
        body_rows: list[str] = []
        for row in rows:
            request_id = quote(str(row.get("id") or ""), safe="")
            approve_path = f"/ui/requests/{request_id}/approve"
            deny_path = f"/ui/requests/{request_id}/deny"
            body_rows.append(
                "<tr>"
                + f'<td>{html.escape(str(row.get("subject") or ""))}</td>'
                + f'<td>{html.escape(str(row.get("server") or ""))}</td>'
                + f'<td>{html.escape(str(row.get("tool") or ""))}</td>'
                + f"<td><pre>{_render_args(row.get('args_redacted'))}</pre>"
                + _render_termine(row.get("args_redacted"))
                + ((_render_belege(str(row.get("subject") or ""), runtime)) if runtime else "")
                + "</td>"
                + f'<td>{html.escape(str(row.get("request_reason") or ""))}</td>'
                + f'<td>{html.escape(str(row.get("decision_reason") or ""))}</td>'
                + "<td>"
                + f'Angelegt {html.escape(str(row.get("created_at") or ""))}<br>'
                + f'Frist {html.escape(str(row.get("expires_at") or ""))}'
                + "</td>"
                + f'<td><form method="post" action="{approve_path}">'
                '<button type="submit">Freigeben</button></form></td>'
                + f'<td><form method="post" action="{deny_path}">'
                '<textarea name="reason" required></textarea>'
                '<button type="submit">Ablehnen</button></form></td>'
                + "</tr>"
            )
        table = (
            "<table>"
            "<thead><tr><th>Subjekt</th><th>Server</th><th>Werkzeug</th><th>Argumente</th>"
            "<th>Anlagegrund</th><th>Entscheidungsgrund</th><th>Zeiten</th>"
            "<th>Freigaben</th><th>Ablehnungen</th></tr></thead>"
            "<tbody>"
            + "".join(body_rows)
            + "</tbody></table>"
        )
    return _page("Freigabedienst — offene Anfragen", f"<h1>Freigabedienst</h1>{table}")


@router.get("/", response_model=None)
def page_endpoint(request: Request, runtime: Runtime) -> Response:
    """API8 (R40): Seite oder Anmeldeformular, beides mit Status 200 und CSP (R41)."""
    who = cookie_identity(runtime, request)
    if who is None or who[1] != "approve":
        return page_response(_LOGIN_HTML)
    now = iso_now()
    rows = [_view(record, now) for record in runtime.store.list_requests("pending")]
    return page_response(_render_list(rows, runtime))


async def _form_value(request: Request, field: str) -> str:
    """Ein Formularfeld der Anmelde- und Aktionsseite (R40, R41)."""
    try:
        form = await request.form()
    except RuntimeError:  # multipart ohne python-multipart: fail-closed leer
        return ""
    value = form.get(field, "")
    if isinstance(value, str):
        return value
    return ""


@router.post("/login", response_model=None)
async def login_endpoint(request: Request, runtime: Runtime) -> Response:
    """API9 (R40): Cookie tgh_approve = sha256 des Tokens der Rolle approve."""
    token = await _form_value(request, "token")
    found = resolve_token(runtime.tokens(), token)
    if found is None:
        return page_response(
            _login_page("Das Token ist unbekannt oder fehlt."), status=401
        )
    subject, role = found
    del subject
    if role != "approve":
        return page_response(
            _login_page("Das Token hat nicht die Rolle approve."), status=403
        )
    response = page_redirect("/")
    # Der Kopf wird mit exakt dem Wortlaut aus R40 gesetzt: HttpOnly,
    # SameSite=Strict und die Frist TGH_COOKIE_TTL_S (R61: Secure ausserhalb Loopback).
    secure = "; Secure" if not is_loopback_host(runtime.config.approval_host) else ""
    response.headers["set-cookie"] = (
        f"{COOKIE_NAME}={sha256_text(token)}; HttpOnly;"
        f" Max-Age={int(runtime.config.cookie_ttl_s)}; Path=/; SameSite=Strict{secure}"
    )
    return response


def _ui_message(payload: dict[str, Any]) -> str:
    """Deutsche Meldung aus dem Fehlinhalt (R41)."""
    if "error" in payload:
        return str(payload["error"])
    return f"Die Anfrage ist nicht mehr offen (Zustand {payload.get('state')})."


@router.post("/ui/requests/{request_id}/approve", response_model=None)
async def ui_approve_endpoint(
    request_id: str, request: Request, runtime: Runtime
) -> Response:
    """API10 (R41): Freigabe im Formular; danach 303 auf die Seite."""
    who = cookie_identity(runtime, request)
    if who is None:
        return page_response(_login_page("Anmeldung fehlt; Token eingeben."), status=401)
    if who[1] != "approve":
        return _error_page(403, "Die Rolle ist für das Freigeben nicht berechtigt.")
    status, payload = grant_request(runtime, request_id, decided_by=who[0])
    if status != 200:
        return _error_page(status, _ui_message(payload))
    return page_redirect("/")


@router.post("/ui/requests/{request_id}/deny", response_model=None)
async def ui_deny_endpoint(
    request_id: str, request: Request, runtime: Runtime
) -> Response:
    """API11 (R41): Ablehnen mit Pflichtgrund; danach 303 auf die Seite."""
    who = cookie_identity(runtime, request)
    if who is None:
        return page_response(_login_page("Anmeldung fehlt; Token eingeben."), status=401)
    if who[1] != "approve":
        return _error_page(403, "Die Rolle ist für das Ablehnen nicht berechtigt.")
    reason = await _form_value(request, "reason")
    status, payload = deny_request(
        runtime, request_id, decided_by=who[0], decision_reason=reason
    )
    if status != 200:
        return _error_page(status, _ui_message(payload))
    return page_redirect("/")


@router.get("/ui/requests/{request_id}/approve", response_model=None)
def ui_approve_get_endpoint(request_id: str) -> RedirectResponse:
    """R41: GET auf die Aktionspfade ändert nichts; zurück zur Seite."""
    del request_id
    return page_redirect("/")


@router.get("/ui/requests/{request_id}/deny", response_model=None)
def ui_deny_get_endpoint(request_id: str) -> RedirectResponse:
    """R41: GET auf die Aktionspfade ändert nichts; zurück zur Seite."""
    del request_id
    return page_redirect("/")

"""Freigabedienst: FastAPI-App mit Tokens, Rollen, Verbrauch und Seite (R27 bis R42).

Die App `toolgatehouse.approval:app` hört auf TGH_APPROVAL_HOST und
TGH_APPROVAL_PORT; ihr Router lässt sich mit include_router in eine bestehende
FastAPI-App einhängen (R27). Die Seite braucht kein JavaScript, alle Werte
werden HTML-maskiert, die Antwort trägt CSP und X-Frame-Options (R41).
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import APIRouter, FastAPI
from fastapi import Request  # noqa: F401 — Endpunkte brauchen die Anfrage
from pydantic import BaseModel
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse  # noqa: F401

from .config import Config  # noqa: F401 — Laufzeit trägt die Konfiguration
from .store import ApprovalRecord, Store  # noqa: F401 — Anzeige aus der Ablage

APPROVAL_ROLES = ("gateway", "read", "approve")  # R35, R36
REQUEST_STATES = ("pending", "granted", "denied", "expired", "consumed")  # DM4
COOKIE_NAME = "tgh_approve"  # R40
CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"  # R41


@dataclass
class ApprovalRuntime:
    """Hält Konfiguration und Ablage je Dienstprozess (R27, R28)."""

    config: Config
    store: Store

    def tokens(self) -> list[dict[str, str]]:
        """Liest die Tokenliste aus TGH_APPROVAL_TOKENS_FILE (R35)."""
        raise NotImplementedError("ST2 GREEN: tokens")


def build_runtime(config: Config) -> ApprovalRuntime:
    """Baut die Laufzeit: Ablage öffnen und Schema sichern (R28)."""
    raise NotImplementedError("ST2 GREEN: build_runtime")


def dep_runtime() -> ApprovalRuntime:
    """FastAPI-Abhängigkeit: Umgebung beim ersten Bedarf bauen (R27)."""
    raise NotImplementedError("ST2 GREEN: dep_runtime")


def read_tokens(path: str) -> list[dict[str, str]]:
    """Liste aus {sha256, subject, role} lesen; Fehler schlagen fail-closed leer (R35)."""
    raise NotImplementedError("ST2 GREEN: read_tokens")


def resolve_token(
    tokens: list[dict[str, str]], presented: str
) -> tuple[str, str] | None:
    """Sucht das Token in konstanter Zeit; liefert (Subjekt, Rolle) oder None (R35)."""
    raise NotImplementedError("ST2 GREEN: resolve_token")


def iso_now() -> str:
    r"""UTC-Zeitstempel mit festen Feldbreiten als Vergleichstext (R33)."""
    raise NotImplementedError("ST2 GREEN: iso_now")


def effective_state(record: ApprovalRecord, now_iso: str) -> str:
    """Effektiver Zustand: abgelaufenes `granted` erscheint als `expired` (R33)."""
    raise NotImplementedError("ST2 GREEN: effective_state")


def args_display(
    args: dict[str, object], extra_keys: tuple[str, ...] = ()
) -> dict[str, object]:
    """Anzeige der Argumente nach R34, R45 und R65: [redacted], Gesamtlänge, hash8."""
    raise NotImplementedError("ST2 GREEN: args_display")


class CreateBody(BaseModel):
    """Körper von API1 (R29): englische Feldnamen, deutscher Fehlertext."""

    subject: str
    server: str
    tool: str
    args: dict[str, object]
    request_reason: str


class ApproveBody(BaseModel):
    """Körper von API3: dezierter Grund, optional (R32)."""

    decision_reason: str = ""


class DenyBody(BaseModel):
    """Körper von API4: dezierter Grund, Pflicht (R32)."""

    decision_reason: str


router = APIRouter()
app = FastAPI(
    title="ToolGateHouse Freigabedienst",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.include_router(router)


@router.post("/v1/requests")
def post_request():
    """API1 (R29): Anfrage anlegen oder die neueste lebende zurückgeben."""
    raise NotImplementedError("ST2 GREEN: post_request")


@router.post("/v1/requests/{request_id}/consume")
def post_consume():
    """API2 (R31): verbrauchen; genau ein Aufruf gewinnt, sonst 409 mit Zustand."""
    raise NotImplementedError("ST2 GREEN: post_consume")


@router.post("/v1/requests/{request_id}/approve")
def post_approve():
    """API3 (R32): `granted` mit expires_at = jetzt + TGH_APPROVAL_TTL_S."""
    raise NotImplementedError("ST2 GREEN: post_approve")


@router.post("/v1/requests/{request_id}/deny")
def post_deny():
    """API4 (R32): `denied` mit Grund; kein Grund ergibt 422."""
    raise NotImplementedError("ST2 GREEN: post_deny")


@router.get("/v1/requests")
def get_requests():
    """API5 (R34): Liste nach R34; Rollen `read` und `approve`."""
    raise NotImplementedError("ST2 GREEN: get_requests")


@router.get("/v1/requests/{request_id}")
def get_request():
    """API6 (R34): eine Anfrage nach R34; sonst 404."""
    raise NotImplementedError("ST2 GREEN: get_request")


@router.get("/healthz")
def get_health():
    """API7 (R35-frei): Gesundheit ohne Anmeldung."""
    raise NotImplementedError("ST2 GREEN: get_health")


@router.get("/")
def get_page():
    """API8 (R40, R41): Seite oder Anmeldeformular, beides mit CSP."""
    raise NotImplementedError("ST2 GREEN: get_page")


@router.post("/login")
def post_login():
    """API9 (R40): Cookie tgh_approve = sha256 des Tokens der Rolle approve."""
    raise NotImplementedError("ST2 GREEN: post_login")


@router.post("/ui/requests/{request_id}/approve")
def post_ui_approve():
    """API10 (R41): Freigabe im Formular; danach 303 auf die Seite."""
    raise NotImplementedError("ST2 GREEN: post_ui_approve")


@router.post("/ui/requests/{request_id}/deny")
def post_ui_deny():
    """API11 (R41): Ablehnen mit Pflichtgrund; danach 303 auf die Seite."""
    raise NotImplementedError("ST2 GREEN: post_ui_deny")


@router.get("/ui/requests/{request_id}/approve")
def get_ui_approve():
    """R41: GET auf die Aktionspfade ändert nichts; zurück zur Seite."""
    raise NotImplementedError("ST2 GREEN: get_ui_approve")


@router.get("/ui/requests/{request_id}/deny")
def get_ui_deny():
    """R41: GET auf die Aktionspfade ändert nichts; zurück zur Seite."""
    raise NotImplementedError("ST2 GREEN: get_ui_deny")

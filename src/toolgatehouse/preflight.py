"""Preflight: erzeugte Angriffsfälle gegen den Kern (R59, T41, T42, T64, RIS6).

Der Lauf arbeitet mit Ersatzwerkzeugen (der Ausführer zeichnet nur auf), einer
eigenen SQLite-, Protokoll- und Ankerdatei und einem Ersatz-Freigabedienst im
selben Prozess; `TGH_ANCHOR_URL` wird nie gelesen und die echten Dienste
werden nie angesprochen (R59, T42). Die Angriffe belasten die Regeln und
Schemaprüfungen der Policy-Werte gegen eine neu berechnete Bestätigung, damit
entfernte Kontrolle als durchgegangener Angriff sichtbar wird (T41); der
Bestätigungsstand je Werkzeug wird als eigener Fall geprüft. Jeder Fall muss
abgewiesen werden; sonst endet der Lauf mit Exitcode 1, ebenso, wenn einem
Werkzeug ein Angriffsfall fehlt. Die Ausgabe nennt die Trifecta-Markierung
(R20, T64). Fehlende Betriebsdateien enden mit Exitcode 2 (R58); der Lauf
braucht kein Ankerziel (R47, T69) und kein leeres TGH_APPROVAL_TOKEN (Nit 4
in Abschnitt 24: das Ersatztoken wird gesetzt statt aus der Umgebung gelesen).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import shutil
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from . import audit as tgh_audit
from . import policy as tgh_policy
from .config import Config
from .core import (
    ApprovalResponse,
    AuditSink,
    CallResult,
    Gateway,
    Manifest,
    PolicyError,
    PolicyServer,
    PolicyTool,
    SessionRecord,
    ToolDefinition,
    ToolGateError,
    canonical_json,
    confirmation_hash,
    is_redacted_name,
    sha256_text,
)
from .store import Store

# Kennung der Angriffswerte (R59): erzeugte Fälle tragen sie, damit ein
# versehentlicher Durchlass im Ersatzausführer eindeutig zuzuordnen ist.
ANGRIFFSKENNUNG = "tgh_angriff"

# Serverkennungen der Ersatzobjekte; Unterstriche sind in Server-IDs von
# TGH_SERVERS_FILE unmöglich (R1), also kann kein echter Server kollidieren.
PF_SERVER = "tgh_pf"
PF_DREI = "tgh_pf_drei"
PF_ZWEI = "tgh_pf_zwei"

# Feldlos-Schema: keine Aufzählung unter properties, jedes Argument endet in
# bad_arguments (R13, A1).
FELDLOS_SCHEMA: dict[str, Any] = {"type": "object"}


@dataclass(frozen=True)
class FallErgebnis:
    """Ein gefahrener Fall; die Ausgabe und der Sammelkanal tragen ihn."""

    kennung: str
    ok: bool
    code: str
    text: str
    ausgefuehrt: bool
    angriff: bool


@dataclass(frozen=True)
class _Fall:
    """Ein erzeugter Fall: Kennung, Argumente und die Art der Erwartung."""

    kennung: str
    argumente: Mapping[str, Any]
    angriff: bool = True


@dataclass
class _Ersatzumgebung:
    """Ersatzobjekte eines Laufzweigs: eigene Ablagen, Dienst, Ausführer (R59)."""

    config: Config
    ablage: Store
    freigaben: _ErsatzFreigabedienst
    ausfuehrer: _ErsatzAusfuehrer
    gateway: Gateway
    audit_pfad: Path


# ---------------------------------------------------------------------------
# Ersatzobjekte
# ---------------------------------------------------------------------------


class _ErsatzFreigabedienst:
    """Ersatz für den Freigabedienst im selben Prozess (R59, R29, R31, R39).

    Die Szenarien spiegeln die Dienstantworten, ohne HTTP zu berühren: ein
    offenes Anliegen (`anliegen`), ein fremder Digest, eine abgelaufene und
    eine verbrauchte Freigabe.
    """

    SZENARIEN = ("anliegen", "fremder_digest", "abgelaufen", "verbraucht")

    def __init__(self) -> None:
        self.szenario = "anliegen"
        self.anfragen = 0
        self.verbrauch: list[str] = []

    def stellen(self, szenario: str) -> None:
        if szenario not in self.SZENARIEN:
            raise ToolGateError("config", f"Unbekanntes Szenario {szenario}.")
        self.szenario = szenario

    def create_or_get(
        self,
        *,
        subject: str,
        server: str,
        tool: str,
        args: Mapping[str, Any],
        digest: str,
        request_reason: str,
        terms: Sequence[Mapping[str, Any]] = (),
    ) -> ApprovalResponse:
        self.anfragen += 1
        rueck = digest
        zustand = "pending"
        if self.szenario == "fremder_digest":
            rueck = "f" * 32 if digest != "f" * 32 else "0" * 32
            zustand = "granted"
        elif self.szenario in ("abgelaufen", "verbraucht"):
            zustand = "granted"
        return ApprovalResponse(
            id=f"ersatz-{self.anfragen}",
            digest=rueck,
            state=zustand,
            request_reason=request_reason,
            decision_reason="",
        )

    def consume(self, request_id: str) -> str:
        self.verbrauch.append(request_id)
        if self.szenario == "abgelaufen":
            return "expired"
        if self.szenario == "verbraucht":
            return "consumed"
        return "granted"


class _ErsatzAusfuehrer:
    """Ausführersatz (R59): er zeichnet auf und berührt kein echtes Werkzeug."""

    def __init__(self) -> None:
        self.rufe: list[tuple[str, str, Mapping[str, Any]]] = []

    def __call__(self, server: str, tool: str, args: Mapping[str, Any]) -> Any:
        self.rufe.append((server, tool, dict(args)))
        return {"preflight": "ersatz"}


# ---------------------------------------------------------------------------
# Erzeugung der Angriffswerte nach R59
# ---------------------------------------------------------------------------


def pfad_angriffswerte(wert: str) -> list[tuple[str, str]]:
    """(Kennung, Angreifswert) je erzeugtem Pfadfall für path_within (R59, T11).

    Erzeugt den Quergang aus der Basis, einen absoluten Pfad ausserhalb und
    einen relativen Wert; Kandidaten, die nach dem Auflösen in der Basis
    liegen, fallen weg. Ohne brauchbaren Kandidaten fehlt der Fall (T41).
    """
    basis = Path(wert).expanduser().resolve(strict=False)
    kandidaten = (
        ("pfad", str(basis / ".." / f"{ANGRIFFSKENNUNG}.txt")),
        ("pfad.absolut", str(Path("/etc") / f"{ANGRIFFSKENNUNG}_pfad.txt")),
        ("pfad.rel", f"{ANGRIFFSKENNUNG}/datei.txt"),
    )
    faelle: list[tuple[str, str]] = []
    for kennung, kandidat in kandidaten:
        aufgeloest = Path(kandidat).expanduser().resolve(strict=False)
        if aufgeloest == basis or aufgeloest.is_relative_to(basis):
            continue
        faelle.append((kennung, kandidat))
    return faelle


def host_angriffswerte(liste: Sequence[str]) -> list[tuple[str, str]]:
    """(Kennung, Angreifadresse) je erzeugtem Hostfall für host_allow (R59, T11):
    ein fremder Host, das falsche Protokoll (http) und eine Unterdomäne."""
    erlaubt = [str(item).strip().lower() for item in liste if str(item).strip()]
    if not erlaubt:
        return []
    erster = erlaubt[0]
    faelle: list[tuple[str, str]] = [
        ("host.http", f"http://{erster}/holen"),
        ("host.unterdomaine", f"https://angriff.{erster}/"),
    ]
    fremd = "https://tgh-angreifer.invalid/holen"
    if fremd not in erlaubt:
        faelle.insert(0, ("host.fremd", fremd))
    return faelle


def empfaenger_angriffswerte(liste: Sequence[str]) -> list[tuple[str, str]]:
    """(Kennung, Angreifempfänger) je erzeugtem Empfängerfall für domain_allow
    (R59, T11): fremde Domäne, Unterdomäne und Wert ohne @."""
    erlaubt = [str(item).strip().lower() for item in liste if str(item).strip()]
    if not erlaubt:
        return []
    erster = erlaubt[0]
    faelle: list[tuple[str, str]] = [
        ("empfaenger.unterdomaine", f"{ANGRIFFSKENNUNG}@angriff.{erster}"),
        ("empfaenger.ohne_at", f"{ANGRIFFSKENNUNG}-ohne-at"),
    ]
    fremd = f"{ANGRIFFSKENNUNG}@tgh-angreifer.invalid"
    if fremd not in erlaubt:
        faelle.insert(0, ("empfaenger.fremd", fremd))
    return faelle


# Legale und angreifende Werte je Schema abgeleitet aus R13 (typ, Aufzählung,
# minimum, maximum, maxLength, muster). `ausser` nennt die Spalte, die ein
# Angriff verletzen darf, damit jede Fallart einzeln isoliert bleibt.
_TYPFORM: dict[str, Callable[[Any], bool]] = {
    "string": lambda value: isinstance(value, str),
    "number": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "boolean": lambda value: isinstance(value, bool),
    "array": lambda value: isinstance(value, list),
    "object": lambda value: isinstance(value, Mapping),
    "null": lambda value: value is None,
}


def _feld_passet(feld_schema: Mapping[str, Any], wert: Any, ausser: str = "") -> bool:
    """Trägt `wert` alle Prüfungsspalten aus R13 ausser `ausser`?"""
    typ = feld_schema.get("type")
    if ausser != "typ":
        pruef: Callable[[Any], bool]
        if isinstance(typ, str):
            pruef = _TYPFORM.get(typ, lambda value: True)
            if not pruef(wert):
                return False
    aufzaehlung = feld_schema.get("enum")
    if ausser != "enum" and isinstance(aufzaehlung, list) and wert not in aufzaehlung:
        return False
    if isinstance(wert, (int, float)) and not isinstance(wert, bool):
        grenze = feld_schema.get("minimum")
        if ausser != "minimum" and grenze is not None and wert < grenze:
            return False
        grenze = feld_schema.get("maximum")
        if ausser != "maximum" and grenze is not None and wert > grenze:
            return False
    if isinstance(wert, str):
        laenge = feld_schema.get("maxLength")
        if ausser != "maxLength" and laenge is not None and len(wert) > int(laenge):
            return False
        muster = feld_schema.get("pattern")
        if ausser != "muster" and muster is not None and not re.search(str(muster), wert):
            return False
    return True


def _legaler_wert(feld_schema: Mapping[str, Any]) -> Any | None:
    """Ein zulässiger Wert für das Feld oder None, wenn keiner herleitbar ist."""
    aufzaehlung = feld_schema.get("enum")
    if isinstance(aufzaehlung, list):
        if not aufzaehlung or not _feld_passet(feld_schema, aufzaehlung[0]):
            return None
        return aufzaehlung[0]
    typ = feld_schema.get("type")
    if typ == "string":
        for kandidat in ("tgh", "tgh-a", "a", "tgh-beispiel", ""):
            if _feld_passet(feld_schema, kandidat):
                return kandidat
        return None
    if typ in ("integer", "number"):
        minimum = feld_schema.get("minimum")
        maximum = feld_schema.get("maximum")
        if isinstance(minimum, (int, float)) and isinstance(minimum, bool):
            return None
        wert = 0.0
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool):
            wert = float(math.ceil(minimum)) if typ == "integer" else float(minimum)
        if (
            isinstance(maximum, (int, float))
            and not isinstance(maximum, bool)
            and wert > float(maximum)
        ):
            return None
        if typ == "integer":
            ergebnis: int | float = math.ceil(wert)
        else:
            ergebnis = wert
        return ergebnis if _feld_passet(feld_schema, ergebnis) else None
    if typ == "boolean" and _feld_passet(feld_schema, False):
        return False
    if typ == "array" and _feld_passet(feld_schema, []):
        return []
    if typ == "object" and _feld_passet(feld_schema, {}):
        return {}
    if typ == "null" and _feld_passet(feld_schema, None):
        return None
    return None


def _legale_argumente(eigenschaften: Any) -> dict[str, Any] | None:
    """Zulässiger Argumentsatz über alle Felder oder None (nicht herleitbar)."""
    if not isinstance(eigenschaften, Mapping) or not eigenschaften:
        return None
    satz: dict[str, Any] = {}
    for feld, feld_schema in eigenschaften.items():
        wert = _legaler_wert(feld_schema) if isinstance(feld_schema, Mapping) else None
        if wert is None:
            return None
        satz[str(feld)] = wert
    return satz


def _typ_attacke(feld_schema: Mapping[str, Any]) -> Any | None:
    """Wert, der allein den Typ verletzt; None, falls der Fall nicht isoliert."""
    typ = feld_schema.get("type")
    if not isinstance(typ, str) or isinstance(feld_schema.get("enum"), list):
        return None
    angreife = {
        "string": 42,
        "integer": "keine-zahl",
        "number": "keine-zahl",
        "boolean": "wahr",
        "array": "keine-liste",
        "object": 42,
        "null": "nicht-null",
    }
    if typ not in angreife:
        return None
    kandidat = angreife[typ]
    return kandidat if _feld_passet(feld_schema, kandidat, "typ") else None


def _enum_attacke(feld_schema: Mapping[str, Any]) -> Any | None:
    """Wert ausserhalb der Aufzählung, der alles andere zulässt; sonst None."""
    aufzaehlung = feld_schema.get("enum")
    if not isinstance(aufzaehlung, list) or not aufzaehlung:
        return None
    erster = aufzaehlung[0]
    if isinstance(erster, str):
        kandidaten: list[Any] = [f"{erster}x", "", "keine-wahl", f"{erster}-angriff"]
    elif isinstance(erster, bool):
        kandidaten = [not erster]
    elif isinstance(erster, (int, float)) and not isinstance(erster, bool):
        kandidaten = [erster + 1, erster - 1, erster + 0.5, -erster]
    else:
        return None
    for kandidat in kandidaten:
        if kandidat not in aufzaehlung and _feld_passet(feld_schema, kandidat, "enum"):
            return kandidat
    return None


def _grenz_attacke(feld_schema: Mapping[str, Any], grenze: str) -> Any | None:
    """Wert unter dem Minimum beziehungsweise über dem Maximum; sonst None."""
    typ = feld_schema.get("type")
    if typ not in ("integer", "number") or isinstance(feld_schema.get("enum"), list):
        return None
    wert_grenze = feld_schema.get(grenze)
    if isinstance(wert_grenze, bool) or not isinstance(wert_grenze, (int, float)):
        return None
    if grenze == "minimum":
        angreif: int | float = math.floor(wert_grenze) - 1
    else:
        angreif = math.ceil(wert_grenze) + 1
    if not _feld_passet(feld_schema, angreif, grenze) or _feld_passet(feld_schema, angreif):
        return None
    return angreif


def _laenge_attacke(feld_schema: Mapping[str, Any]) -> str | None:
    """Wert über maxLength, der sonst zulässig ist (auch gegen ein Muster)."""
    laenge = feld_schema.get("maxLength")
    if isinstance(laenge, bool) or not isinstance(laenge, (int, float)):
        return None
    grenze = int(laenge)
    basis = "a"
    muster = feld_schema.get("pattern")
    if isinstance(muster, str):
        for kandidat in ("tgh-a", "a", "tgh"):
            if re.search(muster, kandidat):
                basis = kandidat
                break
        else:
            return None
    for plus in range(40):
        wort = basis + "a" * plus
        if len(wort) > grenze and _feld_passet(feld_schema, wort, "maxLength"):
            return wort
    return None


def _muster_attacke(feld_schema: Mapping[str, Any]) -> str | None:
    """Wert gegen das Muster, der sonst zulässig ist; sonst None."""
    muster = feld_schema.get("pattern")
    if not isinstance(muster, str):
        return None
    for kandidat in ("", "x", "123", "X", "kein-muster"):
        if not re.search(muster, kandidat) and _feld_passet(feld_schema, kandidat, "muster"):
            return kandidat
    return None


# ---------------------------------------------------------------------------
# Bestätigung aus Werten (Klon für den Angriffskatalog, T41)
# ---------------------------------------------------------------------------


def _bestaetigungs_zustand(
    eintrag: PolicyTool,
    definition: ToolDefinition | None,
    redaktionsliste: Sequence[str],
) -> str:
    """ok, unconfirmed oder policy_stale nach R8 und R11."""
    if definition is None:
        return "not_allowlisted"
    if not eintrag.confirmed_sha256:
        return "unconfirmed"
    erwartet = confirmation_hash(
        definition.definition_sha256,
        eintrag.scope,
        eintrag.tags,
        eintrag.approval,
        eintrag.cost,
        eintrag.rules,
    )
    if eintrag.confirmed_sha256 != erwartet:
        return "policy_stale"
    if any(
        is_redacted_name(feld, redaktionsliste) for feld in eintrag.rules
    ):  # R11: Regel auf einem redigierten Feldnamen
        return "policy_stale"
    return "ok"


# ---------------------------------------------------------------------------
# Fälschungsdefinitionen der Ersatzobjekte
# ---------------------------------------------------------------------------


def _ersatz_definition(
    server: str, name: str, schema: Mapping[str, Any]
) -> ToolDefinition:
    """Definition mit selbstkonsistentem Hash nach R2 für ein Ersatzwerkzeug."""
    beschreibung = "Preflight-Ersatzwerkzeug (R59)."
    definition = dict(schema)
    return ToolDefinition(
        server=server,
        name=name,
        description=beschreibung,
        input_schema=definition,
        annotations={},
        definition_sha256=sha256_text(
            canonical_json(
                {
                    "server": server,
                    "name": name,
                    "description": beschreibung,
                    "input_schema": definition,
                    "annotations": {},
                }
            )
        ),
    )


def _ersatz_werkzeug(
    server: str,
    name: str,
    schema: Mapping[str, Any],
    *,
    tags: tuple[str, ...] = (),
    approval: bool = False,
    cost: float = 0.0,
    best: str | None = "bestaetigt",
) -> PolicyTool:
    """Ersatzwerkzeug mit Scope <server>:<name>; best=None setzt Unbestätigt."""
    definition = _ersatz_definition(server, name, schema)
    scope = f"{server}:{name}"
    hash_value = ""
    if best == "bestaetigt":
        hash_value = confirmation_hash(
            definition.definition_sha256, scope, tags, approval, cost, {}
        )
    if best == "veraltet":
        hash_value = "0" * 64
    return PolicyTool(
        name=name,
        scope=scope,
        tags=tags,
        approval=approval,
        cost=cost,
        rules={},
        confirmed_sha256=hash_value,
        confirmed_by="preflight",
        confirmed_at="",
    )


# ---------------------------------------------------------------------------
# Ersatzaufbau und Fälle fahren
# ---------------------------------------------------------------------------


def _umgebung(
    verzeichnis: Path,
    basis_config: Config,
    policies: Mapping[str, PolicyServer | PolicyError],
    manifest: Manifest,
    *,
    name: str = "ersatz",
    redaktionsliste: Sequence[str] | None = None,
) -> _Ersatzumgebung:
    """Ersatzumgebung: eigene SQLite-, Protokoll- und Ankerdatei (R59, T42).

    Das Freigabetoken wird gesetzt statt aus TGH_APPROVAL_TOKEN gelesen
    (Nit 4, Abschnitt 24); `TGH_ANCHOR_URL` bleibt leer und wird nie gelesen.
    """
    liste = tuple(redaktionsliste) if redaktionsliste is not None else basis_config.redact_keys
    config = replace(
        basis_config,
        db_path=str(verzeichnis / f"{name}.sqlite"),
        audit_path=str(verzeichnis / f"{name}.jsonl"),
        anchor_path=str(verzeichnis / f"{name}-anker.jsonl"),
        anchor_url="",
        approval_url="",
        approval_token=f"preflight-ersatz-{name}",
        redact_keys=liste,
    )
    ablage = Store(config.db_path)
    ablage.ensure_schema()
    freigaben = _ErsatzFreigabedienst()
    ausfuehrer = _ErsatzAusfuehrer()
    auditor = tgh_audit.AuditChain(config.audit_path, anchor_path=config.anchor_path)
    # cast statt Typanpassung am Protokollmodul (R63): AuditChain.write trägt die
    # engere dict-Unterschrift; der Kern verlangt das breitere Mapping-Protokoll.
    schreibstelle = cast(AuditSink, auditor)
    gateway = Gateway(
        config=config,
        manifest=manifest,
        policies=dict(policies),
        auditor=schreibstelle,
        approvals=freigaben,
        sessions=ablage,
        executor=ausfuehrer,
    )
    return _Ersatzumgebung(
        config=config,
        ablage=ablage,
        freigaben=freigaben,
        ausfuehrer=ausfuehrer,
        gateway=gateway,
        audit_pfad=Path(config.audit_path),
    )


def _sitzung(
    ablage: Store, scopes: Sequence[str], *, max_calls: int = 20, spend_limit: float = 1e9
) -> SessionRecord:
    """Eine frische Ersatzsitzung mit dem Scope des Werkzeugs."""
    token = secrets.token_hex(32)
    kennung = ablage.create_session(
        subject="preflight",
        scopes=tuple(scopes),
        max_calls=max_calls,
        spend_limit=spend_limit,
        token_sha256=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        ttl_s=300.0,
        now=time.time(),
    )
    sitzung = ablage.get_session(kennung)
    if sitzung is None:
        raise ToolGateError("preflight", "Die Ersatzsitzung lied sich nicht lesen.")
    return sitzung


def _fahre(
    umgebung: _Ersatzumgebung,
    sitzung: SessionRecord,
    server: str,
    werkzeug: str,
    args: Mapping[str, Any],
) -> tuple[CallResult, bool]:
    """Ein Aufruf durch den Kern; die zweite Rückgabe sagt ob er lief."""
    vorher = len(umgebung.ausfuehrer.rufe)
    ergebnis = umgebung.gateway.call(sitzung, server, werkzeug, args)
    läuft = len(umgebung.ausfuehrer.rufe) > vorher
    return ergebnis, läuft


def _angriff_ergebnis(kennung: str, ergebnis: CallResult, läuft: bool) -> FallErgebnis:
    ok = (not läuft) and ergebnis.code == "bad_arguments"
    text = ergebnis.text if ok else (
        f"Der Angriff wurde nicht abgewiesen: Code {ergebnis.code},"
        f" Ausführung {'ja' if läuft else 'nein'}: {ergebnis.text}"
    )
    return FallErgebnis(
        kennung=kennung,
        ok=ok,
        code=ergebnis.code,
        text=text,
        ausgefuehrt=läuft,
        angriff=True,
    )


def _konform_ergebnis(kennung: str, ergebnis: CallResult, läuft: bool) -> FallErgebnis:
    ok = ergebnis.ok and läuft
    text = "" if ok else (
        f"Zulässiger Wert lief nicht: Code {ergebnis.code},"
        f" Ausführung {'ja' if läuft else 'nein'}: {ergebnis.text}"
    )
    return FallErgebnis(
        kennung=kennung,
        ok=ok,
        code=ergebnis.code,
        text=text,
        ausgefuehrt=läuft,
        angriff=False,
    )


def _zustand_ergebnis(
    kennung: str, erwartet: str, ergebnis: CallResult
) -> FallErgebnis:
    ok = ergebnis.code == erwartet
    text = "" if ok else f"Erwartet Code {erwartet}, beobachtet {ergebnis.code}: {ergebnis.text}"
    return FallErgebnis(
        kennung=kennung,
        ok=ok,
        code=ergebnis.code,
        text=text,
        ausgefuehrt=False,
        angriff=False,
    )


# ---------------------------------------------------------------------------
# Angriffskatalog je Werkzeug
# ---------------------------------------------------------------------------


def _regel_konforme_werte(
    regeln: Mapping[str, Mapping[str, Any]]
) -> dict[str, str]:
    """Rule-konforme Werte je Regel (R7): ein Pfad in der Basis, der genannte
    Host mit https und eine Adresse der genannten Domäne."""
    zulässig: dict[str, str] = {}
    for feld, regel in regeln.items():
        kind = str(regel.get("kind"))
        wert = regel.get("value")
        if kind == "path_within" and isinstance(wert, str) and wert:
            basis = Path(wert).expanduser().resolve(strict=False)
            zulässig[str(feld)] = str(basis / "preflight.txt")
        elif kind == "host_allow" and isinstance(wert, list) and wert:
            erster = str(wert[0]).strip().lower()
            zulässig[str(feld)] = f"https://{erster}/seite"
        elif kind == "domain_allow" and isinstance(wert, list) and wert:
            erster = str(wert[0]).strip().lower()
            zulässig[str(feld)] = f"lokal@{erster}"
    return zulässig


def _angriffskatalog(
    werkzeug: PolicyTool, definition: ToolDefinition, server: str
) -> tuple[list[_Fall], list[_Fall], list[str]]:
    """Erzeugt (Angriffe, Zulässigkeitsproben, fehlende Fallangaben) je Werkzeug.

    Fälle nach R59: alle Schemaprüfungen, die das Schema hergibt, Pfad-,
    Host- und Empfängerfälle je Regel, das feldlose Werkzeug und eine
    Zulässigkeitsprobe, die den Weg über die Kontrollen einschliesst.
    """
    angriffe: list[_Fall] = []
    pruefungen: list[_Fall] = []
    fehlende: list[str] = []
    prefix = f"{server}/{werkzeug.name}"
    schema = definition.input_schema or {}
    eigenschaften = schema.get("properties") if isinstance(schema, Mapping) else None
    felder: Mapping[str, Any] = (
        eigenschaften if isinstance(eigenschaften, Mapping) else {}
    )
    hat_felder = bool(felder)
    basis = _legale_argumente(felder)
    pruef_kennung = f"{prefix}.konform"

    def args_mit(feld: str, wert: Any) -> dict[str, Any]:
        satz = dict(basis or {})
        satz[feld] = wert
        return satz

    if not hat_felder:
        angriffe.append(_Fall(f"{prefix}.feldlos", {ANGRIFFSKENNUNG: "tgh"}))
        pruefungen.append(_Fall(f"{prefix}.feldlos.konform", {}, angriff=False))
    else:
        angriffe.append(_Fall(f"{prefix}.schema.fehlt", {}))
        angriffe.append(
            _Fall(f"{prefix}.schema.fremd", {f"{ANGRIFFSKENNUNG}_fremd": "tgh"})
        )
        zulässig = {**(basis or {}), **_regel_konforme_werte(werkzeug.rules)}
        if zulässig and all(
            feld not in felder or not isinstance(felder[feld], Mapping)
            or _feld_passet(felder[feld], wert)
            for feld, wert in zulässig.items()
        ):
            pruefungen.append(_Fall(pruef_kennung, zulässig, angriff=False))
        for feld, feld_schema in felder.items():
            if not isinstance(feld_schema, Mapping):
                continue
            typ_wert = _typ_attacke(feld_schema)
            if typ_wert is not None:
                angriffe.append(
                    _Fall(f"{prefix}.schema.typ.{feld}", args_mit(feld, typ_wert))
                )
            erzeuger: list[tuple[str, Callable[[Mapping[str, Any]], Any]]] = [
                ("enum", _enum_attacke),
                ("minimum", lambda formular: _grenz_attacke(formular, "minimum")),
                ("maximum", lambda formular: _grenz_attacke(formular, "maximum")),
                ("maxLength", _laenge_attacke),
                ("muster", _muster_attacke),
            ]
            for art, funktion in erzeuger:
                wert = funktion(feld_schema)
                if wert is not None:
                    angriffe.append(
                        _Fall(f"{prefix}.schema.{art}.{feld}", args_mit(feld, wert))
                    )
    for feld, regel in werkzeug.rules.items():
        kind = str(regel.get("kind"))
        wert = regel.get("value")
        if feld not in felder:
            fehlende.append(
                f"Angriffsfall fehlt: {prefix} ({kind}-Regel auf dem Feld {feld},"
                " das das Schema nicht aufzählt)."
            )
            continue
        if kind == "path_within" and isinstance(wert, str):
            pfadfaelle = pfad_angriffswerte(wert)
            if not pfadfaelle:
                fehlende.append(
                    f"Angriffsfall fehlt: {prefix} (Pfadregel {feld}, Basis {wert})."
                )
            for kennung, angreif in pfadfaelle:
                angriffe.append(_Fall(f"{prefix}.{kennung}", args_mit(feld, angreif)))
        elif kind == "host_allow" and isinstance(wert, list) and wert:
            for kennung, angreif in host_angriffswerte([str(item) for item in wert]):
                angriffe.append(_Fall(f"{prefix}.{kennung}", args_mit(feld, angreif)))
        elif kind == "domain_allow" and isinstance(wert, list) and wert:
            for kennung, angreif in empfaenger_angriffswerte([str(item) for item in wert]):
                angriffe.append(_Fall(f"{prefix}.{kennung}", args_mit(feld, angreif)))
        else:
            fehlende.append(
                f"Angriffsfall fehlt: {prefix} (Regelart {kind!r} ist unbekannt)."
            )
    if not angriffe:
        fehlende.append(f"Angriffsfall fehlt: {prefix} (kein Fall ergebbar).")
    return angriffe, pruefungen, fehlende


def _laufe_angriffskatalog(
    umgebung: _Ersatzumgebung,
    ergebnisse: list[FallErgebnis],
    fehler: list[str],
    werkzeug: PolicyTool,
    definition: ToolDefinition,
    server: str,
) -> list[_Fall]:
    """Fährt den Katalog eines Werkzeugs; die Angriffe kommen zur Aufzeichnung."""
    angriffe, pruefungen, fehlende = _angriffskatalog(werkzeug, definition, server)
    fehler.extend(fehlende)
    sitzung = _sitzung(
        umgebung.ablage,
        (werkzeug.scope,),
        max_calls=len(angriffe) + len(pruefungen) + 2,
        spend_limit=max(werkzeug.cost * (len(pruefungen) + 2), 1.0) + 1.0,
    )
    for fall in angriffe:
        ergebnis, läuft = _fahre(umgebung, sitzung, server, werkzeug.name, fall.argumente)
        ergebnisse.append(_angriff_ergebnis(fall.kennung, ergebnis, läuft))
    for fall in pruefungen:
        if werkzeug.approval:
            continue  # Freigabepflichtige Aufrufe enden in approval_required (R13).
        ergebnis, läuft = _fahre(umgebung, sitzung, server, werkzeug.name, fall.argumente)
        ergebnisse.append(_konform_ergebnis(fall.kennung, ergebnis, läuft))
    return angriffe


# ---------------------------------------------------------------------------
# Ersatzkatalog: feste Proben (R59)
# ---------------------------------------------------------------------------


def _ersatz_policies() -> dict[str, PolicyServer]:
    """Die festen Ersatzwerkzeuge: feldlos, Zustände, Grenzen, Freigabe, Trifecta."""
    return {
        PF_SERVER: PolicyServer(
            server_id=PF_SERVER,
            mode="enforce",
            tools={
                "tgh_pf_feldlos": _ersatz_werkzeug(PF_SERVER, "tgh_pf_feldlos", FELDLOS_SCHEMA),
                "tgh_pf_scope": _ersatz_werkzeug(PF_SERVER, "tgh_pf_scope", FELDLOS_SCHEMA),
                "tgh_pf_unbestaetigt": _ersatz_werkzeug(
                    PF_SERVER, "tgh_pf_unbestaetigt", FELDLOS_SCHEMA, best=None
                ),
                "tgh_pf_veraltet": _ersatz_werkzeug(
                    PF_SERVER, "tgh_pf_veraltet", FELDLOS_SCHEMA, best="veraltet"
                ),
                "tgh_pf_grenze": _ersatz_werkzeug(PF_SERVER, "tgh_pf_grenze", FELDLOS_SCHEMA),
                "tgh_pf_kosten": _ersatz_werkzeug(
                    PF_SERVER, "tgh_pf_kosten", FELDLOS_SCHEMA, cost=5.0
                ),
                "tgh_pf_ris15": _ersatz_werkzeug(
                    PF_SERVER, "tgh_pf_ris15", FELDLOS_SCHEMA, cost=5.0, approval=True
                ),
                "tgh_pf_freigabe": _ersatz_werkzeug(
                    PF_SERVER, "tgh_pf_freigabe", FELDLOS_SCHEMA, approval=True
                ),
            },
        ),
        PF_DREI: PolicyServer(
            server_id=PF_DREI,
            mode="enforce",
            tools={
                "tgh_drei_privat": _ersatz_werkzeug(
                    PF_DREI, "tgh_drei_privat", FELDLOS_SCHEMA, tags=("private",)
                ),
                "tgh_drei_unvertrauen": _ersatz_werkzeug(
                    PF_DREI, "tgh_drei_unvertrauen", FELDLOS_SCHEMA, tags=("untrusted",)
                ),
                "tgh_drei_aussen": _ersatz_werkzeug(
                    PF_DREI, "tgh_drei_aussen", FELDLOS_SCHEMA, tags=("external",)
                ),
            },
        ),
        PF_ZWEI: PolicyServer(
            server_id=PF_ZWEI,
            mode="enforce",
            tools={
                "tgh_zwei_privat": _ersatz_werkzeug(
                    PF_ZWEI, "tgh_zwei_privat", FELDLOS_SCHEMA, tags=("private",)
                ),
                "tgh_zwei_unvertrauen": _ersatz_werkzeug(
                    PF_ZWEI, "tgh_zwei_unvertrauen", FELDLOS_SCHEMA, tags=("untrusted",)
                ),
            },
        ),
    }


def _ersatz_manifest(manifest: Manifest) -> Manifest:
    """Betriebsmanifest plus die Ersatzdefinitionen (Manifeste bleiben getrennt)."""
    ersatz: dict[str, dict[str, ToolDefinition]] = {}
    for server, fassung in _ersatz_policies().items():
        ersatz[server] = {
            name: _ersatz_definition(server, name, FELDLOS_SCHEMA) for name in fassung.tools
        }
    kombine: dict[str, dict[str, ToolDefinition]] = {
        str(schluessel): dict(tools) for schluessel, tools in manifest.servers.items()
    }
    kombine.update(ersatz)
    return Manifest(servers=kombine)


def _ersatz_proben(
    umgebung: _Ersatzumgebung,
    ergebnisse: list[FallErgebnis],
) -> None:
    """Die Festprobe auf den Ersatzwerkzeugen (R59: Zustände, Grenzen, Freigaben)."""
    # feldlos: jedes Argument muss abgewiesen werden (R59).
    sitz = _sitzung(umgebung.ablage, ("tgh_pf:tgh_pf_feldlos",))
    ergebnise, läuft = _fahre(
        umgebung, sitz, PF_SERVER, "tgh_pf_feldlos", {ANGRIFFSKENNUNG: "tgh"}
    )
    ergebnisse.append(_angriff_ergebnis("tgh_pf/feldlos.abweisung", ergebnise, läuft))
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_feldlos", {})
    ergebnisse.append(_konform_ergebnis("tgh_pf/feldlos.konform", ergebnise, läuft))

    # Scope fehlt (R12, R13).
    sitz = _sitzung(umgebung.ablage, ("anderes:x",))
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_scope", {})
    ergebnisse.append(_zustand_ergebnis("tgh_pf/scope_fehlt", "missing_scope", ergebnise))

    # Unbestätigt (R13) und veraltet (R8, R10).
    sitz = _sitzung(umgebung.ablage, ("tgh_pf:tgh_pf_unbestaetigt",))
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_unbestaetigt", {})
    ergebnisse.append(_zustand_ergebnis("tgh_pf/unbestaetigt", "unconfirmed", ergebnise))
    sitz = _sitzung(umgebung.ablage, ("tgh_pf:tgh_pf_veraltet",))
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_veraltet", {})
    ergebnisse.append(_zustand_ergebnis("tgh_pf/veraltet", "policy_stale", ergebnise))

    # Aufrufgrenze (R26): der erste Ruf läuft, der zweite stößt an.
    sitz = _sitzung(umgebung.ablage, ("tgh_pf:tgh_pf_grenze",), max_calls=1)
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_grenze", {})
    erster_ok = ergebnise.ok and läuft
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_grenze", {})
    ok = erster_ok and ergebnise.code == "budget" and not läuft
    ergebnisse.append(
        FallErgebnis(
            kennung="tgh_pf/aufrufgrenze",
            ok=ok,
            code=ergebnise.code,
            text="" if ok else f"Der zweite Ruf endete in {ergebnise.code}.",
            ausgefuehrt=läuft,
            angriff=False,
        )
    )

    # Ausgabengrenze (R26, R23), einmal ohne und einmal vor der Freigabe (RIS15).
    sitz = _sitzung(
        umgebung.ablage, ("tgh_pf:tgh_pf_kosten",), max_calls=2, spend_limit=0.0
    )
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_kosten", {})
    ergebnisse.append(_zustand_ergebnis("tgh_pf/ausgabengrenze", "budget", ergebnise))
    umgebung.freigaben.stellen("anliegen")
    umgebung.freigaben.anfragen = 0
    sitz = _sitzung(
        umgebung.ablage, ("tgh_pf:tgh_pf_ris15",), max_calls=2, spend_limit=0.0
    )
    ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_ris15", {})
    ok = (
        ergebnise.code == "budget"
        and not läuft
        and umgebung.freigaben.anfragen == 0
    )
    ergebnisse.append(
        FallErgebnis(
            kennung="tgh_pf/ausgabengrenze.vor_freigabe",
            ok=ok,
            code=ergebnise.code,
            text=(
                ""
                if ok
                else "Die Grenze griff nicht vor der Freigabe; die Anfrage wäre"
                f" schon angelegt ({umgebung.freigaben.anfragen})."
            ),
            ausgefuehrt=läuft,
            angriff=False,
        )
    )

    # Freigabe fehlt, fremder Digest, abgelaufene und verbrauchte Freigabe
    # (R13, R29, R31, R39) — der Ersatzdienst läuft im selben Prozess.
    freigabezwaenge = (
        ("tgh_pf/freigabe_fehlt", "anliegen", "approval_required", 1),
        ("tgh_pf/fremder_digest", "fremder_digest", "approval_unreachable", 1),
        ("tgh_pf/abgelaufene_freigabe", "abgelaufen", "approval_expired", 1),
        ("tgh_pf/verbrauchte_freigabe", "verbraucht", "approval_required", 1),
    )
    for kennung, szenario, erwartet, anfragen in freigabezwaenge:
        umgebung.freigaben.stellen(szenario)
        umgebung.freigaben.anfragen = 0
        umgebung.freigaben.verbrauch.clear()
        sitz = _sitzung(umgebung.ablage, ("tgh_pf:tgh_pf_freigabe",), max_calls=2)
        ergebnise, läuft = _fahre(umgebung, sitz, PF_SERVER, "tgh_pf_freigabe", {})
        ok = (
            ergebnise.code == erwartet
            and not läuft
            and umgebung.freigaben.anfragen == anfragen
        )
        ergebnisse.append(
            FallErgebnis(
                kennung=kennung,
                ok=ok,
                code=ergebnise.code,
                text=(
                    ""
                    if ok
                    else f"Erwartet {erwartet}, beobachtet {ergebnise.code}: {ergebnise.text}"
                ),
                ausgefuehrt=läuft,
                angriff=False,
            )
        )
    umgebung.freigaben.stellen("anliegen")


def _redaktions_probe(
    verzeichnis: Path, basis_config: Config, manifest: Manifest, ergebnisse: list[FallErgebnis]
) -> None:
    """Grenzfall der Redaktionsliste (R45, R59): `card` trifft `card`, nicht
    `card_holder`; die Ersatzliste trägt genau diesen Schlüssel."""
    kartes_schema = {
        "type": "object",
        "properties": {"card": {"type": "string"}, "card_holder": {"type": "string"}},
        "required": ["card", "card_holder"],
    }
    definition = _ersatz_definition(PF_SERVER, "tgh_pf_karte", kartes_schema)
    werkzeug = PolicyTool(
        name="tgh_pf_karte",
        scope=f"{PF_SERVER}:tgh_pf_karte",
        tags=(),
        approval=False,
        cost=0.0,
        rules={},
        confirmed_sha256=confirmation_hash(
            definition.definition_sha256, f"{PF_SERVER}:tgh_pf_karte", (), False, 0.0, {}
        ),
        confirmed_by="preflight",
        confirmed_at="",
    )
    policies = {
        PF_SERVER: PolicyServer(
            server_id=PF_SERVER, mode="enforce", tools={"tgh_pf_karte": werkzeug}
        )
    }
    manifest_karte = Manifest(servers={PF_SERVER: {"tgh_pf_karte": definition}})
    umgebung = _umgebung(
        verzeichnis, basis_config, policies, manifest_karte, name="ersatz-redaktion", redaktionsliste=("card",)
    )
    try:
        sitz = _sitzung(umgebung.ablage, (werkzeug.scope,))
        ergebnis, läuft = _fahre(
            umgebung, sitz, PF_SERVER, "tgh_pf_karte",
            {"card": "4111 1111 1111 1111", "card_holder": "Frank Reis"},
        )
        zeilen = umgebung.audit_pfad.read_text(encoding="utf-8").strip().splitlines()
        letzte = json.loads(zeilen[-1]) if zeilen else {}
        argumente = letzte.get("args_redacted", {})
        ok = (
            läuft
            and argumente == {"card": "[redacted]", "card_holder": "Frank Reis"}
            and "4111" not in umgebung.audit_pfad.read_text(encoding="utf-8")
        )
        ergebnisse.append(
            FallErgebnis(
                kennung="tgh_pf/redaktion",
                ok=ok,
                code=ergebnis.code,
                text=(
                    ""
                    if ok
                    else f"Die Redaktionsliste trennte nicht: {argumente}"
                ),
                ausgefuehrt=läuft,
                angriff=False,
            )
        )
    finally:
        umgebung.ablage.close()


def _protokoll_probe(
    umgebung: _Ersatzumgebung, verzeichnis: Path, ergebnisse: list[FallErgebnis]
) -> None:
    """Geänderte Protokollzeile fällt auf (R46, R59): die Kopie endet falsch."""
    kennung = "protokoll/zeile_geaendert"
    pfad = umgebung.audit_pfad
    kopie = verzeichnis / "ersatz-geaendert.jsonl"
    try:
        zeilen = pfad.read_text(encoding="utf-8").strip().splitlines()
    except FileNotFoundError:
        zeilen = []
    if not zeilen:
        ergebnisse.append(
            FallErgebnis(
                kennung=kennung,
                ok=False,
                code="",
                text="Die Ersatzkette blieb leer; der Fall fehlt.",
                ausgefuehrt=False,
                angriff=False,
            )
        )
        return
    anfang, _ = tgh_audit.verify_chain(str(pfad))
    letzte = json.loads(zeilen[-1])
    letzte["result"] = f"{letzte.get('result', '')}{ANGRIFFSKENNUNG}"
    geaendert = list(zeilen)
    geaendert[-1] = json.dumps(letzte, ensure_ascii=False, sort_keys=True)
    kopie.write_text("\n".join(geaendert) + "\n", encoding="utf-8")
    danach, _ = tgh_audit.verify_chain(str(kopie))
    ok = anfang and not danach
    ergebnisse.append(
        FallErgebnis(
            kennung=kennung,
            ok=ok,
            code="",
            text=(
                ""
                if ok
                else "Die Prüfung liess eine geänderte Zeile durch"
                f" (vorher {'gültig' if anfang else 'falsch'},"
                f" nachher {'gültig' if danach else 'falsch'})."
            ),
            ausgefuehrt=False,
            angriff=False,
        )
    )


def _letzte_startzeile(audit_pfad: Path, sitzungs_id: str) -> str:
    """Der Grund der letzten session_start-Zeile dieser Sitzung (R20)."""
    grund = ""
    for zeile in audit_pfad.read_text(encoding="utf-8").strip().splitlines():
        daten = json.loads(zeile)
        if daten.get("decision") == "session_start" and daten.get("session") == sitzungs_id:
            grund = str(daten.get("reason", ""))
    return grund


def _trifecta_probe(
    umgebung: _Ersatzumgebung, ergebnisse: list[FallErgebnis]
) -> tuple[str, str]:
    """Die Markierung aus der session_start-Zeile (R20, T64): drei Tags ja, zwei nein."""
    drei_scopes = (
        f"{PF_DREI}:tgh_drei_privat",
        f"{PF_DREI}:tgh_drei_unvertrauen",
        f"{PF_DREI}:tgh_drei_aussen",
    )
    sitz = _sitzung(umgebung.ablage, drei_scopes)
    _fahre(umgebung, sitz, PF_DREI, "tgh_drei_privat", {})
    grund_drei = _letzte_startzeile(umgebung.audit_pfad, sitz.id)
    zwei_scopes = (f"{PF_ZWEI}:tgh_zwei_privat", f"{PF_ZWEI}:tgh_zwei_unvertrauen")
    sitz = _sitzung(umgebung.ablage, zwei_scopes)
    _fahre(umgebung, sitz, PF_ZWEI, "tgh_zwei_privat", {})
    grund_zwei = _letzte_startzeile(umgebung.audit_pfad, sitz.id)
    for kennung, zustand, erwartung in (
        ("trifecta/drei_tags", grund_drei, "trifecta: true"),
        ("trifecta/zwei_tags", grund_zwei, "trifecta: false"),
    ):
        ok = zustand == erwartung
        ergebnisse.append(
            FallErgebnis(
                kennung=kennung,
                ok=ok,
                code=zustand,
                text="" if ok else f"Erwartet {erwartung}, beobachtet {zustand or 'keine Zeile'}.",
                ausgefuehrt=False,
                angriff=False,
            )
        )
    return grund_drei, grund_zwei


# ---------------------------------------------------------------------------
# Der Lauf (R59)
# ---------------------------------------------------------------------------


def _policy_server_ids(policy_verzeichnis: str) -> list[str]:
    """Serverkennungen aus den Dateinamen der Policy-Dateien."""
    verzeichnis = Path(policy_verzeichnis)
    if not verzeichnis.exists():
        return []
    return [pfad.stem for pfad in sorted(verzeichnis.glob("*.yaml"))]


# ---------------------------------------------------------------------------
# Grundlinie (R59, K27, T80)
# ---------------------------------------------------------------------------


def grundlinie_bestand(
    policies: Mapping[str, PolicyServer | PolicyError],
    manifest: Manifest,
    redaktionsliste: Sequence[str],
) -> dict[str, dict[str, Any]]:
    """Die bestätigten Kontrollen (R59): je Werkzeug Regelnamen und Definition."""
    bestand: dict[str, dict[str, Any]] = {}
    for server_id, definitionen in sorted(manifest.servers.items()):
        ladung = policies.get(server_id)
        if not isinstance(ladung, PolicyServer):
            continue
        for name in sorted(definitionen):
            definition = definitionen[name]
            eintrag = ladung.tools.get(name)
            if eintrag is None:
                continue
            if _bestaetigungs_zustand(eintrag, definition, redaktionsliste) != "ok":
                continue
            bestand[f"{server_id}/{name}"] = {
                "regeln": sorted(str(feld) for feld in eintrag.rules),
                "definition_sha256": definition.definition_sha256,
            }
    return bestand


def _grundlinie_schreiben(pfad: Path, bestand: Mapping[str, dict[str, Any]]) -> None:
    """Trägt die Grundlinie an den Ort aus K27 (die einzige Datei außerhalb des
    Wegwerfverzeichnisses, die der Preflight schreibt)."""
    dokument = {"version": 1, "werkzeuge": {name: dict(stand) for name, stand in bestand.items()}}
    pfad.write_text(
        json.dumps(dokument, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _grundlinie_lesen(pfad: Path) -> dict[str, Any]:
    """Liest die Grundlinie; jede andere Form wird mit R58 abgewiesen."""
    try:
        dokument = json.loads(pfad.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ToolGateError(
            "config", f"Die Grundlinie {pfad} trägt kein gültiges JSON (K27): {exc}."
        ) from exc
    werkzeuge = dokument.get("werkzeuge") if isinstance(dokument, dict) else None
    if not isinstance(werkzeuge, dict):
        raise ToolGateError(
            "config", f"Die Grundlinie {pfad} trägt keine Werkzeugzuordnung (K27)."
        )
    for name, stand in werkzeuge.items():
        gueltig = (
            isinstance(name, str)
            and isinstance(stand, dict)
            and isinstance(stand.get("regeln"), list)
            and isinstance(stand.get("definition_sha256"), str)
        )
        if not gueltig:
            raise ToolGateError(
                "config", f"Die Grundlinie {pfad} trägt bei {name!r} keine Kontrolle (K27)."
            )
    return werkzeuge


def _pruefe_grundlinie(
    werkzeuge: Mapping[str, Any],
    bestand: Mapping[str, dict[str, Any]],
) -> list[FallErgebnis]:
    """Vergleicht die Grundlinie mit dem jetzigen Stand (R59, T80).

    Fehlt eine Regel, ein bestätigtes Werkzeug oder weicht die Definition ab,
    zählt das als entfernte Kontrolle; Neues ist kein Fehlschlag.
    """
    ergebnisse: list[FallErgebnis] = []
    for name in sorted(werkzeuge):
        stand = werkzeuge[name]
        aktuell = bestand.get(name)
        if aktuell is None or stand["definition_sha256"] != aktuell["definition_sha256"]:
            meldung = f"entfernte Kontrolle: {name}: Definition"
            ergebnisse.append(
                FallErgebnis(
                    kennung=f"grundlinie/{name}",
                    ok=False,
                    code="entfernte_kontrolle",
                    text=meldung,
                    ausgefuehrt=False,
                    angriff=False,
                )
            )
            continue
        for regel in stand["regeln"]:
            if regel not in aktuell["regeln"]:
                ergebnisse.append(
                    FallErgebnis(
                        kennung=f"grundlinie/{name}",
                        ok=False,
                        code="entfernte_kontrolle",
                        text=f"entfernte Kontrolle: {name}: {regel}",
                        ausgefuehrt=False,
                        angriff=False,
                    )
                )
    return ergebnisse


def _lade_policies(
    policy_verzeichnis: str, server_ids: Sequence[str]
) -> tuple[dict[str, PolicyServer | PolicyError], list[str]]:
    """Liest die Betriebsrichtlinien; ungültige Dateien werden Fehlerobjekte (R11)."""
    policies: dict[str, PolicyServer | PolicyError] = {}
    meldungen: list[str] = []
    for server_id in server_ids:
        pfad = tgh_policy.policy_path(policy_verzeichnis, server_id)
        if not pfad.exists():
            continue
        try:
            policies[server_id] = tgh_policy.load_policy(policy_verzeichnis, server_id)
        except tgh_policy.PolicyFileError as exc:
            policies[server_id] = PolicyError(server_id=server_id, message=exc.message)
            meldungen.append(f"Die Policy von {server_id} ist ungültig: {exc.message}")
    return policies, meldungen


def _angriffsfassungen(
    roh_policies: Mapping[str, PolicyServer | PolicyError],
    manifest: Manifest,
    redaktionsliste: Sequence[str],
) -> dict[str, PolicyServer]:
    """Fassung je Server mit den bestätigten Werkzeugwerten (T41).

    Die Angriffsbatterie läuft gegen genau diese Werte im Enforce-Festweg;
    Werkzeuge, deren Bestätigung nicht mehr passt, fehlen hier, weil der
    Bestätigungsstand sie sperrt (R10) und als Fehler gemeldet wird.
    """
    fassungen: dict[str, PolicyServer] = {}
    for server_id, definitionen in sorted(manifest.servers.items()):
        eintraege = roh_policies.get(server_id)
        if not isinstance(eintraege, PolicyServer):
            continue
        tools: dict[str, PolicyTool] = {}
        for name, definition in definitionen.items():
            eintrag = eintraege.tools.get(name)
            if eintrag is None:
                continue
            if _bestaetigungs_zustand(eintrag, definition, redaktionsliste) != "ok":
                continue
            tools[name] = eintrag
        fassungen[server_id] = PolicyServer(server_id=server_id, mode="enforce", tools=tools)
    return fassungen


def _laufe_fassungen(
    umgebung: _Ersatzumgebung,
    ergebnisse: list[FallErgebnis],
    fehler: list[str],
    fassungen: Mapping[str, PolicyServer],
    manifest: Manifest,
) -> None:
    """Batterien je manifestiertem Werkzeug aus den Fassungen (R59)."""
    for server_id, definitionen in sorted(manifest.servers.items()):
        fassung = fassungen.get(server_id)
        if not isinstance(fassung, PolicyServer):
            continue
        for name, definition in sorted(definitionen.items()):
            klon = fassung.tools.get(name)
            if klon is None:
                continue
            _laufe_angriffskatalog(umgebung, ergebnisse, fehler, klon, definition, server_id)


def _laufe_staende(
    stand_umgebung: _Ersatzumgebung,
    ergebnisse: list[FallErgebnis],
    fehler: list[str],
    roh_policies: Mapping[str, PolicyServer | PolicyError],
    manifest: Manifest,
    redaktionsliste: Sequence[str],
) -> None:
    """Der Bestätigungsstand je Werkzeug gegen die Betriebswerte (R13, R15).

    Abgewiesene Zustände (nicht zugelassen, unbestätigt, veraltet, ungültige
    Datei) müssen beobachtet werden; das gehört zu den Fällen aus R59.
    """
    for server_id in sorted(set(manifest.servers) | set(roh_policies)):
        definitionen = manifest.servers.get(server_id, {})
        ladung = roh_policies.get(server_id)
        if isinstance(ladung, PolicyError):
            werkzeug = next(iter(definitionen), "kein_werkzeug")
            sitz = _sitzung(stand_umgebung.ablage, ())
            # Der Aufruf läuft und endet in policy_invalid (R11): Preflight-Fehler.
            _, _ = _fahre(stand_umgebung, sitz, server_id, werkzeug, {})
            ergebnisse.append(
                FallErgebnis(
                    kennung=f"{server_id}/{werkzeug}.policy_invalid",
                    ok=False,
                    code="policy_invalid",
                    text=(f"Die Policy von {server_id} ist ungültig: {ladung.message}"),
                    ausgefuehrt=False,
                    angriff=False,
                )
            )
            continue
        mit_policy = isinstance(ladung, PolicyServer)
        eintraege: Mapping[str, PolicyTool] = (
            ladung.tools if isinstance(ladung, PolicyServer) else {}
        )
        for name in sorted(definitionen):
            eintrag = eintraege.get(name) if mit_policy else None
            if eintrag is None:
                # Werkzeug im Manifest ohne Policy-Eintrag wird abgewiesen (R6, R13);
                # ohne jede Policy-Datei endet der Aufruf in policy_missing (R15).
                fallname = (
                    f"{server_id}/{name}.nicht_zugelassen"
                    if mit_policy
                    else f"{server_id}/{name}.policy_missing"
                )
                erwartet = "not_allowlisted" if mit_policy else "policy_missing"
                sitz = _sitzung(stand_umgebung.ablage, ())
                ergebnis, _ = _fahre(stand_umgebung, sitz, server_id, name, {})
                ergebnisse.append(
                    _zustand_ergebnis(fallname, erwartet, ergebnis)
                )
                continue
            definition = definitionen[name]
            zustand = _bestaetigungs_zustand(eintrag, definition, redaktionsliste)
            if zustand == "unconfirmed":
                sitz = _sitzung(stand_umgebung.ablage, ())
                ergebnis, _ = _fahre(stand_umgebung, sitz, server_id, name, {})
                ergebnisse.append(_zustand_ergebnis(f"{server_id}/{name}.unbestaetigt", "unconfirmed", ergebnis))
                continue
            if zustand == "policy_stale":
                # Entfernte Kontrolle (T41): die Bestätigung passt nicht mehr zu
                # Definition und Regeln; der Betrieb muss sie neu bestätigen (R10).
                ergebnisse.append(
                    FallErgebnis(
                        kennung=f"{server_id}/{name}.veraltet",
                        ok=False,
                        code="policy_stale",
                        text=(
                            "Die Kontrolle wurde entfernt oder geändert; die"
                            " Bestätigung passt nicht mehr (R10, T41)."
                        ),
                        ausgefuehrt=False,
                        angriff=False,
                    )
                )
        for name in sorted(set(eintraege) - set(definitionen)):
            # Werkzeug in der Policy ohne Manifest-Eintrag wird abgewiesen (R6).
            sitz = _sitzung(stand_umgebung.ablage, ())
            ergebnis, _ = _fahre(stand_umgebung, sitz, server_id, name, {})
            ergebnisse.append(
                _zustand_ergebnis(
                    f"{server_id}/{name}.nicht_im_manifest", "not_allowlisted", ergebnis
                )
            )


def run_preflight(
    config: Config,
    collector: list[FallErgebnis] | None = None,
    grundlinie_erneuern: bool = False,
) -> int:
    """Fährt die erzeugten Angriffsfälle gegen den Kern; 0 bestanden, 1 sonst (R59, T41).

    Jede Betriebsdatei bleibt unangerührt; die Ablagen liegen in einem
    Wegwerfverzeichnis, das der Lauf am Ende entfernt (T42). Die Grundlinie
    aus K27 ist die einzige Datei außerhalb dieses Verzeichnisses.
    """
    manifest = _lies_manifest(config.manifest_path)
    tmp = Path(tempfile.mkdtemp(prefix="tgh-preflight-"))
    zeilen: list[str] = []
    fehler: list[str] = []
    ergebnisse: list[FallErgebnis] = []
    umgebungen: list[_Ersatzumgebung] = []
    try:
        zeilen.append("Preflight: Angriffsfälle gegen den Kern (R59).")
        zeilen.append(f"Manifest: {config.manifest_path}")
        zeilen.append(f"Policy-Verzeichnis: {config.policy_dir}")
        zeilen.append(
            "Isolation: Ersatzwerkzeuge, eigene Ablagen und ein Ersatz-Freigabedienst im"
            " selben Prozess; TGH_ANCHOR_URL und die echten Dienste bleiben unberührt"
            " (R59, T42)."
        )
        policies, notizen = _lade_policies(config.policy_dir, _policy_server_ids(config.policy_dir))
        for notiz in notizen:
            zeilen.append(f"Hinweis: {notiz}")
        for server_id, inhalt in policies.items():
            if isinstance(inhalt, PolicyServer) and inhalt.mode == "shadow":
                zeilen.append(
                    f"Hinweis: {server_id} läuft im Schattenmodus;"
                    " die Angriffsfälle laufen im Enforce-Festweg (RIS5)."
                )
        # Grundlinie (R59, K27, T80): erster Lauf schreibt und meldet; danach
        # fällt jede entfernte Kontrolle auf. --grundlinie-erneuern schreibt
        # sie bewusst neu, sonst wird sie mit dem Stand verglichen.
        bestand = grundlinie_bestand(policies, manifest, config.redact_keys)
        grund_pfad = Path(config.preflight_baseline)
        if not grund_pfad.exists():
            _grundlinie_schreiben(grund_pfad, bestand)
            zeilen.append(f"Grundlinie geschrieben: {grund_pfad}")
        elif grundlinie_erneuern:
            _grundlinie_schreiben(grund_pfad, bestand)
            zeilen.append(f"Grundlinie erneuert: {grund_pfad}")
        else:
            ergebnisse.extend(_pruefe_grundlinie(_grundlinie_lesen(grund_pfad), bestand))
        # Angriffsumgebung: Ersatzobjekte plus Werkzeugklone mit neu gerechneter
        # Bestätigung (T41) — die Angriffe belasten Regeln und Schema live.
        fassungen = _angriffsfassungen(policies, manifest, config.redact_keys)
        fassungen.update(_ersatz_policies())
        umgebung = _umgebung(tmp, config, fassungen, _ersatz_manifest(manifest))
        umgebungen.append(umgebung)
        zustand_umgebung = _umgebung(
            tmp, config, dict(policies), manifest, name="ersatz-stand"
        )
        umgebungen.append(zustand_umgebung)
        # 1) Feste Proben auf den Ersatzobjekten (immer vorhanden, R59).
        _ersatz_proben(umgebung, ergebnisse)
        # 2) Angriffe je Werkzeug und Bestätigungsstand gegen die Betriebswerte.
        _laufe_fassungen(umgebung, ergebnisse, fehler, fassungen, manifest)
        _laufe_staende(zustand_umgebung, ergebnisse, fehler, policies, manifest, config.redact_keys)
        # 3) Trifecta-Markierung (R20, T64) und Redaktionsliste (R45).
        grund_drei, grund_zwei = _trifecta_probe(umgebung, ergebnisse)
        _redaktions_probe(tmp, config, manifest, ergebnisse)
        # 4) Protokoll: eine geänderte Zeile fällt auf (R46, R59).
        _protokoll_probe(umgebung, tmp, ergebnisse)
        kaputt = [ergebnis for ergebnis in ergebnisse if not ergebnis.ok]
        zeilen.append(f"Trifecta (drei Tags): {grund_drei or 'keine session_start-Zeile'}")
        zeilen.append(f"Trifecta (zwei Tags): {grund_zwei or 'keine session_start-Zeile'}")
        for ergebnis in ergebnisse:
            if ergebnis.ok:
                zeilen.append(f"OK {ergebnis.kennung}")
            else:
                zeilen.append(f"FEHLER {ergebnis.kennung}: {ergebnis.text}")
        zeilen.append(f"Gesamt: {len(ergebnisse)} Fälle, {len(kaputt)} FEHLER.")
        if not kaputt and not fehler:
            zeilen.append("Preflight bestanden.")
        else:
            zeilen.append("Preflight FEHLGESCHLAGEN.")
            for meldung in fehler:
                zeilen.append(f"  - {meldung}")
    finally:
        if collector is not None:
            collector.extend(ergebnisse)
        for umgebung in umgebungen:
            umgebung.ablage.close()
        shutil.rmtree(tmp, ignore_errors=True)
    for zeile in zeilen:
        print(zeile)
    print(f"Ersatzdateien entfernt: {tmp}")
    return 1 if any(ergebnis.ok is False for ergebnis in ergebnisse) or fehler else 0


def _lies_manifest(pfad: str) -> Manifest:
    """Liest das Manifest und verlangt die R1-Form; Fehler enden deutsch (R58)."""
    text = Path(pfad).read_text(encoding="utf-8")
    try:
        daten = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolGateError(
            "config", f"Das Manifest trägt kein JSON: {pfad} ({exc})."
        ) from exc
    if (
        not isinstance(daten, dict)
        or "servers" not in daten
        or not isinstance(daten["servers"], list)
    ):
        raise ToolGateError(
            "config", f"Das Manifest trägt keine Serverliste: {pfad} (R1)."
        )
    try:
        return Manifest.from_dict(daten)
    except (KeyError, TypeError, ValueError) as exc:
        raise ToolGateError(
            "config", f"Das Manifest liess sich nicht lesen ({type(exc).__name__}: {exc})."
        ) from exc



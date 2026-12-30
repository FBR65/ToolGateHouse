"""Terme: Termdateien lesen, Hash bilden, zertifizieren (R1 bis R3, R6).

Ein Term ist ein Eintrag in ``terms/<name>.yaml``. Der Hash bindet die vier Felder
``id``, ``begriff``, ``definition`` und ``quelle``; die Zertifizierungsfelder gehen
nicht ein. Fehler nennen Datei und Zeile.
"""

from __future__ import annotations

import datetime as _dt
import getpass
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml

from .core import canonical_json, sha256_text

ID_MUSTER = re.compile(r"^[a-z0-9_]{1,40}$")
PFLICHTFELDER = ("id", "begriff", "definition", "quelle", "stand")
ENTWUERFE = "entwuerfe"


class TermsError(Exception):
    """Ungültige Termdatei oder doppelte Term-ID; die Meldung nennt Datei und Zeile."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class Term:
    """Ein Eintrag aus einer Termdatei (R1)."""

    id: str
    begriff: str
    definition: str
    quelle: str
    stand: str
    certified_by: str = ""
    certified_at: str = ""

    @property
    def zertifiziert(self) -> bool:
        """Ohne beide Zertifizierungsfelder gilt der Term als unbestätigt (R3)."""
        return bool(self.certified_by and self.certified_at)

    @property
    def sha256(self) -> str:
        """term_sha256 nach R2."""
        return term_hash(self.id, self.begriff, self.definition, self.quelle)


def term_hash(term_id: str, begriff: str, definition: str, quelle: str) -> str:
    """sha256 über kanonisches JSON von {id, begriff, definition, quelle} (R2)."""
    payload = {
        "id": term_id,
        "begriff": begriff,
        "definition": definition,
        "quelle": quelle,
    }
    return sha256_text(canonical_json(payload))


def terms_dir_from_env(env: Mapping[str, str] | None = None) -> str:
    """Verzeichnis der Termdateien aus SINN_TERMS_DIR, Vorgabe ./terms (K1)."""
    quelle = os.environ if env is None else env
    wert = quelle.get("SINN_TERMS_DIR", "")
    return wert or "./terms"


def _item_zeilen(text: str) -> list[int]:
    """Zeilennummern der Listeneinträge einer Termdatei (für Fehlermeldungen)."""
    zeilen: list[int] = []
    for nummer, zeile in enumerate(text.splitlines(), start=1):
        if zeile.lstrip().startswith("- "):
            zeilen.append(nummer)
    return zeilen


def _lese_datei(path: Path) -> dict[str, Term]:
    """Liest eine Termdatei und prüft Pflichtfelder, Muster und Eindeutigkeit (R1)."""
    try:
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
    except (OSError, yaml.YAMLError) as exc:
        raise TermsError(f"Datei {path.name}, Zeile 1: die Datei ist nicht lesbar ({exc}).") from exc
    if doc is None:
        return {}
    if not isinstance(doc, list):
        raise TermsError(f"Datei {path.name}, Zeile 1: die Datei ist keine Liste von Termen.")
    zeilen = _item_zeilen(text)
    terme: dict[str, Term] = {}
    for index, eintrag in enumerate(doc):
        zeile = zeilen[index] if index < len(zeilen) else 1
        ort = f"Datei {path.name}, Zeile {zeile}"
        if not isinstance(eintrag, Mapping):
            raise TermsError(f"{ort}: ein Term ist keine Zuordnung.")
        for feld in PFLICHTFELDER:
            wert = eintrag.get(feld)
            if wert is None or (isinstance(wert, str) and not wert.strip()):
                raise TermsError(f"{ort}: das Pflichtfeld {feld} fehlt oder ist leer.")
        term_id = str(eintrag["id"])
        if not ID_MUSTER.match(term_id):
            raise TermsError(f"{ort}: die id {term_id!r} passt nicht zum Muster [a-z0-9_] von 1 bis 40 Zeichen.")
        if term_id in terme:
            raise TermsError(f"{ort}: die id {term_id} kommt in derselben Datei doppelt vor.")
        terme[term_id] = Term(
            id=term_id,
            begriff=str(eintrag["begriff"]),
            definition=str(eintrag["definition"]),
            quelle=str(eintrag["quelle"]),
            stand=str(eintrag["stand"]),
            certified_by=str(eintrag.get("certified_by") or ""),
            certified_at=str(eintrag.get("certified_at") or ""),
        )
    return terme


def load_terms(terms_dir: str | Path) -> dict[str, Term]:
    """Liest alle Termdateien des Verzeichnisses; Unterverzeichnisse zählen nicht (K1).

    Eine id darf nur in einer Datei stehen (R4). Fehlt das Verzeichnis, ist die
    Menge leer.
    """
    basis = Path(terms_dir)
    terme: dict[str, Term] = {}
    if not basis.exists():
        return {}
    for path in sorted(basis.glob("*.yaml")):
        if not path.is_file():
            continue
        for term_id, term in _lese_datei(path).items():
            if term_id in terme:
                raise TermsError(
                    f"Datei {path.name}: die id {term_id} steht bereits in einer anderen Termdatei (R4)."
                )
            terme[term_id] = term
    return terme


def load_terms_safe(terms_dir: str | Path) -> tuple[dict[str, Term], str]:
    """Wie load_terms, aber ein Fehler wird als Meldung zurückgegeben (fail-closed)."""
    try:
        return load_terms(terms_dir), ""
    except TermsError as exc:
        return {}, exc.message


def term_datei(terms_dir: str | Path, name: str) -> Path:
    """Pfad einer Termdatei; Entwürfe liegen unter terms/entwuerfe und gelten nie (R25, R26).

    Ein Name mit Pfadanteil wird abgewiesen, damit ``term confirm`` keine Datei unter
    ``terms/entwuerfe`` erreicht.
    """
    if "/" in name or "\\" in name or name.startswith("."):
        raise TermsError(f"Der Name {name!r} ist unzulässig; Entwürfe liegen unter entwuerfe/.")
    return Path(terms_dir) / f"{name}.yaml"


def confirm_term(terms_dir: str | Path, name: str, term_id: str) -> Term:
    """Setzt certified_by und certified_at in terms/<name>.yaml (R3).

    Verweigert mit TermsError, wenn die Datei fehlt, die id unbekannt ist oder ein
    Pflichtfeld leer ist. Eine Datei unter terms/entwuerfe/ ist so nicht erreichbar.
    """
    path = term_datei(terms_dir, name)
    if not path.exists():
        raise TermsError(f"Datei {path.name}: es existiert keine Termdatei {path.name}.")
    terme = _lese_datei(path)
    if term_id not in terme:
        raise TermsError(f"Datei {path.name}: die id {term_id} ist unbekannt.")
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    for eintrag in doc:
        if isinstance(eintrag, dict) and str(eintrag.get("id")) == term_id:
            eintrag["certified_by"] = getpass.getuser()
            eintrag["certified_at"] = (
                _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
    path.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return _lese_datei(path)[term_id]


def terme_fuer_policy(terms_dir: str | Path, ids: list[str]) -> dict[str, str]:
    """Prüft eine Termliste für `policy confirm` (R4) und liefert id -> term_sha256."""
    terme = load_terms(terms_dir)
    ergebnis: dict[str, str] = {}
    for term_id in ids:
        term = terme.get(term_id)
        if term is None:
            raise TermsError(f"Die Term-ID {term_id} steht in keiner Termdatei (R4).")
        if not term.zertifiziert:
            raise TermsError(f"Der Term {term_id} ist nicht bestätigt (R4).")
        ergebnis[term_id] = term.sha256
    return ergebnis

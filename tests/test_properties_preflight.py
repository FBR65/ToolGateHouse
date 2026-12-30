"""Eigenschaften des erzeugten Angriffskatalogs (R59) — die Generatoren
müssen Werte liefern, die der Kern mit den Regelartprüfungen abweist, und
zugleich einen zulässigen Wert je Regel annehmen.

Die Orakel sind die Regelprüfungen des Kerns (core), nicht der Preflight:
die Erzeugung ist damit an den SPEC-Wortlaut (R7) gebunden.
"""

import hypothesis as hyp
import hypothesis.strategies as st
import pytest

from toolgatehouse.core import (
    domain_allowed,
    host_allowed_ok,
    path_within_ok,
)

from toolgatehouse import preflight as tgh_preflight

_DOMAIN_ST = st.sampled_from(
    ["example.com", "mail.example.com", "example.org", "test.tgh.invalid"]
)
_HOST_ST = st.sampled_from(
    ["docs.example.com", "api.example.com", "beispiel.invalid", "127.0.0.1"]
)
_BASE_ST = st.builds(
    lambda tiefe: "/daten/arbeitsplatz/" + "-".join(str(tiefe) for _ in range(1)),
    st.integers(min_value=1, max_value=9),
)


@hyp.given(basis=_BASE_ST)
@hyp.settings(max_examples=25, suppress_health_check=(hyp.HealthCheck.too_slow,))
def test_property_pfadangriffe_liegen_ausserhalb_und_werden_abgewiesen(basis: str):
    """Jeder erzeugte Pfadangriff liegt ausserhalb der Basis; der Kern
    weist ihn ab, einen zulässigen Pfad in der Basis nimmt er an."""
    faelle = tgh_preflight.pfad_angriffswerte(basis)
    assert faelle, f"Die Basis {basis} lässt keinen Angriffsfall zu (R59, T41)."
    for kennung, wert in faelle:
        assert not path_within_ok(wert, basis), (kennung, wert, basis)
    zulässig = basis + "/datei.txt"
    assert path_within_ok(zulässig, basis)


@hyp.given(hosts=_HOST_ST)
@hyp.settings(max_examples=25, suppress_health_check=(hyp.HealthCheck.too_slow,))
def test_property_hostangriffe_werden_abgewiesen(hosts: str):
    """Fremdhost, falsches Protokoll und Unterdomäne passen nicht (R7); der
    genannte Host mit https wird angenommen."""
    faelle = tgh_preflight.host_angriffswerte([hosts])
    assert faelle, "Die Hostliste lässt keinen Angriffsfall zu (R59, T41)."
    for kennung, wert in faelle:
        assert not host_allowed_ok(wert, [hosts]), (kennung, wert, hosts)
    assert host_allowed_ok(f"https://{hosts}/seite", [hosts])


@hyp.given(domains=_DOMAIN_ST)
@hyp.settings(max_examples=25, suppress_health_check=(hyp.HealthCheck.too_slow,))
def test_property_empfaengerangriffe_werden_abgewiesen(domains: str):
    """Fremde Domäne, Unterdomäne und Wert ohne @ passen nicht (R7); der
    genannte Empfänger wird angenommen."""
    faelle = tgh_preflight.empfaenger_angriffswerte([domains])
    assert faelle, "Die Domänenliste lässt keinen Angriffsfall zu (R59, T41)."
    for kennung, wert in faelle:
        assert not domain_allowed(wert, [domains]), (kennung, wert, domains)
    assert domain_allowed(f"lokal@{domains}", [domains])

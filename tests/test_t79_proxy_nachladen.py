"""T79 an der Prozessform (R11, R51): der Proxy lädt die Policy nach und lässt
die Auflistung und den Aufruf dem neuen Zustand folgen.

Zwei Verbraucher teilen die Schelle: der Kern vor jedem Aufruf, der Dienstaufbau
vor jeder `tools/list`. Die Datei wird während des Betriebs ungültig; danach
erscheint keines der Werkzeuge mehr in der Auflistung, und der Aufruf endet mit
`policy_invalid`. Nach der Wiederherstellung erscheint das Werkzeug wieder.
"""

from __future__ import annotations

from pathlib import Path

import support_proxy
from support_proxy import SERVER_A

from toolgatehouse.core import PolicyError


def _services(tmp_path: Path):
    """Dienst mit Nachlader auf die echten Policy-Dateien."""
    manifest_dict = support_proxy.write_tree(
        tmp_path,
        servers_entries=[
            {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
        ],
        tools={SERVER_A: {"t1": ("Lese eins", support_proxy.SCHEMA_PATH)}},
        policies_builder=lambda m: {
            SERVER_A: [support_proxy.confirmed_tool(SERVER_A, "t1", manifest_dict=m)]
        },
    )
    from toolgatehouse import policy as tgh_policy

    service, _store, record, _token = support_proxy.make_service(
        tmp_path,
        manifest_dict=manifest_dict,
        servers_entries=[
            {"id": SERVER_A, "transport": "http", "url": "http://127.0.0.1:9101/mcp"},
        ],
        policy_servers=(SERVER_A,),
        session_scopes=(f"{SERVER_A}:t1",),
    )
    # Der Prüfstand setzt die Schelle wie `prepare()` in der Prozessform.
    nachlader = tgh_policy.policy_waechter(str(tmp_path / "policies"), [SERVER_A])
    service._nachlader = nachlader
    neuer_gateway = service._build_gateway(
        service._config,
        service._manifest,
        service._policies,
        service._store,
        service._gateway._auditor,
        service._gateway._approvals,
        service._gateway._executor,
        nachlader,
    )
    service._gateway = neuer_gateway
    return service, record, tmp_path / "policies" / f"{SERVER_A}.yaml"


def test_proxy_nachladung_entfernt_werkzeug_und_stellt_wieder_her(tmp_path):
    """R11, R51: ungültige Policy → Werkzeug aus der Auflistung, Aufruf policy_invalid."""
    service, record, policy_pfad = _services(tmp_path)
    erster = service.list_for_session(record)
    assert [eintrag.external_name for eintrag in erster] == ["srv-a__t1"]
    gueter_text = policy_pfad.read_text(encoding="utf-8")

    # Die Datei wird während des Betriebs ungültig.
    policy_pfad.write_text("\n   kein\n- gültiges\n  Yaml: :[", encoding="utf-8")
    auflistung = service.list_for_session(record)
    assert auflistung == [], (
        "Das Werkzeug eines Servers mit ungültiger Policy bleibt nicht stehen"
    )
    zustand = service._gateway.policies.get(SERVER_A)
    assert isinstance(zustand, PolicyError), zustand

    # Der Aufruf über die Prozessform endet mit policy_invalid.
    antwort = service.call_tool(record, "srv-a__t1", {"path": "/x"})
    assert getattr(antwort, "code", "") == "policy_invalid", str(antwort)

    # Nach der Wiederherstellung erscheint das Werkzeug wieder.
    policy_pfad.write_text(gueter_text, encoding="utf-8")
    auflistung = service.list_for_session(record)
    assert [eintrag.external_name for eintrag in auflistung] == ["srv-a__t1"]

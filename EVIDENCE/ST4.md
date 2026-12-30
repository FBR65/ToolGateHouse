# EVIDENCE REPORT — ST4 (MCP-Proxy über stdio und Streamable HTTP)

spec approval: not obtained (autonomous run)

Spec: `SPEC.md` Revision 21, eingefroren am 2026-12-29; Stufe ST4 nach §15 mit den
Beweisen T6, T37 bis T40, T48, T50, T66, T68, T70, T71, T75, T76, T77. Relevante
Regelstellen: R13 bis R18 und R48 bis R49 (nur Leseverhältnis: keine Änderung an
Kern und Protokoll), R22, R37, R47, R50 bis R55, R58, R61, R63 bis R66, R68,
§8 (proxy.py mit mcp und uvicorn), §9 (K18, K19, K21 bis K24), §10 (API1 bis
API3 Aufruf über den Freigabe-Client), §12 (RIS4, RIS8, RIS17, RIS20 bis R22),
§13 (T54, T75 bis T77), §20 (Proxy starten).

- Quelle (HEAD zum Zeitpunkt aller finalen Läufe): `3448087` (Branch `main`,
  Arbeitsbaum sauber vor dem EVIDENCE-Commit; die EVIDENCE-Logs dieses Commits
  tragen nur Protokolle, kein Quellcode).
- Python 3.14.7, uv 0.12.5 (alle Befehle über `uv run`, nie bare pip/pytest).
- Baseline neu gezählt im Checkout vor dem ROT-Lauf: **310 gesammelte Tests**
  (`uv run pytest --collect-only -q` → 310), Endstand ST3.

## 0. Formbefunde aus SP1 (mcp 2.4.1), die ST4 benutzt

Der SP1-Befund aus `EVIDENCE/ST3.md` §0 bleibt formgebend und ist unverändert
gültig (Fassung 2.4.1, `scripts/sp1_mcp_probe.py` 12/12 PASS): Client-Seite
`mcp.client.stdio.stdio_client` und `mcp.client.streamable_http.streamable_http_client`
(liefert `TransportStreams`, Doppeltupel), `mcp.client.session.ClientSession`;
Server-Seite `mcp.server.mcpserver.MCPServer` für den Prüfserver und der
niedrige Weg `mcp.server.lowlevel.server.Server(name, on_list_tools=…,
on_call_tool=…)` mit `streamable_http_app(streamable_http_path="/mcp",
json_response=True, stateless_http=True)` für die HTTP-Prozessform. Im HTTP-Händler
trägt `ctx.request` die Starlette-Anfrage (`mcp/shared/message.py:36`, SP1-geprüft
durch Lesung der Fassung 2.4.1), im stdio-Betrieb `None` — genau die Lesestelle
für das Bearer-Token bzw. die Wächter-Sitzung.

## 1. Ablauf: RED vor GREEN belegt

- **Commit `bc1a62e`** ("ST4 ROT: Modulstub proxy und CLI-Zweig"): Stub
  `src/toolgatehouse/proxy.py` mit `NotImplementedError` in allen
  Verhaltensfunktionen, CLI-Zweig `proxy` als Stub über `proxy.run_proxy`;
  65 Tests nach den T-Nummern. ROT-Lauf: **65 failed, 0 passed, 0 Import- und
  Sammelfehler** (`EVIDENCE/RED-ST4.log`); die Fehler sind Verhaltenfehler am
  Stub (`NotImplementedError` am Dienstaufbau, an der Tabelle, an der Drahtform,
  am Wächter bzw. am CLI-Zweig).
- **Commit `4a2135c`** (GREEN): `proxy.py` und CLI `proxy` implementiert; die
  Tests blieben als Menge unangetroffen (Prüfkomfort: Re-Export der
  Proxy-Funktionen in `tests/support_proxy.py` — Zeiger bleiben auf
  `toolgatehouse.proxy`, keine Abmilderung einer Behauptung; zwei
  Prüfstandsfehler korrigiert, siehe §5). Voller Suite-Lauf 375 passed.
- **Befunde während GREEN** (siehe §5): der T37-Prüfstand ließ die
  unbestätigten und veralteten Werkzeuge hinter dem Scope-Schirm verschwinden
  (Scopes getrennt), und der T48-Prüfstand reichte das Listener-Objekt statt
  der Listener-Funktion.
- **Commit `57c311c`** (REFACTOR): toter Zugriff `entries`, die
  Versionsausnahme ohne Befund und der Wegwerfzweig `_missing`-Form gekürzt;
  T37-Filter einzeln isoliert (t3/t4 tragen den Sitzungsscope, so dass
  Bestätigung bzw. Aktualität allein abscheiden); Anschlusstests für
  Startkette, Wächterkanten, Listingabstürze und R63-Standardverdrahtung;
  389 passed.
- **Commit `3448087`** (Gauntlet-Skripte): `scripts/mutants_st4.py`,
  `scripts/verify_st4_realrun.py`, `scripts/mcp_tools_server.py`; der
  Prüfstand schliesst seine Ablagen über `tests/conftest.py` (R57-Hygiene,
  Coverage-Lauf zurück auf die vorgefundene Baseline).
- Reihenfolge festgehalten: **strikt RED vor GREEN**; kein Test wurde im selben
  Schritt wie seine Implementierung geändert.
- Vorgefundene Verhaltensweisen (Kernaufruf, Protokollzeilen, Budgets, Zeitlimit
  im Kern) entstanden in ST1 bis ST2; die neuen T76-, T77- und T38-Tests binden
  sie über den Proxy zusätzlich: der Wegwerf-Mutanten-Nachweis hierfür sind
  Mutante 1 (R51-Filter) und Mutante 6 (Drahtform) — ohne ST1-Verhalten wären
  diese Fälle nicht beobachtbar.

## 2. Spec-Punkt → Test (ST4-Nachweise)

| Spec | Verhalten | Test | Status |
|---|---|---|---|
| T37 (R51, R53) | tools/list führt nur bestätigte, aktuelle Werkzeuge mit passendem Scope; zwei Server mit gleichem Werkzeugnamen erscheinen getrennt als `server__tool`; Form kommt aus dem Manifest | `tests/test_t37_tools_list.py` (6), Händlerprüfung `tests/test_proxy_adapters.py::test_mcp_handler_lists_the_scoped_tools` | PASS (7) |
| T38 (R52, R49) | Abweisung kommt als isError mit `Code: Grund`, der Werkzeugserver wird nicht aufgerufen; erlaubter Aufruf liefert das Ergebnis des Ausführers | `tests/test_t38_rejection_wire.py` (5), Realrun-Zeilen „erlaubter Aufruf über stdio/HTTP" | PASS (5) |
| T39 (R53) | externer Name `server__tool`; Routing über die Werkzeugtabelle; doppelt vergebener Name verweigert mit deutscher Meldung | `tests/test_t39_name_table.py` (3), Eigenschaften `tests/test_properties_proxy.py` (2) | PASS (3 + 2 Eigenschaften) |
| T40 (R22, R50) | HTTP ohne/unkanntes Token → 401 ohne Werkzeugaufruf; stdio mit unbekanntem oder fehlendem Token → Exitcode 2, deutsche Meldung | `tests/test_t40_tokens.py` (6: 3 Wächter + 2 Unterprozesse + Auflösung), Realrun „ohne Token … 401" | PASS (6) |
| T48 (R64) | Startvergleich gegen die echten Werkzeugserver: geänderte Definition → Exitcode 2 mit Server und Werkzeug; fehlendes Werkzeug im Manifest → ebenfalls | `tests/test_t48_manifest_check.py` (3), Realrun „der echte Proxy-Start gegen den geänderten Server …" mit der Meldung „probe1 auf Server srv-a weicht vom Manifest ab" | PASS (3) |
| T50 (R47, R58) | Proxy verweigert den Start ohne Ankerziel, im Prozess wie als echter Unterprozess mit Exitcode 2 | `tests/test_t50_t70_t71_start.py::test_t50_…` (2), Realrun „Exitcode 2 ohne jedes Ankerziel" | PASS (2) |
| T66 (R7, R11, R58) | unbekannter Modus, Tag ausserhalb der Aufzählung, `approval: "ja"`, `cost: -1` verhindern den Start mit Zeilenangabe (echter Unterprozess) | `tests/test_t6_t66_broken_policy_start.py` (4), Realrun 4 Exitcode-2-Zeilen | PASS (4) |
| T68 (R54) | Werkzeugname ausserhalb der Tabelle läuft nicht weiter, fester Fehler `not_allowlisted`; keine Zeile | `tests/test_t68_routing.py` (3), Realrun „Name ausserhalb der Werkzeugtabelle …" | PASS (3) |
| T6 (R11, R58) | fehlerhaftes YAML verhindert den Start; Meldung nennt die Zeile (echter Unterprozess) | `tests/test_t6_t66_broken_policy_start.py::test_t6_…` | PASS |
| T70 (R37, R58) | leeres `TGH_APPROVAL_TOKEN` verweigert den Start (in Prozess und Unterprozess) | `tests/test_t50_t70_t71_start.py::test_t70_…` (2) | PASS (2) |
| T71 (R61, R58) | `TGH_APPROVAL_URL` bzw. `TGH_ANCHOR_URL` als `http` ausserhalb Loopback verweigern den Start | `tests/test_t50_t70_t71_start.py::test_t71_…` (4: 2 in Prozess + 2 Unterprozess) | PASS (4) |
| T75 (R37, R47, R58, R61) | beide Ankerziele verweigern den Start; die übrigen Fälle laufen über T50, T70, T71 | `tests/test_t50_t70_t71_start.py::test_t75_…`, Realrun-Sätze | PASS |
| T76 (R52, R63) | der Proxy schreibt keine Protokollzeile; Schreiber jeder Zeile ist der Kern | `tests/test_t76_proxy_no_writes.py` (3), Verdrahtungsnachweis cli.py:362 | PASS (3) |
| T77 (R52, R66) | beim Zeitlimit geht an den Client isError mit `tool_error: <Grund>`; Zähler bleiben gebucht | `tests/test_t77_timeout_wire.py` (2), Realrun-Zeile „Zeitlimit … Text='tool_error: Zeitüberschreitung nach 0.5 s (R66).' nach 0.52 s" | PASS (2) |

Validierende Zusicherungen aus dem Umfang (Startkette über `prepare` mit
gefälschtem Nachlass, Wächterkanten, Listenerwachen, R63-Standardverdrahtung,
`_raw_pairs`-Schirme): `tests/test_proxy_wiring.py` (12), Adapterform
`tests/test_proxy_adapters.py` (15), Eigenschaften `tests/test_properties_proxy.py`
(4 mit hypothesis). Keine davon ersetzt einen ST4-Nachweis; sie tragen die
Änderungsabdeckung von `proxy.py`. Die Session- und Freigabewege laufen über
denselben Kern wie in ST1 bis ST2 ( FakeApprovals), die echte Freigabekette ist
ST2-Nachweis und bleibt unberührt (nur Leseverhältnis).

## 3. Gauntlet-Schichten (finaler Lauf nach der letzten Codeänderung, HEAD `3448087`)

| Schicht | Befehl | Ergebnis |
|---|---|---|
| Volle Suite | `uv run pytest` | **389 passed, 0 failed in 22.38 s** (Log: `EVIDENCE/GAUNTLET-ST4.log`); **0 Warnung** |
| Suite-Gesundheit | `uv run pytest` (Wiederholung) | **389 passed** in 22.33 s (`EVIDENCE/GAUNTLET-ST4-WEITER.log`); pytest-randomly ist nicht im eingefrorenen Setupplan (§19), Ersatzprüfung über zwei volle Läufe mit identischem Ergebnis; deterministisch |
| Statische Typen | `uv run mypy src` | **Success: no issues found in 11 source files** (strict, mypy 2.5.0) |
| Lint | `uv run ruff check .` | **All checks passed!** (0 Meldungen; `scripts/` und `tests/` eingeschlossen) |
| Coverage (Branch) | `uv run pytest --cov=toolgatehouse --cov-branch --cov-report=term-missing` | **89 % Zeilen (2109/2331), Branches: 788 insgesamt, 79 teilweise gedeckte** (`EVIDENCE/COVERAGE-ST4.log`); Änderungsdateien: `proxy.py` 89 % Zeilen (277/314), **7 teilweise gedeckte Branches**, `cli.py` 66 % (Unterprozesszweige, Konvention wie ST1 bis ST3) |
| Mutation (manuell) | `uv run python scripts/mutants_st4.py` | **6/6 KILLED**, Killer genannt; Restore je Mutant `finally` + `git diff`-Prüfung, kein Leer-Selektor (Exit 5) (`EVIDENCE/MUTANTS-ST4.log`, Skript: `scripts/mutants_st4.py`) |
| Eigenschaftstests | `tests/test_properties_proxy.py` | 4 passed (hypothesis): Tabelle je Paar, Nameninjektivität, Doppelabweisung, Drahtform aller Abweisungscodes |
| Echte Ausführung | `uv run python scripts/verify_st4_realrun.py` | **33/33 PASS, 0 FAIL** (`EVIDENCE/REALRUN-ST4.log`, Skript: `scripts/verify_st4_realrun.py`, Prüfservice: `scripts/mcp_tools_server.py`): der Proxy als echter Unterprozess mit einem echten MCP-Client **über stdio und über Streamable HTTP** gegen echte Werkzeugserver (stdio-Subprozess und HTTP-Dienst auf 127.0.0.1); allowed-Aufrufe liefern die echten Werkzeugergebnisse (`A#x1#7`, `B#x2#8`, `A#h1#1`), die Abweisung nach Scope erreicht den Server nicht (Anruferdatei ohne probe2), der Zeitlimitaufruf endet nach 0.52 s mit `tool_error: Zeitüberschreitung nach 0.5 s (R66).` und gebuchten Zählern (calls=3), ohne Token 401, **13 Exitcode-2-Startfehler als echte Prozesse** (T50, T75, T70, T71×2, T40×2, T6, T66×4, T48), und `audit verify --anchor` besteht über die ganze Kette (12 Zeilen) |
| Supply chain | `uv sync`-Stand unverändert zu ST3 (Laufzeit: fastapi, uvicorn, httpx, mcp, pyyaml, pydantic; mcp zieht seine httpx-Abzweigung selbst) | **keine neue Abhängigkeit**; httpx2 ist Abhängigkeit des SDK (mcp `Requires-Dist: httpx2>=2.10.0`) und wird nur im Prüfskript für den Client mit Bearer-Kopf benutzt |
| mutmut (toolbasiert) | nicht gelaufen | wie ST1 bis ST3: die Aufgabe verlangt manuelle Mutanten (3–5); `scripts/mutants_st4.py` erfüllt die Schicht mit persistiertem Läufer |
| pip-audit | nicht gelaufen | wie ST1 bis ST3 nicht im Setupplan (§19 nennt pytest, pytest-asyncio, pytest-cov, mypy, ruff, hypothesis, mutmut); keine Abhängigkeitsänderung, Audit entfällt |

### Mutanten (handgeschrieben, je einmal, Killer plus ST4-Testdateien nach jedem)

| # | Datei | Änderung | Killer |
|---|---|---|---|
| 1 | proxy.py | die Auflistung akzeptiert unbestätigte Werkzeuge (`return False` → `return True`) (R51, T37) | `test_t37_unconfirmed_tool_is_missing_from_listing` |
| 2 | proxy.py | fremde Namen landen im Kern statt in der Werkzeugtabelle (R54, T68) | `test_t68_unknown_server_is_not_forwarded` |
| 3 | proxy.py | die Kollisionsprüfung der Tabelle kehrt sich um (R53, T39) | `test_property_name_table_maps_every_pair_exactly` — der Killer der T39-Einzelprobe reichte nicht: für gleichnamige Paare schlägt die Umkehrung ebenfalls mit „doppelt" an; der Eigenschaftstest mit eindeutigen Paaren unterscheidet (siehe §5) |
| 4 | proxy.py | der Wächter legt die aufgelöste Sitzung auch ohne Token in den Scope (R22, T40) | `test_t40_guard_returns_401_without_token` |
| 5 | proxy.py | der Manifestvergleich kehrt sich um (R64, T48) | `test_t48_equal_definitions_pass_the_check` — die Umkehrung schlägt im Einzelsatz der geänderten Definition zuerst am unbeschränkt gleichen srv-a-Werkzeug an (siehe §5) |
| 6 | proxy.py | die Drahtform der Abweisung verliert den Code (R52, T38, T77) | `test_t38_rejected_call_is_wire_error_with_code_and_ground` |

### Nicht gedeckte Zeilen der geänderten Dateien — mit Grund

- `proxy.py 186–209`: der echte MCP-Transport je Aufruf
  (`open_mcp_call`, stdio-Subprozess und Streamable HTTP). pytest kann ihn
  nicht gegen eine Fälschung belasten; der Nachweis läuft in der echten
  Ausführung (REALRUN-ST4.log: echte Aufrufe über beide Transporte, je
  Unterprozess). Unterprozesse zählt coverage.py nicht — dieselbe Konvention
  wie ST1/ST2/ST3 (cli.py).
- `proxy.py 675–711`: Prozessformen `run_stdio` (MCP-Protokoll auf den
  Standardströmen), `http_asgi_app` (Streamable-HTTP-Manager mit
  uvicorn-Laufbahn) und `run_http` (uvicorn.run) — echtes Ausführen ohne
  Rückkehr, unterprozesseigene Zeilen, Nachweis im Realrun.
- `proxy.py 659, 665`: die zwei Tokenverweigerungen des stdio-Starts —
  Verhalten durch echte Unterprozesse bewiesen (T40 × 2 im Realrun und in der
  Suite), zeilenweise erst im Unterprozess sichtbar.
- `proxy.py 96`: die `compare_digest`-Rückgabe nach Nichtgleichheit —
  konstruktiv unerreichbar, weil die Ablage denselben sha256 liest, der
  verglichen wird; die konstante Zeitprüfung bleibt als R22-Briefung stehen.
- `proxy.py 579–580`: Versionsausnahme ohne Installation — Verteidigungszweig.
- `proxy.py 612, 615`: `_raw_pairs`-Schirme (Manifestdatei ohne Zuordnung,
  Servereintrag ohne Zuordnung) — Verteidigungszweige gegen handbearbeitete
  Manifestdateien; der gelieferte Weg über doppelte IDs ist im Realrun belastet.
- `proxy.py 178->176, 265->264`: Teilzweige der Textsammlung
  (`_child_text`) und der Kopflesung (Autorisierungskopf bei mehreren
  Kopffeldern); Verhalten von den Tests beider Richtungen belastet
  (Blokke mit und ohne Text, Kopfen mit und ohne Bearer).
- `cli.py 47–54, 194–195, …, 362–365`: wie im ST1/ST2/ST3-Bericht benannt
  (Unterprozesszweige); der Proxyzweig 362–365 läuft im Realrun über echte
  Prozesse, coverage.py zählt sie nicht — dieselbe Konvention wie ST1/ST2/ST3.

## 4. Übersprungene Schichten

| Schicht | Grund |
|---|---|
| mutmut (toolbasiert) | siehe Tabelle; 6 handgeschriebene Mutanten mit Läufer und Git-Restore |
| pytest-randomly | nicht im eingefrorenen Setupplan (§19); Ersatzprüfung: zwei volle Läufe, identisches Ergebnis 389/389 |
| pip-audit | nicht im Setupplan; keine neue Abhängigkeit in ST4 (alle Pakete standen in ST3; httpx2 ist Bestandteil des mcp-Pakets) |
| Benchmark/Last (p99) | die Aufgabe nennt kein Zeitbudget für den Proxy; Zeitgrenzen sind Aufruf- und Ankerzeitlimits (K22, K24) und mit T77/T54 belegt; der Durchsatz des Proxy wird vom Kern determiniert (R68, ein Prozess je Pfad-Ziel) |
| SP3 (Regelgrammatik am echten Werkzeug) | gehört ST5 (§15); die Regelhelfer selbst wurden in ST1 belastet |
| Preflight | ST5 (§15, T41, T42, T64, T69); nichts aus ST5 implementiert |

## 5. Fehler während des Bauprozesses — Wirkung — Behebung

| Fehler | Wirkung | Behebung |
|---|---|---|
| rot-Lauf 1 (Prüfstand): die Tests lasen die Proxy-Funktionen über `support_proxy`, das sie noch nicht anlag | 65 Tests brachen am Prüfstand (AttributeError), nicht am Stub-Verhalten | Re-Export der Proxy-Funktionen in `tests/support_proxy.py` mit unverändertem Zeiger auf `toolgatehouse.proxy`; der ROT-Lauf ist danach rein am Stub-Verhalten (NotImplementedError, `EVIDENCE/RED-ST4.log` 65 failed) |
| T37-Prüfstand: unbestätigtes und veraltetes Werkzeug trugen einen Scope, den die Sitzung nicht hielt | die Bestätigungs- und Stale-Filter traten hinter dem Scope-Schirm nie ein; die Behauptung wäre gegen Mutante 1 nicht gefallen | t3 und t4 tragen im Prüfaufbau den Sitzungsscope; nur Bestätigung bzw. Aktualität scheiden je Werkzeug ab (REFACTOR-Commit), Mutante 1 fällt danach (Killed-1 im Läufer) |
| T48-Prüfstand: der Test reichte das `RecordingListener`-Objekt statt der erwarteten Listener-Funktion | TypeError statt Verhaltensprüfung | Konvention wie `discover` (aufrufbar → Kontextmanager): die Tests reichen `listener.listen` (REFACTOR-Commit) |
| Startprüfstand T71: der Anker-URL-Fall setzte beide Ankerziele | die Meldung „beide Ankerziele" kam vor der R61-Prüfung | der Fall setzt `TGH_ANCHOR_PATH` leer und prüft isoliert die Fremdadresse (REFACTOR-Commit) |
| Mutante 3 (Kollisionsumkehr) überlebte ihren vorgesehenen Killer | der Läufer meldete SURVIVED, obwohl die Schnellsuite den Mutanten tötete | Triage nach `references/gauntlet.md` §1: für gleichnamige Paare schlägt die Umkehrung mit derselben Meldung an; der Eigenschaftstest mit eindeutigen Paaren unterscheidet — Läufer auf den Eigenschaftstest als Killer gestellt, ganzer Läufer wiederholt: 6/6 KILLED |
| Mutante 5 (Vergleichsumkehr) schlug im vorgesehenen Einzelsatz am falschen Werkzeug an | der Killer-Selektor meldete Exit 0 | Triage: im Prüfstand bleibt srv-a/t1 unverändert, so dass die Umkehrung dort zuerst anschlüge; der Gleichheits-Einzelsatz ist der unterscheidende Killer — Läufer gestellt und wiederholt: 6/6 KILLED |
| Realrun-Lauf 1: die erlaubten Aufrufe über stdio/HTTP endeten am Zeitlimit | der Kaltstart des stdio-Subprozess-Servers liegt über der 0,5-s-Prüfgrenze | der Verifizierer trennt die Phasen: Hauptaufrufe mit 5 s, die Zeitlimitprobe in einer zweiten Sitzung mit 0,5 s; der HTTP-Auftakt trägt dieselbe Frist — danach alle 33 Prüfungen PASS (der Projektcode blieb unverändert) |
| ruff-Befunde nach GREEN (Importreihenfolge, BLE001, PLR0133, SIM117) | Lint-Schicht rot | Importe sortiert, `PackageNotFoundError` statt blindem Ausnahmeabfangen, redundanten Konstantenvergleich durch die Paarlisten-Gleichheit ersetzt, kombinierte `async with` |
| 43 zusätzliche ResourceWarnings im Coverage-Lauf (unclosed sqlite) | Warnzählung 199 → 242, gegen die vorgefundene Baseline der ST1-Zeiten | die ST4-Prüfstände melden ihre Ablagen über `support_proxy.track_store`, `tests/conftest.py` schliesst sie am Testende; Coverage-Lauf 200–202 (die verbleibende Restmengen sind die vorgefundenen 199 plus eine innere Ablage des `build_service`-Vorgabewegs im Anschlusstest) |

## 6. Offene Punkte und Entscheidungslagen

- **Offene SPEC-Befunde (§24) bleiben unberührt**: Nit 3, 5 bis 7; Nit 4
  (Preflight ohne Token-Regel) bleibt ST5. Keine Änderung an SPEC.md vorgenommen.
- **Entscheidungen aus dem Wortlaut, die ein Gutachter nachlesbar hält**:
  1. **Transportwahl**: §9 trägt keinen Schlüssel für die Transportform; die CLI
     nimmt `toolgatehouse proxy --transport {stdio,http}` (Vorgabe `http`, nach
     §20 „Dienste"). Der stdio-Aufträger wählt stdio, der Betreiberstart den
     Dienstbetrieb.
  2. **Werkzeugtabelle aus der rohen Manifestdatei**: R53 nennt „aus Manifest und
     Serverliste"; der Proxy baut die Tabelle aus der rohen Manifestdatei, so
     dass ein doppelt vergebener Name über zwei Manifest-Einträge derselben ID
     überhaupt eintreten kann (R1 schliesst sie über die Serverliste aus) —
     der Schutz ist Einzelfallnachweis (build_name_table) und die
     Erreichbarkeit liegt auf dem Weg von `prepare`.
  3. **R22 in konstanter Zeit**: die Ablage liest nach dem sha256 des Tokens
     (SQL-Gleichheit über die Hashtabelle) und schützt die Lesung zusätzlich
     mit `hmac.compare_digest` gegen den Datensatz; das leckt nichts über das
     Token (nur den sha256, präimagesicher); der Zusatzvergleich bleibt als
     unerreichbare Rückgabeverteidigung stehen (§3, Zeile 96).
  4. **`session_start` je Prozess**: die Zeile schreibt der Kern beim ersten
     Aufruf je Prozess (R20); ein zweiter Proxyprozess trägt dieselbe Sitzung
     erneut ein. Der Realrun liest beide Prozesse in einer Kette mit
     `audit verify --anchor` (12 Zeilen, gültig) — R68 bleibt gewahrt, weil
     weiterhin ein Schreiber je Pfad-Ziel läuft (die Prozesse liefen
     zeitlich gestaffelt; zwei gleichzeitige Prozesse auf denselben Pfaden
     verlangt die README, RIS22).
  5. **Lesefrist des Ausführers**: der Kindaufruf endet kurz über
     `TGH_TOOL_TIMEOUT_S` (`read_timeout_seconds`), damit der Proxy nach dem
     Zeitlimit den hängenden Nachlass nicht hält (R66/RIS20); das Zeitlimit
     und die Antwort an den Client bleiben beim Kern (T77).
  6. **Drahtform des erlaubten Ergebnisses**: das Kindergebnis des MCP-Servers
     läuft als sein `CallToolResult` unverändert durch; ohne MCP-Ergebnis
     (Fälschung, Zeichenkette) wird kanonisches JSON als Textblock gesetzt.
     Ein isError des Kindes ist ein Werkzeugfehler mit deutschem Text (R52).
- **Verdrahtungsnachweis**: der Proxy läuft im Produktionspfad über
  `src/toolgatehouse/cli.py:362` (`from . import proxy as _proxy_mod` im
  `_proxy`-Handler, gerufen per `toolgatehouse proxy`, bewiesen in der echten
  Ausführung); kein Stub, kein TODO, kein NotImplementedError im Quellbestand.
- `preflight` steht aus (ST5); README.md und LICENSE.md folgen mit den
  Betriebshinweisen der nächsten Stufe; `approval` startet weiterhin ohne
  Ankerziel (ST2, T50-Abgrenzung im Realrun nur am Proxy geprüft).

## 7. Source State

- HEAD zum Zeitpunkt der finalen Läufe: `3448087` (Branch `main`, Repo
  `~/projects/ToolGateHouse`); der jetzige EVIDENCE-Commit fügt nur
  EVIDENCE-Dateien hinzu (kein Quellcode).
- Commits dieser Stufe: `bc1a62e` (ROT), `4a2135c` (GREEN), `57c311c`
  (REFACTOR), `3448087` (Gauntlet-Skripte und Prüfstandshygiene).
- Werkzeuge: uv 0.12.5, pytest 9.2.0, pytest-asyncio 1.5.0, pytest-cov 7.1.0,
  mypy 2.5.0, ruff 0.17.8, hypothesis 6.179.0, PyYAML 6.0.5, httpx 0.29.0,
  mcp 2.4.1 (mit httpx2), fastapi 0.170.3, uvicorn 0.58.0, pydantic 2.14.4,
  Python 3.14.7 (Linux Mint).
- Reproduktion aller Schichten: `uv run pytest`,
  `uv run mypy src`, `uv run ruff check .`,
  `uv run pytest --cov=toolgatehouse --cov-branch`,
  `uv run python scripts/mutants_st4.py`,
  `uv run python scripts/verify_st4_realrun.py`.
- Logs: `EVIDENCE/GAUNTLET-ST4.log` (Hauptlauf),
  `EVIDENCE/GAUNTLET-ST4-WEITER.log` (Wiederholung), `EVIDENCE/MYPY-ST4.log`,
  `EVIDENCE/RUFF-ST4.log`, `EVIDENCE/COVERAGE-ST4.log`,
  `EVIDENCE/MUTANTS-ST4.log`, `EVIDENCE/REALRUN-ST4.log`, `EVIDENCE/RED-ST4.log`
  (ROT-Nachweis).

## 8. Bekannte Grenzen (Tier 3: ein Prozessform des Gateways mit MCP-Kette)

- **RIS22**: zwei gleichzeitige Proxyprozesse auf denselben Pfad-Zielen sind
  verboten (R68); die Wächter sind pro Prozess (flock je Protokolldatei,
  Prozessweite Staffelung in `audit.py`). Der Verifizierer läuft seine Prozesse
  gestaffelt; ein Betriebsvertrag (README mit den nächsten Stufen) bleibt nötig.
- **RIS20**: eine Wirkung des Werkzeugs kann nach dem Zeitlimit noch eintreten;
  `tool_result` hält die Beobachtung des Gateways fest (im Realrun: die
  Anruferdatei trägt den langsam-Aufruf, obwohl die Antwort `tool_error` war).
- **RIS8**: das Sitzungstoken steht im Prozessumfeld (`TGH_SESSION_TOKEN`,
  stdio) bzw. im Bearer-Kopf (HTTP); die Ablage speichert nur den sha256 und
  der Betreiber widerruft mit `session revoke` (R67). Loopback oder TLS bleibt
  Betriebsvorschrift (R61; die HTTP-Prüfzweige laufen auf 127.0.0.1).
- **RIS18**: der laufende Proxy arbeitet mit der Bestätigung weiter; der
  Manifestvergleich greift nur beim Start (R64) — der Neustart ist der
  Betriebsweg (README mit den nächsten Stufen).
- **RIS4**: `approval_unreachable` statt Durchlass bleibt die bewusste Antwort,
  solange der Freigabedienst abwesend ist; die ST4-Prüfzweige benutzen keine
  Freigabepflicht, die Kette läuft über denselben Kern (R63).
- Die Erkennung trägt kein Zeitlimit (ST3-Grenze, unverändert); der Proxy
  vergleicht am Start gegen dieselben Server.
- Ein hängender Werkzeugserver hält den Ausführerthread nach der Antwort an den
  Client noch bis zur Lesefrist (K24 + 1 s) — sichtbar im Protokoll der Laufzeit,
  für den Client ohne Wirkung (T77).

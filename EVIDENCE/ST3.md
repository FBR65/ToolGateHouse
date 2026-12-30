# EVIDENCE REPORT — ST3 (Erkennung, Entwurf, Bestätigung, Status)

spec approval: not obtained (autonomous run)

Spec: `SPEC.md` Revision 21, eingefroren am 2026-12-29; Stufe ST3 nach §15 mit den
Beweisen T1 bis T5, T7, T8, T62, T67 und dem Spike SP1. Relevante Regelstellen:
R1 bis R15 (Wortlaut), R43 bis R49 (nur Leseverhältnis: keine Änderung am
Protokoll), R58 bis R62, §8 (discover.py mit mcp und httpx), §9 (K3, K4, K2),
§11 (DM1, DM2, DM7), §20 (Betrieb: discover, policy confirm, policy status),
§12 (RIS1, RIS2, RIS10).

- Quelle (HEAD zum Zeitpunkt aller finalen Läufe): `e342f06` (Branch `main`,
  Arbeitsbaum sauber vor dem EVIDENCE-Commit).
- Python 3.14.7, uv 0.12.5 (alle Befehle über `uv run`, nie bare pip/pytest).
- Baseline neu gezählt im Checkout vor dem ROT-Lauf: **236 gesammelte Tests**
  (`uv run pytest --collect-only -q` → 236), Endstand ST2.

## 0. Spike SP1 (zuerst, vor dem ROT-Lauf)

Frage (§14): Liefert das MCP-SDK `tools/list` mit Schema und Anmerkungen über
stdio und Streamable HTTP in der gepinnten Fassung?

- Version: **mcp 2.4.1** (gepinnt in `uv.lock`, importiert über
  `importlib.metadata`).
- Kommando: `uv run python scripts/sp1_mcp_probe.py` (persistiert, Exit 0;
  Log: `EVIDENCE/SPIKE-ST3.log`, 12 PASS-Zeilen).
- Befund:
  - **stdio**: `mcp.client.stdio.stdio_client(StdioServerParameters(command, args))`
    liefert das Doppeltupel `(read, write)`; `mcp.client.session.ClientSession(read, write)`
    → `initialize()` → `list_tools()` liefert `ListToolsResult.tools`.
  - **Streamable HTTP**: in 2.x heißt der Weg
    `mcp.client.streamable_http.streamable_http_client(url)`; der Camelname
    `streamablehttp_client` aus der 1.x-Dokumentation **entfällt**, und der
    Kontext liefert `TransportStreams` (Doppeltupel), **nicht** das alte
    Drillingstupel `(read, write, get_session_id)`. Protokollversion am Test:
    `2025-11-25`.
  - **Feldnamen am Objekt**: `name`, `description`, `input_schema`,
    `annotations` (snake_case); am Draht trägt das Feld den Alias
    `inputSchema` (Kamelname). `ToolAnnotations` trägt `title` und die vier
    Hinweisfelder (`read_only_hint` u. a.).
  - Kleiner Testserver: `mcp.server.mcpserver.MCPServer` (FastMCP heißt in 2.x
    `MCPServer`), `@server.tool(annotations=...)` mit `ToolAnnotations`,
    `run(transport="stdio")` bzw. `streamable_http_app()`.
- Konsequenz für R63/§8: `discover.py` nutzt das SDK für beide Transporte;
  httpx kommt in den Pfad über den SDK-HTTP-Transport (das SDK zieht httpx
  selbst), ein eigener JSON-RPC-Client wäre ALT6 — kein neues Abhängigkeitspaket
  nötig. Formeln und Dateischreiben bleiben in eigenem Code (R63: nur
  audit/approval_client/discover dürfen Netz nutzen; `core.py` bleibt
  Standardbibliothek).

## 1. Ablauf: RED vor GREEN belegt

- **Commit `ac361a2`** ("ST3 RED: Modulstub discover und CLI-Zweig"): stub
  `src/toolgatehouse/discover.py` mit `NotImplementedError` in allen
  Verhaltensfunktionen, CLI-Zweig `discover` als Stub; 55 Tests nach den
  T-Nummern. ROT-Lauf: **55 failed, 0 passed, 0 Import- und Sammelfehler**
  (`EVIDENCE/RED-ST3.log`); die Fehler sind Verhaltensfehler am Stub
  (NotImplementedError am discover-Lauf bzw. am CLI-Zweig).
- **Commit `1e1bc90`** (GREEN): `discover.py` und CLI `discover` implementiert;
  die Tests blieben als Menge unangetroffen (nur Prüfstände: Pfadhelfer
  `paths_of`, Umgebungslieferung über `monkeypatch` korrigiert — keine
  Abmilderung einer Behauptung); voller Suite-Lauf 291 passed.
- **Befunde während GREEN** (siehe §5): die `__`-Prüfung lag unerreichbar
  hinter dem Muster (Reorder), der Bestätigungsweg meldete einen Eintrag ohne
  `name` als „Werkzeug nicht gefunden" statt dem fehlenden Pflichtwert
  (Fix in `policy._tool_entry`), und der Lauf schrieb das Manifest vor dem
  Entwurfsdiff (Reorder: erst vorbereiten, dann schreiben).
- **Commit `4b598c3`** (Mutationserkenntnis aus dem Läufer): der weggelassene
  `__`-Check blieb über den Filtertext unentdeckt — T7 verlangt die
  unterscheidbare Meldung „enthält __".
- Reihenfolge festgehalten: **strikt RED vor GREEN**; kein Test wurde im
  selben Schritt wie seine Implementierung geändert.
- Vorgefundene Verhaltensweisen (Bestätigung, Status, Gateway-Stale, R9-Prüfungen
  entstanden schon in ST1 als Grundlage): die neuen T4-, T5-, T8-, T62-Tests
  scheiterten im ROT-Lauf am Stub (der Erkennungslauf steckt im Aufbau), und
  die Bindung an das vorgefundene Verhalten ist zusätzlich per Mutanten bewiesen:
  Wegwerf-Mutant `is_redacted_name`-Prüfung deaktiviert →
  `test_t8_...[token-feld...]` fällt (`1 failed`), Restore per `git checkout`,
  `git diff` leer, Test wieder grün; Läufer-Mutant 5 dreht die Stale-Prüfung im
  Kern → T5 fällt (5/5, siehe §4).

## 2. Spec-Punkt → Test (ST3-Nachweise)

| Spec | Verhalten | Test | Status |
|---|---|---|---|
| T1 (R2) | gleiche Definition → gleicher `definition_sha256` (auch über zweiten Lauf); geänderte Beschreibung (und jede Feldänderung server/name/description/schema/annotations) → anderer Hash; Formel gegen die unabhängige Referenz aus `support.py` | `tests/test_t1_definition_hash.py` (8), Eigenschaften `tests/test_properties_discover.py` | PASS (8 + 3 Eigenschaften) |
| T2 (R3, R10) | Lauf schreibt Manifest (id, fetched_at, Werkzeugfelder) und Entwurf; zweiter Lauf lässt die bestätigte Policy bytegleich und schreibt keinen Entwurf; ein neues Werkzeug auf bestehenden Policies erscheint allein im Entwurf; Werkzeugreihenfolge diff-stabil | `tests/test_t2_t3_discovery_run.py` | PASS (6) |
| T3 (R4) | Entwurf genau: name, Scope-Vorschlag `server:name`, tags [], approval false, cost 0, rules {}, drei leere confirmed_*; keine Kopie der Schemaprüfungen (properties/Regelarten fehlen im Text) | `tests/test_t2_t3_discovery_run.py::test_t3_draft_carries_exact_values_and_no_schema_copy` | PASS |
| T4 (R9, R10) | `policy confirm` (echter CLI-Weg) setzt Hash, Betriebssystembenutzer, Zeitpunkt; Hash stimmt zur unabhängigen R8-Referenz (Kosten als Zahl); `policy status` meldet `bestaetigt` | `tests/test_t4_confirm_status_cli.py` | PASS (3) |
| T5 (R8, R10, R13) | nach Änderung einer Regel an der bestätigten Datei meldet status `veraltet`; echter Gateway-Aufruf endet `policy_stale`; unverändert bleibt `bestaetigt`/`allowed` | `tests/test_t5_t62_stale.py` | PASS (3) |
| T62 (R10, R13) | geänderte Definition im Manifest — erzeugt durch einen echten zweiten Erkennungslauf — macht status `veraltet` und den Aufruf `policy_stale`; die bestätigte Policy bleibt unberührt | `tests/test_t5_t62_stale.py::test_t62_changed_definition_reports_veraltet_and_gateway_stale` | PASS |
| T7 (R1, R58) | Kennungen mit `..`, `__` (mit Meldung „enthält __"), Grossbuchstaben, 33 Zeichen, leer, ohne Zeichenkette und doppelt genannte ID werden verwiesen; der CLI-Weg endet mit Exitcode 2 und deutscher Meldung; gültige Kennungen (auch mit Bindestrichen) laufen | `tests/test_t7_server_ids.py` | PASS (13) |
| T8 (R9, R7, R11) | 15 Verweigerwege über die echte CLI: Pflichtwerte (name, scope, tags, cost, rules), Regel auf fremdem Feld, Regel auf Feldnamen mit `token` (im Schema, Meldung „redigiert"), unbekannter `kind`, falscher Wertetyp, Tag ausserhalb der Aufzählung, approval als Text, cost negativ, unbekannter Modus, write mit cost 0, fehlender Manifest-Eintrag — je mit Exitcode 2, deutschem Grund und leerer Ausgabe; gültige Regel auf Schemafeld wird bestätigt | `tests/test_t8_confirm_refusals_cli.py` | PASS (16) |
| T67 (R5) | die Fälschung wird nur für Server aus TGH_SERVERS_FILE gezeugt (ein zusätzlich erreichbarer, nicht genannter Server bleibt unerreicht); keine Protokollzeile, kein Anker nötig | `tests/test_t67_only_listed_servers.py` | PASS (3) |
| SP1 (R1, R2, R4, R50, RIS10) | siehe §0 — beide Transporte liefern die vier Felder; Fassung 2.4.1 mit 2.x-Namen | `scripts/sp1_mcp_probe.py` (Log `EVIDENCE/SPIKE-ST3.log`) | 12/12 PASS |

Validierende Zusicherungen aus dem Umfang von R1 bis R4 (Strukturfehler der
Serverliste, unbekannter Transport, fehlendes Kommando/URL, Drahtform der
Feldnamen, Modus der bestehenden Policy, kaputte Policy-Datei bricht den Lauf,
ohne Schreiben): `tests/test_discover_validation.py` (19) und
`tests/test_properties_discover.py` (3 Eigenschaften mit hypothesis). Keine
davon ersetzt einen ST3-Nachweis; sie tragen die Änderungsabdeckung von
`discover.py`.

## 3. Gauntlet-Schichten (finaler Lauf nach der letzten Codeänderung, HEAD `e342f06`)

| Schicht | Befehl | Ergebnis |
|---|---|---|
| Volle Suite | `uv run pytest` | **310 passed, 0 failed** in 26.22 s (Log: `EVIDENCE/GAUNTLET-ST3.log`); keine Warnung |
| Suite-Gesundheit | `uv run pytest` (Wiederholung) | **310 passed** in 25.94 s (`EVIDENCE/GAUNTLET-ST3-WEITER.log`); pytest-randomly ist nicht im eingefrorenen Setupplan (§19), Ersatzprüfung über zwei volle Läufe mit identischem Ergebnis; deterministisch. Hinweis: mit `--cov` erscheinen 199 ResourceWarnings (vorgefundene Latenz, siehe unten); der Warnungsmaßstab der Aufgabe ist der reine `uv run pytest`-Lauf — keine Warnung — wie in ST1/ST2 |
| Statische Typen | `uv run mypy src` | **Success: no issues found in 10 source files** (strict, mypy 2.5.0) |
| Lint | `uv run ruff check .` | **All checks passed!** (0 Warnungen; `scripts/` und `tests/` eingeschlossen) |
| Coverage (Branch) | `uv run pytest --cov=toolgatehouse --cov-branch --cov-report=term-missing` | **91 % Zeilen (1827/2007 laut Tabelle, Gesamtangabe des Berichts 90 %), Branches: 676 insgesamt, 72 teilweise gedeckte (BrPart)** (`EVIDENCE/COVERAGE-ST3.log`); Änderungsdateien: `discover.py` 91 % Zeilen (die 22 nicht gedeckten Zeilen sind nur der echte MCP-Transport), **0 teilweise gedeckte Branches**; `policy.py` 85 %, `cli.py` 67 % (Unterprozessteile) |
| Mutation (manuell) | `uv run python scripts/mutants_st3.py` | **5/5 KILLED**, Killer genannt; Restore je Mutant `finally` + `git diff`-Prüfung, kein Leer-Selektor (Exit 5) (`EVIDENCE/MUTANTS-ST3.log`, Skript: `scripts/mutants_st3.py`); zusätzlich Wegwerf-Mutant auf der R9-Redaktionsprüfung (Killer: T8 token-feld) |
| Eigenschaftstests | `tests/test_properties_discover.py` | 3 passed (hypothesis): Formel ↔ unabhängige Referenz, Schlüsselreihenfolge-Unabhängigkeit, Empfindlichkeit gegen Feldänderungen |
| Echte Ausführung | `uv run python scripts/verify_st3_realrun.py` | **23/23 PASS** (`EVIDENCE/REALRUN-ST3.log`, Skript: `scripts/verify_st3_realrun.py`): `toolgatehouse discover` als echter Unterprozess gegen einen echten MCP-Server (mcp 2.4.1, FastMCP-Nachfolger MCPServer) **gleichzeitig über stdio und Streamable HTTP auf 127.0.0.1**; Manifest mit fetch-Zeit und Formelstichprobe; Entwürfe mit exakten R4-Feldern; Entwurf übernommen, `policy confirm` und `policy status` als echte Unterprozesse (`bestaetigt`); zweiter Lauf lässt die bestätigte Policy unverändert; **dritter Lauf gegen den geänderten Server** (geänderte Beschreibung im echten Servercode) → status meldet `veraltet`, bestätigte Policy bleibt unberührt; kein Protokoll, kein Anker nötig |
| Supply chain | `uv sync`-Stand unverändert zu ST2 (Laufzeit: fastapi, uvicorn, httpx, mcp, pyyaml, pydantic) | **keine neue Abhängigkeit**; kein neuer Netz- oder Prozesszugewinn über die SPEC hinaus: `discover.py` ruft nur Server aus TGH_SERVERS_FILE auf (R5, T67), CLI-Läufe sind Unterprozesse des Betreibers |
| mutmut (toolbasiert) | nicht gelaufen | wie ST1/ST2: die Aufgabe verlangt manuelle Mutanten (3–5); `scripts/mutants_st3.py` erfüllt die Schicht mit persistiertem Läufer |
| pip-audit | nicht gelaufen | wie ST1/ST2 nicht im Setupplan (§19 nennt pytest, pytest-asyncio, pytest-cov, mypy, ruff, hypothesis, mutmut); keine Abhängigkeitsänderung, Audit entfällt |

### Mutanten (handgeschrieben, je einmal, Killer plus ST3-Testdateien nach jedem)

| # | Datei | Änderung | Killer |
|---|---|---|---|
| 1 | discover.py | Formel lässt kanonische Schlüsselsortierung fallen (`json.dumps` statt `canonical_json`) (R2) | `test_property_definition_hash_is_key_order_invariant` |
| 2 | discover.py | Scope-Vorschlag trägt nur den Werkzeugnamen (R4) | `test_t3_draft_carries_exact_values_and_no_schema_copy` |
| 3 | discover.py | Entwurf schreibt alle Werkzeuge statt nur der fehlenden (R3) | `test_t2_new_tool_on_existing_policy_appears_in_draft` |
| 4 | discover.py | `__`-Prüfung der Kennung fällt weg (R1, T7) | `test_t7_invalid_server_id_rejected[srv__1]` — Mutant überlebte zuerst: die Probe prüfte `"__" in message`, und der Filtertext „nie __" trägt denselben Zeichenlauftext; T7 im selben Schritt auf die unterscheidbare Meldung „enthält __" geschärft (Commit 4b598c3), Lauf wiederholt: KILL |
| 5 | core.py | Stale-Prüfung der Bestätigung umgekehrt (`!=` → `==`) (R8, T5, T62) | `test_t5_rule_change_reports_veraltet_and_gateway_stale` |

Der Wegwerf-Mutant (Redaktionsprüfung in `policy._validate_for_confirm` abgeklemmt)
wurde vor dem Läufer einzeln gegen `test_t8_...[token-feld-...]` gefahren: 1 failed,
Restore geprüft (`git diff` leer), danach wieder grün.

### Nicht gedeckte Zeilen der geänderten Dateien — mit Grund

- `discover.py 231–254, 261, 264, 267, 272, 276`: der echte MCP-Transport
  (asyncio-Brücke stdio/streamable_http und die Sitzungsobjekte). pytest kann
  ihn nicht gegen eine Fälschung belasten; der Nachweis läuft in der
  echten Ausführung (REALRUN-ST3.log: drei echte CLI-Läufe gegen echte Server
  über beide Transporte, je Unterprozess); Unterprozesse zählt coverage.py
  nicht — dieselbe Konvention wie ST1/ST2 (cli.py).
- `cli.py 46–51, 179–194, 261–342` (unverändert zu ST1/ST2-Unterprozesszweige),
  `222` (Entwurfs-Zweig: die Meldung „kein Entwurf" über die CLI):
  Unterprozess-Code aus ST1/ST2 (token add, approval drop/serve, session
  revoke, audit verify --anchor) bzw. die in-process-Ausgabe ohne Entwurf;
  Verifikation über echte Unterprozesse und die reale Ausführung.
- `policy.py 85–216 (Restverweigerzweige), 404–460 (einzelne)`: wie im
  ST1-Bericht benannt (Bestätigungs-/Status-Sonderpfade, defensiv); die
  Kernverweigerungen von R9 sind durch T8 über die echte CLI belastet.
- `core.py, store.py, audit.py, approval.py, config.py`: unverändert zu den
  ST1/ST2-Befunden (SQLite-Fehlerpfade, Ankerdiagnosen, Umgebungslesung).

## 4. Übersprungene Schichten

| Schicht | Grund |
|---|---|
| mutmut (toolbasiert) | siehe Tabelle; 5 handgeschriebene Mutanten mit Läufer und Git-Restore |
| pytest-randomly | nicht im eingefrorenen Setupplan (§19); Ersatzprüfung: zwei volle Läufe, identisches Ergebnis 310/310 |
| Benchmark/Last (p99) | kein Zeitbudget in der SPEC für die Erkennung; die Erkennung hat kein eigenes Zeitlimit (kein K-Schlüssel); Zeitgrenztests gelten für Werkzeugaufruf (T54, ST1) bzw. Freigabedienst (T55, ST2) |
| pip-audit | nicht im Setupplan; keine neue Abhängigkeit in ST3 (SP1 wurde mit dem gepinnten Bestand gefahren) |
| SP3 (Regelgrammatik am echten Werkzeug) | gehört ST5 (§15); die Regelhelfer selbst wurden in ST1 belastet |

## 5. Fehler während des Bauprozesses — Wirkung — Behebung

| Fehler | Wirkung | Behebung |
|---|---|---|
| ROT-Lauf 1 (Prüfstand): `str` statt `Path` in der Helferdatei | 55 Tests fallen am Prüfstand, nicht am Verhalten | Helfer konvertiert Pfade; sauberer ROT-Lauf mit Verhaltensfehlern gesichert (EVIDENCE/RED-ST3.log) |
| `DiscoveryError(ToolGateError)` ohne eigene Signatur | 11 T7-Fälle brechen mit TypeError statt deutscher Meldung | Eigene `__init__` mit Code `config` (R58); T7 läuft grün |
| `AbstractContextManager` aus collections.abc importiert | Sammelfehler nach GREEN (8 Dateien) | Import aus contextlib; Suite wieder grün |
| die `__`-Prüfung lag hinter dem Regex-Muster (`_` ist schon im Muster unerlaubt) | T7s `srv__1`-Fall trat in die Muster-Zeile; die Prüfungszeile war unerreichbar (100 %-Zweig-Ziel verfehlt) | Prüfung vor das Muster gestellt, Meldung nennt den Befund selbst; T7 unterscheidet „unzulässig" und „enthält __" |
| `policy confirm` meldete fehlendes `name` als „Werkzeug nicht gefunden" | T8-Pflichtfall nannte den falschen Grund | `policy._tool_entry` liefert einen Eintrag ohne `name` als Kandidaten für die Diagnose; Verweigerung bleibt fail-closed; Test bleibt in derselben Fassung (keine Abmilderung) |
| der Lauf schrieb das Manifest vor dem Entwurfsdiff; kaputte Policy-Datei ließ ein halbes Schreiben | R1 („ein Fehler beendet den Lauf") verletzt | Reorder: alle Entwürfe werden zuerst vorbereitet (liest die Policy-Dateien), erst danach schreibt der Lauf Manifest und Entwürfe; Test `test_unreadable_policy_file_stops_the_run` sichert kein Schreiben vor dem Fehler |
| Wegwerf-Prüfung für T7 trug den Filtertext mit demselben Zeichenlauftext („nie __") | Mutant 4 überlebte im Läufer | Probe auf die unterscheidbare Meldung „enthält __" geschärft (Commit 4b598c3); Läufer wiederholt: 5/5 KILL |
| ruff/mypy-Befunde nach GREEN (Importreihenfolge, SIM117 nested async with, `__exit__`-Rückgabetyp, exec im Prüfskript) | Lint-/Typschicht rot | Import-Sortierung, kombiniertes `async with`, `__exit__ -> None`, Verifizierer lädt das Servermodul über importlib (kein exec) |
| 3 ResourceWarnings zusätzlich in der Coverage-Ausführung (unclosed sqlite in eigenen Ablagen) | Warnzählung stieg 199 → 202 | eigene Ablagen im T5-Prüfstand mit `finally: store.close()`; zurück auf 199 — die restlichen 199 sind die vorgefundene latentte Menge der ST1-Zeiten (COVERAGE-ST2.log zeigt bereits „236 passed, 199 warnings") |

## 6. Offene Punkte und Entscheidungslagen

- **Offene SPEC-Befunde (§24) bleiben unberührt**: Nit 3, 5 bis 7 (Zeitaufteilung
  und Störpfade der Kette, Preflight in ST5); Nit 4 (Preflight ohne Token-Regel)
  bleibt ST5. Keine Änderung an SPEC.md vorgenommen.
- **Entscheidungen aus dem Wortlaut, die ein Gutachter nachlesbar hält**:
  1. Serverlistenformat: Wurzel-Zuordnung mit Schlüssel `servers` (Liste) über
     K4/DM7; ein oberes Array wäre zweideutig gegen die Feldnamen. Tests und
     echte Ausführung nutzen die Fassung; ST4 (Proxy) muss dieselbe Fassung
     lesen.
  2. Entwurf wird je Lauf mit berechneter Menge neu geschrieben (die Maschine
     schreibt den Entwurf, der Betreiber übernimmt nach §20 in die Policy-Datei);
     fehlen keine Werkzeuge, bleibt auch ein vorhandener Entwurf unberührt
     (R3-Wortlaut: „vorhandene Dateien bleiben sonst unberührt").
  3. Entwurfszeile trägt `mode` der bestehenden Policy (wenn lesbar und zulässig),
     sonst `enforce` (R4 nennt nur die Werkzeugzeilen; die Wurzel braucht im
     YAML eine Form, die in die übernommene Policy-Datei passt).
  4. `annotations` steht im Manifest immer (leer als `{}`), damit R2s
     Formel-Objekte wohlgeformt sind („falls geliefert" — fehlend = leeres Objekt).
  5. Die kanonische Formel normalisiert `cost` zu einer Zahl (float) im Objekt
     der R8-Formel; die unabhängige Referenzprobe im Test liest aus der Datei
     und gleicht mit derselben Normalisierung — die Repräsentationswahl ist im
     Test festgenagelt.
- Die Erkennungskette trägt kein eigenes Zeitlimit (kein K-Schlüssel in §9):
  ein hängender Werkzeugserver hält `discover` an. RIS2/RIS10 decken den Weg
  (nur Betreiberserver, SDK gepinnt); ein Zeitlimit wäre eine SPEC-Änderung.
- `preflight`, `proxy` stehen aus (ST4/ST5); README.md und LICENSE.md folgen
  mit den Betriebshinweisen der nächsten Stufen.
- **Verdrahtungsnachweis**: `discover` läuft im Produktionspfad über
  `src/toolgatehouse/cli.py:210` (`from . import discover as _discover_mod`
  im `_discover`-Handler, gerufen per `toolgatehouse discover`, bewiesen in
  der echten Ausführung); kein Stub, kein TODO, kein NotImplementedError im
  Quellbestand.

## 7. Source State

- HEAD zum Zeitpunkt der finalen Läufe: `e342f06` (Branch `main`, Repo
  `~/projects/ToolGateHouse`); der jetzige EVIDENCE-Commit fügt nur
  EVIDENCE-Dateien hinzu (kein Quellcode).
- Commits dieser Stufe: `ac361a2` (RED + SP1-Probe), `1e1bc90` (GREEN),
  `1aebf96` (REFACTOR + Abdeckung), `4b598c3` (Mutantenerkenntnis T7),
  `e342f06` (Gauntlet-Skripte).
- Werkzeuge: uv 0.12.5, pytest 9.2.0, pytest-asyncio 1.5.0, pytest-cov 7.1.0,
  mypy 2.5.0, ruff 0.17.8, hypothesis 6.179.0, PyYAML 6.0.5, httpx 0.29.0,
  mcp 2.4.1, fastapi 0.170.3, uvicorn 0.58.0, pydantic 2.14.4,
  Python 3.14.7 (Linux Mint).
- Reproduktion aller Schichten: `uv run pytest`,
  `uv run mypy src`, `uv run ruff check .`,
  `uv run pytest --cov=toolgatehouse --cov-branch`,
  `uv run python scripts/mutants_st3.py`,
  `uv run python scripts/sp1_mcp_probe.py`,
  `uv run python scripts/verify_st3_realrun.py`.
- Logs: `EVIDENCE/GAUNTLET-ST3.log` (Hauptlauf),
  `EVIDENCE/GAUNTLET-ST3-WEITER.log` (Wiederholung), `EVIDENCE/MYPY-ST3.log`,
  `EVIDENCE/RUFF-ST3.log`, `EVIDENCE/COVERAGE-ST3.log`,
  `EVIDENCE/MUTANTS-ST3.log`, `EVIDENCE/SPIKE-ST3.log`,
  `EVIDENCE/REALRUN-ST3.log`, `EVIDENCE/RED-ST3.log` (ROT-Nachweis).

## 8. Bekannte Grenzen (Tier 3: Erkennung startet fremden Code, Bestätigung bindet Regeln)

- **RIS2**: die Erkennung startet das Kommando jedes genannten Servers (fremder
  Code auf dem Gateway-Rechner). Schranke ist nur die Serverliste (R5, T67);
  Betrieb unter eigenem Benutzer und Container bleiben Betriebsvorschrift
  (README mit den nächsten Stufen).
- **RIS1/Fremdinhalt**: die Definition im Manifest ist Werkzeuganbieter-Inhalt;
  wirksam wird sie erst durch die Bestätigung an den Hash (R8, T5, T62). Der
  Meldungsweg „Definition lesen → Entwurf prüfen → bestätigen" ist im Betrieb
  ein manueller Schritt (§20), den die Software nicht erzwingen kann.
- Die Erkennung trägt keine Zeitlimit (siehe §6); ein hängender Server hält
  den Betreiberlauf an — sichtbar, nicht still, aber ohne Rückmeldeliste.
- Der Fingerabdruck der Freigabeliste und die SQLite-Beschränkungen sind
  ST2-Grenzen und unverändert.
- Ein zweiter `discover`-Prozess auf denselben Pfad-Zielen gleichzeitig ist
  nicht ausgeschlossen; das Protokoll ist davon unberührt (kein Protokollschreiber),
  ein Rennen im Dateischreiben bleibt theoretisch (Betriebsregel: sequenziell
  benutzen, wie in der README mit den Betriebshinweisen anzuführen).

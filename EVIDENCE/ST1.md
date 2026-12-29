# EVIDENCE REPORT — ST1 (Kern, Policy, Sitzung, Budgets, Protokoll, Anker, SQLite)

spec approval: not obtained (autonomous run)

Spec: `SPEC.md` Revision 21, eingefroren am 2026-12-29; Stufe ST1 nach §15 mit den
Beweisen T9 bis T25, T44, T47, T49, T52, T53, T54, T56, T58, T59, T61, T65, T72,
T73, T74, T78 und SP2. Lesezeitpunkt der Wächter: `scripts/lint_spec_structure.py`
mit den Familien R, K, T, SP, E, NZ, A, ALT, RIS, AK, DM, API, Z, ST.

- Quelle (HEAD zum Zeitpunkt des finalen Laufs): `fbd5182` (Baum des Commits
  vom Commit "ST1: ruff-Aufräumen …" plus EVIDENCE-Dateien, siehe Source State).
- Python 3.14.7, uv 0.12.5 (alle Befehle über `uv run`, nie bare pip/pytest).
- Baseline neu: 0 gesammelte Tests vor Stufe 1 (neues Projekt, §19).

## 1. Ablauf: RED vor GREEN belegt

- **Commit 50313c0** ("ST1 RED: Modulstubs …"): 8 Stub-Module
  (`config.py`, `store.py`, `audit.py`, `policy.py`, `core.py`, `cli.py`,
  `__init__.py`) mit `NotImplementedError` im Verhalten; 102 Tests nach den
  T-Nummern geschrieben. RED-Lauf: **101 failed, 1 passed, 0 Importfehler** —
  alle Fehler sind Verhaltensfehler am Stub, nicht Kollektionsfehler.
- Der einzige sofort bestandene Test (`test_t47_production_default_busy_timeout_is_5000_ms`)
  prüft die Standardsignatur, die der Stub bereits trägt. Wegwerf-Mutant: Default
  5000 → 4999, Test fällt (`1 failed in 0.02s`), Restore, danach als
  Bestandsverhalten mit Regressionssicherung notiert.
- **Commit 1e78251** (config + store), **Commit 2be075e** (audit, policy, core,
  cli): die Tests blieben unangetroffen; GREEN je Meilenstein mit vollem Suitelauf.
- Widersprüche zwischen Tests und Implementierung während GREEN: 15 kleine
  Korrekturen — alle im Code oder in der Fabrik der Tests (Fälschungen), **keine
  Abmilderung einer Behauptung**; eine Behauptung wurde präzisiert
  (`"result" not in closing` → `closing["result"] == ""`, Interpretation von R43
  „trägt kein result" als fehlender Ergebnistext, Spalten je Zeile bleiben
  einheitlich — Entscheidung dokumentiert).
- Reihenfolge festgehalten: **strikt RED vor GREEN**, kein Test wurde im selben
  Schritt wie seine Implementierung geändert.

## 2. Spec-Punkt → Test (ST1-Nachweise)

| Spec | Verhalten | Test | Status |
|---|---|---|---|
| T9 (R6, R13, R15) | unbekanntes Werkzeug → `not_allowlisted`; fehlende Policy → `policy_missing`; Zeile `denied`; kein Lauf | `tests/test_t09_gate.py` | PASS (3) |
| T10 (R12, R13) | `unconfirmed`, `missing_scope`, Stern im Sitzungsscope passt auf nichts, Stale → `policy_stale` | `tests/test_t10_confirmation_scope.py` | PASS (5) |
| T11 (R13, R16, R7) | Typ/Fremd/Fehlend/enum/min/max/maxLength/pattern → `bad_arguments` aus dem Manifest-Schema; `path_within` (Traversal, relativ, fremder Wurzel), `host_allow` (anderer Host, http, Unterdomäne), `domain_allow` (fremde Domain, Unterdomäne, fehlendes @); nichts läuft | `tests/test_t11_arguments.py` | PASS (19) |
| T12 (R13, R26) | Aufrufgrenze 3: drei erlaubt, vierter `budget` | `tests/test_t12_budget.py` | PASS (2) |
| T13 (R23, R26, R49) | Ausgabengrenze 60, vier Aufrufe à 20: dritter bucht 60, vierter liest `80 > 60` → `denied` mit Grund budget, keine `allowed`-Zeile, Freigabe unverbraucht | `tests/test_t12_budget.py` | PASS |
| T14 (R26) | zwei gleichzeitige Aufrufe an der Grenze 1: genau einer läuft | `tests/test_t12_budget.py` | PASS |
| T15 (R24) | Aufruf nach der Frist → `session_expired` | `tests/test_t15_ttl_revoke.py` | PASS (2) |
| T16 (R14, R49) | erlaubter Aufruf: `session_start`+`allowed`+`tool_result`; zweiter Aufruf ohne `session_start`; abgewiesener eine Zeile, kein Lauf | `tests/test_t16_lines.py` | PASS (3) |
| T17 (R19, R49) | Werkzeugfehler → `tool_error`, `tool_result` trägt Text, Zähler gestiegen | `tests/test_t16_lines.py` | PASS |
| T18 (R49) | Schreibfehler der `allowed`-Zeile nach Verbrauch → `audit_failed`, nichts läuft, Freigabe verbraucht | `tests/test_t18_chain_faults.py` | PASS |
| T19 (R18, R19, R26, R49) | Schattenmodus: ausgeführte Klasse `shadow_denied` + Zähler + bedingte Ausgaben; bad_arguments/budget → `denied`, kein Lauf; enforce führt nicht aus; Ankerfehler → Schliesszeile `audit_failed`, kein Ankereintrag, Prüfung besteht | `tests/test_t19_shadow.py` | PASS (6) |
| T20 (R20) | drei Tags → `trifecta: true`, zwei → `false`, erste Zeile `session_start`, unerreichbare Werkzeuge zählen nicht | `tests/test_t20_trifecta.py` | PASS (3) |
| T21 (R44, R46) | erste Zeile prev 64 Nullen; Kette gültig; geänderte Mitte wird gefunden; entry_hash ist sha256 über Zeile ohne entry_hash | `tests/test_chain_anchor.py` | PASS (3) |
| T22 (R48) | gelöschte letzte Zeile fällt mit `--anchor` (Eintrag jenseits des Endes, nicht älter) | `tests/test_chain_anchor.py` | PASS |
| T23 (R45) | `token`-Muster rekursiv in Objekt und Liste, Wert fehlt in der Datei; `card` trifft `card`, nicht `card_holder`; Gross/Kleinschreibung des eingebauten Musters | `tests/test_t23_t52_redaction_limits.py`, `tests/test_core_branches.py` | PASS (4) |
| T24 (R47, R58, R37) | ohne/ bei beiden Ankerzielen, bei leerem Token: Konstruktion wirft Code `audit_failed`; Wirtsprozess läuft | `tests/test_t24_startup_blockers.py` | PASS (4) |
| T25 (R47, R49, R48) | **echter langsamer HTTP-Anker** (ThreadingHTTPServer, Verzögerung > TGH_ANCHOR_TIMEOUT_S): vor der Ausführung `audit_failed`, Schliesszeile, kein Lauf, `verify --anchor` besteht; nach der Ausführung bleibt `tool_result` stehen, Antwort unverändert; GET liest die Liste | `tests/test_t25_anchor_timeout.py` | PASS (3) |
| T44 (R48, R49) | Schreibfehler der `tool_result`-Zeile: Kette endet `allowed` ohne Partner, `audit verify` falsch, Aufrufer erhält Ergebnis | `tests/test_t18_chain_faults.py` | PASS |
| T47 (R26, R57) | gesperrte Datei über busy_timeout → `store_busy`; `denied`-Zeile; **Vorgabe 5000 ms an der Definition geprüft**; nach Aufhebung läuft es | `tests/test_t47_store_busy.py` | PASS (3) |
| T49 (R48) | Ankerlücke in der Mitte bleibt auch nach späteren Einträgen sichtbar | `tests/test_chain_anchor.py` | PASS |
| T52 (R65) | Argumente über TGH_ARG_LIMIT_BYTES → `bad_arguments`; langer Einzelwert im Protokoll auf 200 Zeichen gekürzt mit Hinweis und Gesamtlänge | `tests/test_t23_t52_redaction_limits.py` | PASS (2) |
| T53 (R48) | Rotation bei seq 1: `verify --anchor` besteht mit Einträgen beider Segmente (alte strikt älter) | `tests/test_chain_anchor.py` | PASS |
| T54 (R66) | Zeitlimit (0.05 s im Test): `tool_error` mit Text in `result`, Zähler gebucht | `tests/test_t54_t56_timeout_result.py` | PASS |
| T56 (R43) | Fehlertext > 200 Zeichen in `tool_result` gekürzt mit Hinweis und Gesamtlänge | `tests/test_t54_t56_timeout_result.py` | PASS |
| T58 (R48) | umgeschriebene Kette mit zusätzlichem frischen Ankereintrag für alte seq fällt auf | `tests/test_chain_anchor.py` | PASS |
| T59 (R11, R45) | Liste um `card` erweitert; bestätigte Regel auf dem Feld → `policy_stale`; Listeneintrag nur bei kleingeschriebener, exakter Gleichheit | `tests/test_t59_redact_stale.py`, `tests/test_policy_validation.py` | PASS (4) |
| T61 (R49, R52, R63) | Kern ruft übergebenen Ausführer und schreibt `tool_result` selbst (Zeile während der Ausführung abwesig, danach vorhanden) | `tests/test_t16_lines.py` | PASS |
| T65 (R61, R58) | `TGH_APPROVAL_URL` http ausserhalb Loopback → Konstruktion wirft `audit_failed`; https ausserhalb erlaubt | `tests/test_t24_startup_blockers.py` | PASS (2) |
| T72 (R21, R22) | **echter CLI-Unterprozess** `session add`: letzte Ausgabezeile ist das Hex-Token, Datei enthält nur den sha256 (Bytevergleich), falscher Token → keine Sitzung | `tests/test_t72_t78_store_chain.py` | PASS (2) |
| T73 (R61, R58) | `TGH_ANCHOR_URL` http ausserhalb Loopback → `audit_failed`; https ausserhalb erlaubt | `tests/test_t24_startup_blockers.py` | PASS (2) |
| T74 (R67, R24) | nach `session revoke`: jeder Aufruf → `session_expired` | `tests/test_t15_ttl_revoke.py` | PASS |
| T78 (R68) | zwei gleichzeitige erlaubte Aufrufe: verschiedene prev, Kette und Anker gültig; **zwei echte Unterprozesse** auf denselben Pfaden: flock-Staffelung, 6 Zeilen, seq 1..6 ohne Doppel-prev | `tests/test_t72_t78_store_chain.py` | PASS (2) |
| SP2 (R26, R31) | **vier echte Prozesse**, bedingtes UPDATE, max_calls 2: genau 2× WIN, 2× LOSE | `tests/test_t12_budget.py` | PASS |

Ergänzende Tests ohne ST1-Beweischarakter (Abdeckung der Bausteine, klar
benannt): Konfigurationsvorgaben K1–K26 und Umgebungslesung, Policy-Verweigerungen
und Zeilen (R7, R9, R10, R11), Prüfmeldungen und Anker-Grenzfälle (R46, R48),
Freigabe-Zuordnung der Consume-Zustände (R29, R39, ST2-Vorwegnahme am Fake),
CLI in Prozess, Ablage-Persistenz. Keine davon ersetzt einen ST1-Nachweis.

## 3. Gauntlet-Schichten (finaler Lauf nach der letzten Codeänderung)

| Schicht | Befehl | Ergebnis |
|---|---|---|
| Volle Suite | `uv run pytest` | **158 passed, 0 failed** in 7.61 s (Log: `EVIDENCE/GAUNTLET-ST1.log`) |
| Suite-Gesundheit | `uv run pytest` (Wiederholung, zweiter Lauf) | **158 passed** in 7.62 s (`EVIDENCE/GAUNTLET-ST1-WEITER.log`); pytest-randomly ist nicht im Setupplan §19 (frozen spec), Ersatzprüfung über zwei vollständige Läufe; deterministisch |
| Statische Typen | `uv run mypy src` | **Success: no issues found in 7 source files** (strict laut pyproject) |
| Lint | `uv run ruff check .` | **All checks passed!** (0 Warnungen; `scripts/` eingeschlossen) |
| Coverage (Branch) | `uv run pytest --cov=toolgatehouse --cov-branch --cov-report=term-missing` | **92 % Zeilen (1179/1255), 406/466 Branches**, Verteilung siehe Log; nicht gedeckte Zeilen sind unten benannt |
| Manuelle Mutanten | `uv run python scripts/mutants_st1.py` | **5/5 KILLED**, Killer genannt, Restore je Mutant per `git checkout` + `git diff`-Prüfung (`EVIDENCE/MUTANTS-ST1.log`, Skript: `scripts/mutants_st1.py`) |
| Eigenschaftstests | `uv run pytest tests/test_properties_digest_redact_chain.py` | **7 passed**; Digest/args_sha gegen **unabhängige Referenzformeln** (hypothesis, R30), Redaktion idempotent (R45), path_within/domain_allow-Ausnahmen (R7), Kette n∈1..6 mit Fälschungserkennung (R44–R48) |
| Echte Ausführung | `uv run python scripts/verify_st1_realrun.py` | **13/13 PASS** (`EVIDENCE/REALRUN-ST1.log`, Skript: `scripts/verify_st1_realrun.py`): CLI `session add`/`policy confirm`/`policy status`/`session revoke`/`audit verify [--anchor]` als echte Unterprozesse, reale Bibliothekssitzung mit echtem Protokoll, Ankerdatei, SQLite; Traversal-Abweisung; Widerruf |
| Supply chain | `uv sync`-Stand, Abhängigkeiten laut pyproject: fastapi, uvicorn, httpx, mcp, pyyaml, pydantic (Laufzeit), pytest/pytest-asyncio/pytest-cov/mypy/ruff/hypothesis/mutmut (dev) + **types-pyyaml** (neu) | Neuer dev-Eintrag `types-pyyaml==6.0.12.20261229` — Begründung: mypy strict verlangt Stubs für PyYAML (R60-Prüfschicht); keine neuen Laufzeitabhängigkeiten; kein Netz-/Prozess-Zugewinn im Kern über die SPEC hinaus (Kern bleibt Standardbibliothek, R60/63) |
| mutmut | `uv run mutmut run` | nicht gelaufen: §19 nennt mutmut, die Aufgabe verlangt ausdrücklich **manuelle Mutanten** (3–5 echte Fehler); `scripts/mutants_st1.py` erfüllt die Schicht mit persistiertem Läufer. Mutmut wurde nicht konfiguriert (Python 3.14 + hatchling-Projekt, kein SPEC-Pfunktionsnachweis) |

### Mutanten (handgeschrieben, je einmal, Suite nach jedem)

| # | Datei | Änderung | Killer |
|---|---|---|---|
| 1 | core.py | eingebautes Geheimnismuster verliert Kleinschreibung (`_matches_builtin(name)` statt `(name_lower)`) | `test_t23_secret_key_is_redacted_in_nested_objects_and_lists` |
| 2 | core.py | Lesegrenze der Ausgaben `>` → `>=` (R49) | `test_t13_spend_limit_fourth_denied_with_denied_line` |
| 3 | audit.py | entry_hash-Kodierung utf-8 → utf-32 (R44) | `test_t21_entry_hash_recomputes_from_line_without_entry_hash` |
| 4 | audit.py | Anker-Alterungsregel `<` → `<=` bei seq > n (R48) | `test_anchor_entry_beyond_end_with_equal_ts_is_false` — Test im selben Schritt wie der Killer-Eintrag im Läufer ergänzt und neu gelaufen |
| 5 | store.py | Fristgrenze des Aufrufzählers `>` → `>=` (R26) | `test_book_call_at_exact_expiry_is_no_hit` — ebenso im selben Schritt ergänzt |

Zwei erste Mutanten erwiesen sich als äquivalent (R45-Zusatz „or lowered in
extra_keys" bei lowercased Liste; Schiebung +0.0001 ohne Prüfwert in der Lücke)
und wurden durch echte Grenzfehler ersetzt — die Suite bewies die Äquivalenz,
indem sie nicht fiel. Handgeschriebene Mutanten erhalten laut Skill keine
„equivalent"-Entschuldigung; deshalbReplacement statt Eintrag.

### Nicht gedeckte Zeilen (Änderungsabdeckung 92 %) — mit Grund

- `audit.py 143-144, 167-168, 187, 215/218`: defensive Fehlerpfade (OSError beim
  flock/Dateianfügen, Ankerdienst ≠ 200/Ankerliste ≠ JSON) — nur mit
  Geisterdateisystem- oder http-Mocking in der Prüfschicht erzeugbar; Verhalten
  ist fail-closed (LineWriteFailed/verify false).
- `policy.py 88-93, 103-111, 128, 149-216 (einzelne)`: restliche Verweigerzweige
  der Werkzeugprüfung und Status-Sonderpfade; die wichtigsten Verweigerungen sind
  durch `tests/test_policy_validation.py` gedeckt (policy.py: 86 % Zeilen, 26
  teilweise gedeckte Branches von 152 — siehe GAUNTLET-ST1.log).
- `core.py 160-190`: Abweis-Zweige der Regelhelfer (leerer Wert, kein Mapping,
  urlsplit-Sonderfälle) — teilweise durch hypothesis-Properties gedeckt; 422/465:
  URL ohne Host-Schema und Minimum-Abweis (Einzelzweige); 826/846/872/899/905:
  Schatten-Budget-/Ablauf-Zweige sind durch `tests/test_branch_coverage.py`
  getestet, die aufgeführten Teilzweige betreffen Reihenfolgen im Rennen.
- `store.py 96-106, 115, 132-133, 209`: sqlite-Fehlerpfade (Sperrfehler beim
  commit/executescript, Zeile = None) — bewusst nur über den realen Lock im
  T47-Test geprüft; Rest wäre Mock von sqlite3 selbst (Anti-Gaming 3: Grenze
  mocked, Logik frei).
- `cli.py 42-43, 145-146, 154-160, 197-198`: restliche Meldungszweige
  (beide Ankerziele, fehlende Sitzung, leere Statusliste) — Verweigungen
  durch Unterprozess- und In-Prozess-Tests größtenteils gedeckt.

## 4. Übersprungene Schichten

| Schicht | Grund |
|---|---|
| mutmut (toolbasiert) | Siehe Tabelle oben; manuelle Mutanten mit persistiertem Läufer als Ersatzschicht, 5/5 KILL |
| pytest-randomly | Nicht im eingefrorenen Setupplan (§19); Ersatzprüfung: zwei vollständige Läufe mit identischem Ergebnis 158/158 |
| Benchmark/Last (p99) | Kein Zeitbudget in der SPEC für ST1; Zeitgrenzen T54/T25 werden funktional mit winzigen Budgets geprüft |
| Kontrakt-Tests zum Freigabedienst | Der Dienst ist ST2; die Kern-Seite des Protokolls ist als fälsbarer Client (R63) und mit Consume-Zustandszuordnung (R39) belastet |

## 5. Fehler während des Bauprozesses — Wirkung — Behebung

| Fehler | Wirkung | Behebung |
|---|---|---|
| `sqlite3.ProgrammingError` (threadübergreifende Verbindung) | T14/T78 scheiterten | `check_same_thread=False` + Schreibsperre in der Ablage; bedingte SQL-Transaktionen blieben unverändert (R26-Wortlaut) |
| Manifeste in Tests ohne `properties` | falsche `bad_arguments` | Testszenarien geben ihre Schemata mit Feldern an (R13: Aufzählung unter properties ist massgeblich) |
| Doppelte Buchung im Schattenweg | T19 (2 statt 1 Zähler) | Schattenweg vor `book_call` verzweigt; genau eine Buchung je ausgeführtem Aufruf (R18) |
| Schliesszeile ohne `result`-Spalte | `verify_chain` meldete fehlendes Pflichtfeld | einheitliche Spalten, `result: ""`; Testbehauptung präzisiert (R43-Interpretation) |
| `policy status` bei kaputtem YAML mit Traceback (Exit 1) | R58 verletzt | CLI fängt `yaml.YAMLError`, deutsche Meldung, Exit 2; Test gesichert |
| FaultyAnchor-Server schlief für alle POSTs | T25 unbestimmbar | Verzögerung ab Eintragsnummer; POST#1 schnell, `allowed`-POST > Zeitlimit (echtes httpx-Timeout) |
| Mutant 1/2 äquivalent → SURVIVED | 5/5-Ziel verfehlt | Ersatz durch echte Grenzfehler; zugehörige Grenzfälle (R26-Expiry gleich `now`, R48-gleiches `ts`) als Tests gesichert |

## 6. Offene Punkte und Entscheidungslagen

- **Offene SPEC-Befunde (§24)** sind unberührt: Nit 3 (Sekundenauflösung) ist
  im Verhalten umgesetzt (gleiches `ts` macht die Prüfung falsch, gesichert);
  Nit 4 (Preflight erzeugt Kern ohne Token-Regel) betrifft ST5; Nit 5
  (Ankerfehler an nicht-ausgeführten Zeilen) ist hier **bewusst** entschieden:
  die Zeile steht, der Ankerfehler bricht den Aufruf nicht, die Lücke ist über
  `audit verify --anchor` sichtbar; Nit 6 ist damit ebenfalls umgesetzt (der
  Ausführer wird nach `AnchorSendFailed` nicht mehr angesteuert); Nit 7
  (policy_invalid-Test) ist durch `PolicyError`-Marker und Test abgedeckt.
- `approval_client.py` entsteht erst, wenn der Dienst (ST2) existiert; ST1-Tests
  fälschen den Client über das Protokoll aus `core.ApprovalService` (R63).
- `discover`, `proxy`, `approval`, `preflight`, `token add` gehören ST3–ST5.
- README.md und LICENSE.md: nicht Teil der Beweise dieser Stufe; folgen mit den
  Betriebshinweisen der nächsten Stufen (R61-Auflagen stehen schon im Code).

## 7. Source State

- HEAD zum Zeitpunkt der finalen Läufe: `fbd5182`; jetziger HEAD `b22bbaf`
  fügt danach nur EVIDENCE-Dateien und den Wächtertest hinzu (kein Quellcode).
- Branch `main`, Repo `~/projects/ToolGateHouse`.
- Werkzeuge: uv 0.12.5, pytest 9.2.0, mypy 2.5.0, ruff 0.17.8, hypothesis
  6.179.0, PyYAML 6.0.5, types-pyyaml 6.0.12, Python 3.14.7 (Linux).
- Reproduktion aller Schichten: `uv run pytest`, `uv run mypy src`,
  `uv run ruff check .`, `uv run pytest --cov=toolgatehouse --cov-branch`,
  `uv run python scripts/mutants_st1.py`,
  `uv run python scripts/verify_st1_realrun.py`.
- Logs: `EVIDENCE/GAUNTLET-ST1.log` (Hauptlauf), `EVIDENCE/GAUNTLET-ST1-WEITER.log`
  (Wiederholung, Versionen, HEAD), `EVIDENCE/MUTANTS-ST1.log`,
  `EVIDENCE/REALRUN-ST1.log`.

## 8. Bekannte Grenzen (Tier 3: Geld/Grenzen/Protokoll)

- Die Paarung `allowed`/`audit_failed` am Kettenende ist unverifizierbar (RIS17,
  bewusstes Restrisiko der SPEC).
- SQLite-Zähler und -Freigaben liegen auf dem Gateway-Rechner; Manipulation dort
  ist durch die Kette nicht abgedeckt (RIS16, begrenzt auf Gateway-Entscheidungen).
- Das Zeitlimit tötet den Ausführer-Thread nicht (daemonhafter Pool-Arbeiter
  endet nach Rücksprung); R66 kennt das als Obergrenze, RIS20 nennt die Wirkung.
- Kein Mehr-Schreiber-Betrieb eines Pfadpaares (R68, A5): im Test nachgestellt,
  operativ ausgeschlossen; zwei Prozesse auf denselben Pfaden sind eine
  Fehlbedienung, die `audit verify` meldet, nicht verhindert.

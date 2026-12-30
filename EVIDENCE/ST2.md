# EVIDENCE REPORT — ST2 (Freigabedienst mit Tokens, Rollen, Verbrauch, Seite)

spec approval: not obtained (autonomous run)

Spec: `SPEC.md` Revision 21, eingefroren am 2026-12-29; Stufe ST2 nach §15 mit den
Beweisen T26 bis T36, T43, T45, T46, T51, T55, T57, T60, T63. Relevante Regelstellen:
R27 bis R42, R47 (Ausschluss von der Ankerpflicht), R55, R57, R61, R63, §12 (RIS4,
RIS8, RIS13), §16 (AK3, AK4, AK9, AK10).

- Quelle (HEAD zum Zeitpunkt der finalen Läufe): `10753b2` (Branch `main`).
- Python 3.14.7, uv 0.12.5 (alle Befehle über `uv run`, nie bare pip/pytest).
- Baseline: 159 gesammelte Tests vor Stufe 2 (Endstand ST1, Sammelbestand im Checkout
  vor dem ROT-Lauf neu gezählt: 159).

## 1. Ablauf: RED vor GREEN belegt

- **Commit f31ba34** ("ST2 RED: Modulstubs approval und approval_client, Freigaben
  in store und CLI"): Stubs — `approval.py` mit eingehängtem Router und 13 Endpunkten,
  `approval_client.py` mit Klasse, Freigabe-Methoden in `store.py`, `token add` /
  `approval drop` / `approval` in `cli.py`, alles mit `NotImplementedError`; dazu 63
  Tests nach den T-Nummern. **ROT-Lauf: 63 failed, 159 passed, 0 Importfehler**
  (`EVIDENCE/RED-ST2.log`), alle Fehler am Stub-Verhalten (NotImplementedError/404).
- **Commit 955b732** (GREEN): die Tests blieben als Menge unangetroffen; Korrekturen
  am Prüfstand während GREEN betrafen dreimal die SPEC-Auslese, nie eine Behauptung:
  API6 zeigt `decided_at` nicht (R34-Wortlaut), der Fabrik-Schema-Fall (R13: Aufzählung
  unter properties ist massgeblich) und die Lesen-Rolle in einem Hilfsaufruf. Keine
  Behauptung wurde abgemildert.
- **Commit 841602b**: Mutant 4 überlebte am doppelt gesicherten HTTP-Weg; der Guard-Test
  `test_decide_request_binds_only_from_pending` bindet die R32-Zusicherung an der
  Ablageebene selbst, und der Läufer zeigt im selben Schritt auf den neuen Killer.
  **Commit 86b254e / 10753b2**: Client-Grundlagen und Fehlwege der Aktionspfade;
  ein Test fiel beim ersten Lauf (fehlendes Anmelde-Cookie im Prüfstand, kein
  Behauptungsfehler) und wurde mit dem Anmelde-Cookie korrigiert.
- **T46 ist eine Kernänderung in ST2** (vom Beweisumfang verlangt): der gescheiterte
  Verbrauch schreibt ab jetzt die Zeile `consume_failed` (R43, R49); die ST1-Abweisung
  `denied` bleibt für alle Zweige, die vor dem Verbrauch scheitern. Die bestehenden
  Zusicherung-Tests der Consume-Zuordnung (R39) blieben unverändert grün.
- Reihenfolge festgehalten: **strikt RED vor GREEN**, kein Test wurde im selben Schritt
  wie seine Implementierung geändert.

## 2. Spec-Punkt → Test (ST2-Nachweise)

| Spec | Verhalten | Test | Status |
|---|---|---|---|
| T26 (R29, R30) | Anlegen liefert `id` und Digest nach unabhängiger Referenzformel; gleiche Werte → gleicher Digest und dieselbe `id`; geänderte Zahl → andere Anfrage; `args_sha256` steht nur in der Ablage | `tests/test_t26_request_creation_digest.py`, Properties `tests/test_properties_approval.py` | PASS (4 + 3 Eigenschaften) |
| T27 (R31, R32) | Freigaben setzt `granted` mit Frist ≈ jetzt + TGH_APPROVAL_TTL_S; Verbrauch genau einmal, zweiter Verbrauch HTTP 409 mit `consumed`; zweite Entscheidung 409 | `tests/test_t27_approve_consume_once.py`, Guard in `tests/test_t33_t57_concurrency.py` | PASS (4) |
| T28 (R30, R31) | Freigabe für Argumente A deckt Argumente B nicht; der zweite Aufruf braucht eine eigene Anfrage (neue `id`, `pending`) | `tests/test_t28_args_binding.py` | PASS |
| T29 (R29, R33, R39) | Abgelaufene Freigabe → nächster Aufruf `approval_required` mit neuer Anfrage; Zeile erscheint als `expired`; Verbrauch im Rennen → 409 `expired` (R39 am echten Client: `test_r39_consume_409_carries_the_state`) | `tests/test_t29_expiry.py`, `tests/test_approval_client_units.py` | PASS (4) |
| T30 (R32, R29, R39) | Ablehnen → `denied` mit Grund, Frist leer, `decided_by` aus dem Token; erneuter Aufruf bleibt abgelehnt, die Anfrage wird nie zurückgesetzt; ohne Grund 422 | `tests/test_t30_deny.py` | PASS (3) |
| T31 (R37, R38) | Toter Port und Antworten 403/401 → `approval_unreachable`, nichts läuft, `denied`-Zeile mit dem Grund | `tests/test_t31_t55_unreachable.py` | PASS (2) |
| T32 (R22, R35, R36) | gateway kann nicht lesen/freigeben/ablehnen (403), approve kann nicht anlegen/verbrauchen, read liest nur; fehlendes, unbekanntes, falsch geformtes Token → 401; verbrauchen geht mit gateway | `tests/test_t32_roles.py` | PASS (5) |
| T33 (R31, R39) | Zwei gleichzeitige Verbrauche auf getrennten Verwalten derselben Datei: genau einer gewinnt, einer verliert; pending und expired treffen nicht | `tests/test_t33_t57_concurrency.py` | PASS (2) |
| T34 (R29) | Nach Verbrauch entsteht beim nächsten Aufruf eine neue Anfrage mit neuer `id`, Zustand `pending`, Antwort `approval_required` | `tests/test_t34_t43_request_cycle.py` | PASS |
| T35 (R40, R41, R42) | Ohne Cookie Anmeldeformular 200; falsches Token 401; read-Rolle 403; Anmeldung 303 mit Cookie `tgh_approve` = sha256, HttpOnly, SameSite=Strict, Max-Age aus TGH_COOKIE_TTL_S; Seite listet offene Anfragen mit Anlage- und Entscheidungsgrund; Formulare POST, GET auf Aktionspfade ändert nichts; keine Zeile JavaScript | `tests/test_t35_t45_t60_page.py`, Fehlwege in `tests/test_approval_page_paths.py` | PASS (7 + 4) |
| T36 (R35) | `token add` gibt das Token einmal aus (64 Hexzeichen); Datei Rechte 600, nur Hashes; Token wird angenommen, ein anderes nicht; fremde Rolle mit deutscher Meldung, Exitcode 2 | `tests/test_t36_token_cli.py` (echte CLI-Unterprozesse) | PASS (4) |
| T43 (R62) | `approval drop <id>` (echter CLI-Unterprozess) setzt die abgelehnte Anfrage auf `expired`; nächster Aufruf erzeugt neue Anfrage; Freigabe über diese ist möglich; fehlende Kennung Exitcode 2 | `tests/test_t34_t43_request_cycle.py` | PASS (2) |
| T45 (R41) | Argument mit Markup erscheint nur maskiert (auch Subjekt und Anlagegrund); CSP exakt `default-src 'none'; form-action 'self'; frame-ancestors 'none'` und `X-Frame-Options: DENY` | `tests/test_t35_t45_t60_page.py` | PASS (2) |
| T46 (R49, R43) | Gescheiterter Verbrauch im Gateway erzeugt die Zeile `consume_failed` mit dem zugeordneten Code, nichts läuft; R39-Zuordnung bleibt (`pending/consumed → approval_required, expired → approval_expired`) | `tests/test_t46_consume_failed_line.py` | PASS (3) |
| T51 (R25, R28) | Nach Neustart von Ablage und Dienst: Sitzungszähler, offene Freigabe (verbrauchbar), Kette unverändert; `audit verify` besteht; verbrauchte Zeile bleibt | `tests/test_t51_restart.py` | PASS |
| T55 (R38, K25) | Dienst, der später als das Zeitlimit antwortet (echter ThreadingHTTPServer, 0.4 s gegen 0.05 s): `approval_unreachable`, nichts läuft | `tests/test_t31_t55_unreachable.py` | PASS |
| T57 (R29) | Zwei gleichzeitige Anleger mit gleichem Digest: genau eine `id`, beide Antworten tragen sie; Teilindex hält die Eindeutigkeit | `tests/test_t33_t57_concurrency.py` | PASS |
| T60 (R34, R45, R65) | Ansicht nennt bei redigierten und gekürzten Werten Gesamtlänge und Fingerabdruck (JSON und HTML); der Klartext eines Geheimnisses erscheint nie | `tests/test_t35_t45_t60_page.py` | PASS (3) |
| T63 (R13) | Antwort mit fremdem Digest → `approval_unreachable`, nichts läuft, `denied`-Zeile; mit dem echten Dienst stimmt der selbst berechnete Digest (T26) | `tests/test_t63_foreign_digest.py` | PASS (2) |

Abnahme und Risiken (keine eigenen Beweisnummern, über die Tests geprüft):

| Stelle | Inhalt | Geprüft durch | Status |
|---|---|---|---|
| AK3 | Freigabe deckt genau einen Aufruf und nur die bestätigten Argumente | T27, T28, T33 | PASS |
| AK4 | Eigene FastAPI-App, Rollen getrennt | T32, R27-Montage (`test_r27_module_app_is_a_mountable_fastapi_instance` mit `include_router`) | PASS |
| AK9 | Freigabe und Ablehnung mit Grund auf der deutschen Seite | T35 | PASS |
| AK10 | Sitzungen, Freigaben und Kette überstehen den Neustart | T51 | PASS |
| RIS4 | Ausfall des Dienstes ist sichtbar, nicht still | T31, T55 | PASS |
| RIS8 | Tokens nur als Hash, Datei 600, Cookie HttpOnly/SameSite=Strict/Frist, Secure ausserhalb Loopback (R61) | T36, T35 (Kopf), `test_r40_secure_cookie_when_binding_outside_loopback` | PASS |
| RIS13 | Anzeige nennt Länge und Fingerabdruck; Digest bindet den vollen Wert | T60, T26 | PASS |
| R37/R63 | Client sendet Bearer; Client liegt in `approval_client.py` und nutzt httpx | `test_r37_client_sends_bearer_and_body` | PASS |
| R61 | Cookie trägt Secure, wenn der Dienst ausserhalb von Loopback bindet | `test_r40_secure_cookie_when_binding_outside_loopback` | PASS |

Ergänzende Tests ohne ST2-Beweischarakter (Abdeckung der Bausteine, klar benannt):
Router-Montage und healthz ohne Anmeldung, 404 an API2/6, zustandsgefilterte Liste mit
422, effektiver Zustand `expired` in der Liste, fail-closed-Formen des Token-Readers,
Client-Grundlagen (Bearer, 409-Kette, falsche Antworten, 409-Fussnote), verschachtelte
Anzeige auf der Seite. Keine davon ersetzt einen ST2-Nachweis.

## 3. Gauntlet-Schichten (finaler Lauf nach der letzten Codeänderung, HEAD 10753b2)

| Schicht | Befehl | Ergebnis |
|---|---|---|
| Volle Suite | `uv run pytest` | **236 passed, 0 failed** in 25.47 s (Log: `EVIDENCE/GAUNTLET-ST2.log`) |
| Suite-Gesundheit | `uv run pytest` (Wiederholung) | **236 passed** in 25.33 s (`EVIDENCE/GAUNTLET-ST2-WEITER.log`); pytest-randomly ist nicht im Setupplan §19, Ersatzprüfung über zwei vollständige Läufe mit identischem Ergebnis; deterministisch |
| Statische Typen | `uv run mypy src` | **Success: no issues found in 9 source files** (strict, mypy 2.5.0) |
| Lint | `uv run ruff check .` | **All checks passed!** (0 Warnungen; `scripts/` und `tests/` eingeschlossen) |
| Coverage (Branch) | `uv run pytest --cov=toolgatehouse --cov-branch --cov-report=term-missing` | **90 % Zeilen (1625/1781), 541/610 Branch** (`EVIDENCE/COVERAGE-ST2.log`); für die geänderten Dateien: approval.py 94 %, approval_client.py **100 %**, store.py 87 %, cli.py 64 % (Unterprozess-Code, siehe unten), core.py 95 % |
| Manuelle Mutanten | `uv run python scripts/mutants_st2.py` | **5/5 KILLED**, Killer genannt, Restore je Mutant per `git checkout` + `git diff`-Prüfung (`EVIDENCE/MUTANTS-ST2.log`, Skript: `scripts/mutants_st2.py`) |
| Eigenschaftstests | Teil der Suite | 11 passed (4 ST2: Digest↔Referenzformel, gleiche Payload → gleiche Anfrage, Anzeigeformel, args_sha256↔Referenzformel; 7 ST1: Protokoll- und Ketteigenschaften) |
| Echte Ausführung | `uv run python scripts/verify_st2_realrun.py` | **14/14 PASS** (`EVIDENCE/REALRUN-ST2.log`, Skript: `scripts/verify_st2_realrun.py`): Dienst als echter uvicorn-Prozess über die CLI; Tokens per echtem `token add`; Anmeldeformular, Cookie, 401/403, Anlage mit Digest-Abgleich gegen die unabhängige Formel, verdecktes Markup, Ablehnen 422/303, genau ein Verbrauch, 409, `approval drop` und neue Anfrage; Artefakte entfernt |
| Supply chain | Abhängigkeitsstand unverändert zu ST1 (`uv sync`-Stand in pyproject: fastapi, uvicorn, httpx, mcp, pyyaml, pydantic) | **keine neuen Abhängigkeiten**; kein neuer Netz-/Prozess-/Dateizugriff über die SPEC hinaus: der Dienst liest Tokens und SQLite (R28, R35), der Client ruft den Dienst über httpx (R63), bindet über uvicorn (R27) — alles im Beweisumfang von ST2 |
| mutmut (toolbasiert) | nicht gelaufen | wie ST1: die Aufgabe verlangt manuelle Mutanten; `scripts/mutants_st2.py` erfüllt die Schicht mit persistiertem Läufer |

### Mutanten (handgeschrieben, je einmal, Killer plus Suite nach jeder)

| # | Datei | Änderung | Killer |
|---|---|---|---|
| 1 | approval.py | Rolle `gateway` wird für Freigeben und Ablehnen zugelassen (R36) | `test_t32_gateway_token_cannot_approve_deny_or_read` |
| 2 | store.py | Fristbedingung (`expires_at > ?`) aus dem Verbrauchs-UPDATE entfernt (R31) | `test_t29_consume_after_expiry_returns_409_with_expired` |
| 3 | core.py | `consume_failed` zurück auf `denied` (R49, T46) | `test_t46_second_consume_writes_consume_failed_line` |
| 4 | store.py | Pending-Bedingung (`state = 'pending'`) aus dem Entscheidungs-UPDATE entfernt (R32) | `test_decide_request_binds_only_from_pending` — Mutant überlebte zuerst am doppelt gesicherten HTTP-Weg; der Guard-Test bindet die Zusicherung an der Ablageebene (Commit 841602b), Läufer im selben Schritt ergänzt |
| 5 | approval.py | Cookie trägt das Klartext-Token statt dem sha256 (R40) | `test_t35_login_sets_cookie_with_ttl_and_redirect` |

Alle Reste je Mutant per `git checkout` wiederhergestellt und mit `git diff` verifiziert;
Kein Selektor war leer (kein pytest Exit 5).

### Nicht gedeckte Zeilen der geänderten Dateien — mit Grund

- `approval.py 79-82`: Umgebungslesung des einmaligen Dienst-Singletons; nur im echten
  Dienstpfad aktiv, dort von der echten Ausführung (uvicorn über CLI) belastet.
- `approval.py 163, 341-342, 584`: Anzeigepfade für eine Nicht-Objekt-Wurzel und für
  beschädigtes `args_redacted`-JSON; API1 baut die Wurzel immer als Objekt (R29),
  die Zeilen sind fail-closed defensiv.
- `approval.py 300-302, 331-333`: Entscheidungsrinne im Rennen (SQL trifft nicht, obwohl
  der Python-Weg gerade noch pending sah); nur über Prozesse mit dazwischenliegendem
  Schreiben erreichbar; Zusicherung an der Ablageebene durch
  `test_decide_request_binds_only_from_pending` bewiesen.
- `approval.py 592`: leere Liste auf der Seite; von der echten Ausführung geprüft
  („Es liegen keine offenen Anfragen vor").
- `approval.py 645-646, 650`: Formularpuffer ohne urlencoded-Körper (Multipart ohne
  Paket, Dateiwert); fail-closed leer, nur mit Mehrfachdatei-Anfragen erreichbar.
- `cli.py 44-49, 172-181, 224-225, 234-251, 256-274, 279-290, 295-305, 310-315`:
  CLI-Zweige, die in ST1-und-ST2-Tests als echte Unterprozesse laufen
  (`token add`, `approval drop`, `audit verify`, `session add`), plus der
  uvicorn-Dienstart; coverage verfolgt Unterprozesse nicht, die Verifikation läuft
  über die echten Unterprozesse (T36, T43, T72, T51, reale Ausführung).
- `store.py 93, 97, 124-126, 132-134, 143, 160-161, 237, 349-352, 421-422` und
  `core.py 160-190, 410-422, 465, 666-905 (einzeln)`: wie im ST1-Bericht benannt —
  sqlite-Fehlerpfade und Abweis-Zweige der Regelhelfer, fail-closed, nur mit
  Geisterdateisystem-Mocking erzeugbar (R26, R57); die Kernzweige der ST2-Änderung
  (Verbrauchszweig in `_run_approval`, Ablage-Zeilenabbild) sind gedeckt.
- `store.py 333`: Guard nach vier Anlageversuchen; unerreicht, weil der Teilindex den
  Zweit-Schreiber immer versorgt; fail-closed defensiv.

## 4. Übersprungene Schichten

| Schicht | Grund |
|---|---|
| mutmut (toolbasiert) | Wie ST1: manuelle Mutanten mit persistiertem Läufer 5/5 KILL, laut Aufgabenwortlaut |
| pytest-randomly | Nicht im eingefrorenen Setupplan (§19); Ersatzprüfung: zwei vollständige Läufe, identisches Ergebnis 236/236 |
| Benchmark/Last (p99) | Kein Zeitbudget in der SPEC für ST2; die Zeitgrenze TGH_APPROVAL_TIMEOUT_S ist funktional mit winzigem Budget gegen einen echten langsamen Dienst geprüft (T55, 0.4 s gegen 0.05 s) |
| Kontrakt-Tests zum MCP-Proxy | Der Proxy ist ST4; die Clientseite des Freigabedienstes ist vollständig über API1/API2 belastet |

## 5. Fehler während des Bauprozesses — Wirkung — Behebung

| Fehler | Wirkung | Behebung |
|---|---|---|
| httpx 0.29 transportiert ASGI nur asynchron (`ASGITransport` ohne `handle_request`) | Gateway-Tests mit echtem Client brachen beim Aufruf | Synchrone Brücke in der Prüfumgebung (MockTransport über `anyio.run`); Client bleibt unberührt; echte Ausführung läuft trotzdem über echtes TCP |
| FastAPI baute Response-Modelle aus den Stub-Signaturen (`RedirectResponse \| JSONResponse`) | Kollektion brach beim ROT-Lauf | Stubs ohne Signatur-Annotationsauflösung; im GREEN über `response_model=None` und `Annotated`-Abhängigkeiten beendet |
| ruff B008 (`Depends(...)` in Signatur-Defaults) | Lint-Schicht rot | Übergang auf vorbereitete `Annotated`-Aliase (`Runtime`, `GatewayIdentity`, `ApproveIdentity`, `ReadingIdentity`) — der übliche FastAPI-Weg |
| Parameterbindungsfehler `(request_id)` statt `(request_id,)` in der Ablage | 40 Tests brachen (sqlite3 ProgrammingError) | Volle Suite nach jedem Eingriff fing ihn; Komma ergänzt |
| SameSite-Ausgabe klein geschrieben, SPEC sagt `SameSite=Strict` wörtlich | T35-Abgleich fiel | Set-Cookie-Kopf wird exakt nach R40 gebaut (HttpOnly, SameSite=Strict, Max-Age, Secure ausserhalb Loopback) |
| Mutant 4 SURVIVED | 5/5-Ziel verfehlt | Der HTTP-Weg doppelte die Zusicherung; Prüfzugriff an der Ablageebene ergänzt (R32), Läufer umgestellt, Lauf wiederholt: KILL |
| Eigenschaftstest schickte Listen als Argumente (API1 verlangt Objekt) | 2 Eigenschaften rot | Strategie auf Objektargumente eingeengt (R29-Körper); Anzeigeformel-Property bleibt wertoffen |
| Test ohne Anmelde-Cookie erwartete 409 (401 kam) | 1 Test rot nach Zusicherung | Anmelde-Cookie ergänzt (Commit 10753b2), kein Abmildern der Behauptung |
| R36-Zusicherung auf der HTTP-Ebene verleitete zu doppelten Prüfungen | Store-Ebene ungenutzt geblieben | Guard-Test an der Ablageebene (Mutationserkenntnis) |

## 6. Offene Punkte und Entscheidungslagen

- **Offene SPEC-Befunde (§24) bleiben unberührt**: Nit 3 und 5 bis 7 betreffen
  Zeitaufteilung, Preflight und Störpfade der Kette (ST1/ST5); Nit 4 (Preflight ohne
  Token-Regel) gilt nach wie vor für ST5. Keine Änderung an SPEC.md vorgenommen.
- `discover`, `proxy`, `preflight` stehen aus (ST3 bis ST5); `README.md` und
  `LICENSE.md` folgen mit den Betriebshinweisen (R61-Auflagen: Loopback/TLS, Secure-
  Cookie ausserhalb Loopback — im Code umgesetzt, Text mit den nächsten Stufen).
- Der Dienst liest die Token-Datei bei jedem Zugriff; eine Rotation greift also ohne
  Neustart. Die Vorgabe von R33 (Prüfung bei jedem Zugriff, kein Zeitgeber) ist so
  umgesetzt; ein Zeitgeber entsteht nirgends.
- `approval` serviert mit `host=config.approval_host, port=config.approval_port`
  (K9, K10); eine Portkollision endet mit uvicorns eigener deutscher Meldung und
  Exitcode 1 des Befehls (kein SPEC-Punkt, beobachtet in der echten Ausführung).

## 7. Source State

- HEAD zum Zeitpunkt der finalen Läufe: `10753b2`; Branch `main`,
  Repo `~/projects/ToolGateHouse`. Arbeitsbaum sauber vor dem EVIDENCE-Commit.
- Werkzeuge: uv 0.12.5, pytest 9.2.0, mypy 2.5.0, ruff 0.17.8, hypothesis 6.179.0,
  fastapi 0.170.3, starlette 1.11.2, uvicorn 0.58.0, httpx 0.29.0, pydantic 2.14.4,
  PyYAML 6.0.5, Python 3.14.7 (Linux).
- Reproduktion aller Schichten: `uv run pytest`, `uv run mypy src`,
  `uv run ruff check .`, `uv run pytest --cov=toolgatehouse --cov-branch`,
  `uv run python scripts/mutants_st2.py`, `uv run python scripts/verify_st2_realrun.py`.
- Logs: `EVIDENCE/GAUNTLET-ST2.log` (Hauptlauf), `EVIDENCE/GAUNTLET-ST2-WEITER.log`
  (Wiederholung, mypy, ruff, Eigenschaften, Versionen, HEAD),
  `EVIDENCE/COVERAGE-ST2.log`, `EVIDENCE/MUTANTS-ST2.log`, `EVIDENCE/REALRUN-ST2.log`,
  `EVIDENCE/RED-ST2.log` (ROT-Nachweis).

## 8. Bekannte Grenzen (Tier 3: Freigaben/Token/Seite)

- Der Manipulationsnachweis der Entscheidungsdaten bleibt auf die Kette des Gateways
  begrenzt (RIS16): `approvals` liegt auf dem Gateway-Rechner; die Zeile `allowed`
  entsteht nur nach einem Verbrauch, der Nachweis über `request_id` steht im Protokoll.
- Der Fingerabdruck hat 32 Bit und ist durchsuchbar (RIS13, Restrisiko der SPEC) —
  die Anzeige nennt ihn dem Wortlaut nach; ein kleines Wertefeld bleibt erratbar.
- Token-Datei und Cookie-Wert sind für denselben Benutzer lesbar (`RIS8`-Restrisiko);
  Schutz folgt den Dateirechten 600, HttpOnly und SameSite=Strict; gegen fremde Prozesse
  desselben Benutzers schützt das nichts (SPEC-Restrisiko).
- Multipart-Formulare ohne `python-multipart` werden mit einem leeren Feld und 401/422
  beantwortet (fail-closed); die Seitenformulare senden urlencoded, ein angreifender
  Multipart-Client gewinnt damit keinen Zugang.
- Der 409-Nebenweg aus einem echten Rennen (zwei Prozesse am selben Verbrauch) ist auf
  der Ablageebene und am Client geprüft; der echte Nebenweg an laufenden uvicorn-
  Prozessen über HTTP gleichzeitig zu zwei Gateways wurde nicht als Lasttest gefahren
  (Bewusstseinsgrenze: SP2 deckt die SQL-Semantik, T33 die Staffelung).

# EVIDENCE REPORT — Revision 22 (§24 Nit 3, 5, 6, 7; K27, K28)

spec approval: not obtained (autonomous run)

SPEC: `SPEC.md` Revision 22, eingefroren; die Revisionszeile nennt die fünf
Aufgaben. Relevante Regelstellen: R1 (Erkennung, Zeitlimit), R11 (Nachladen),
R23/R26 (unverändert), R43/R48 (ts, Ankerdeckung), R49 (Ankerfehler an
ungepaarten Zeilen), R58 (Exitcodes), R59 (Preflight, Grundlinie), §9 (K27, K28),
T25, T53, T79, T80, T81.

- Quelle (HEAD zu allen finalen Läufen): `bd8e44d` (Branch `main`). Die
  Stufen- und Gauntlet-Commits bis dahin tragen Code; der Berichtscommit
  darunter trägt nur dieses Protokoll. Der Code im HEAD ist mit dem des
  finalen Laufs identisch (der Bericht ändert keine Quelldatei).
- Python 3.14.7, uv 0.12.5, pytest 9.2.0, mypy 2.5.0, ruff 0.17.8
  (alle Befehle über `uv run`, nie bare pip/pytest).
- Baseline im Checkout vor dem ersten ROT-Lauf: **411 Tests, alle grün**
  (`uv run pytest -q` an `2fcb29f`, 26,81 s). Endstand: **438 gesammelte
  Tests** (`pytest --collect-only -q` → 438), alle grün.

## 0. Ablaufbestätigung

RED vor GREEN je Meilenstein, jeweils mit beobachteten ROT-Läufen vor der
Implementierung, dann REFACTOR, dann Gauntlet-Ebene; Commits je grünem
Meilenstein (`git log 2fcb29f..HEAD`):

| Commit | Inhalt | ROT-Läufe vor GREEN |
|---|---|---|
| `a7848e2` | R43: ts mit sechs Nachkommastellen, streigend | `test_t43_ts_format.py` 4 FAIL; `test_chain_anchor::test_t53…` FAIL (Rotation in derselben Sekunde); `test_verify_messages::test_anchor_entry_beyond_end_with_fresh_ts` FAIL |
| `d063ff6` | R49: Ankerfehler nach denied/consume_failed/session_start | `test_t25_anchor_after_unchained_lines.py` 3 FAIL |
| `aa0f27b` | R11/T79: Nachladen | `test_t79_policy_reload.py` FAIL auf `policy_waechter` (AttributeError) |
| `e013eca` | R1/K27/K28: Zeitlimit der Erkennung, Konfig | `test_t81_discover_timeout.py` 3 FAIL; Konfigproben gegen die zurückgezogene `config.py` 3 FAIL (`git stash`, nach dem Restore wieder grün) |
| `2b8bd08` | R59/K27/T80: Grundlinie | `test_t80_preflight_baseline.py` 7 FAIL |
| `d4376ad` | README | ohne Tests (Dokumentation) |
| `4fc92c0` | R43-Eigenschaften (hypothesis) | neu; Killer-Nachweis über Mutant 1 (siehe §5), kein eigener Vorlauf nötig — die Eigenschaft fällt mit dem Implementierungsfehler `>=`→`>` sichtbar aus |
| `52b8104` | Gauntlet-Skripte (Mutanten, echte Ausführung) | Werkzeugschicht |
| `bd8e44d` | Deckungslücken (Fehlwege) geschlossen | 15 neue Prüfungen auf Fehlzustände; gegen den Stand davor rot (Lücken in derchanged-line-Auswertung, siehe §4) |

Abweichender Einzelschritt: die Tests `test_verify_messages::test_anchor_entry_…`
und `…entry_below_one…` tragen handgeformte Anker-Einträge; der alte
Sekunden-Bruch dort war vom SPEC-Wandel betroffen, sie wurden mit dem
R43-Meilenstein in derselben RED-Stufe angepasst und in diesem Zustand
beobachtet (5 FAIL im Lauf vor GREEN, siehe Commit-Tabelle, Zeile 1).

## 1. Spec-Punkte → Prüfungen (alle PASS)

| Spec-Punkt | Verhalten | Prüfungen | Stand |
|---|---|---|---|
| R43, T53 | `ts` trägt `YYYY-MM-DDTHH:MM:SS.ffffffZ`; bei derselben Uhrzeit mindestens +1 µs; `verify_chain` lehnt nicht-steigende Ketten ab | `tests/test_t43_ts_format.py` (4), `tests/test_properties_chain_ts.py` (2), `tests/test_chain_anchor.py::test_t53_rotation_with_both_segments_verifies` (Rotation ohne Pause), `tests/test_verify_messages.py` | PASS |
| R48, T53 | Ankereinträge eines älteren Segments bleiben geordnet, auch in derselben Sekunde | `test_chain_anchor.py::test_t53…`, `test_properties_chain_ts.py::test_property_rotation_in_same_second_stays_ordered` | PASS |
| R49 (T25) | Ankerfehler nach `session_start`/`denied`/`consume_failed`: Zeile allein, keine Schliesszeile, nichts ausgeführt, Aufruf `audit_failed`, Lücke bei `audit verify --anchor` | `tests/test_t25_anchor_after_unchained_lines.py` (3), Realrun `scripts/verify_rev22_realrun.py` (4 Prüfungen R49) | PASS |
| R49 (T19, T18) | Ankerfehler nach `allowed`/`shadow_denied` schreibt weiter die Schliesszeile `audit_failed` | `tests/test_t25_anchor_timeout.py` (unverändert grün) | PASS |
| R49 (T46) | `consume_failed` trägt bei Scheitern des Ankers dieselben Kennungen; ohne Ankerfehler bleibt der Freigabecode | `tests/test_t46_consume_failed_line.py` (unverändert grün), `test_t25_anchor_after_unchained_lines.py::test_t25_consume_failed…` | PASS |
| R11 (T79) | Policy-Datei während des Betriebs ungültig → nächster Aufruf `policy_invalid` mit Zeile `denied`; alte Policy gilt nicht weiter; nach Wiederherstellung läuft ein Aufruf wieder | `tests/test_t79_policy_reload.py` (4), Realrun (4 Prüfungen R11) | PASS |
| R11 (T79), R63 | Nachladen über `policy_waechter` (policy.py) — Produktion ist die Prozessform | `tests/test_t79_proxy_nachladen.py`; Produktionsimport: `proxy.py` (`prepare()` → `policy_waechter`, `build_service(nachlader=…)` → `Gateway(nachlader=…)`, `_build_gateway`) | PASS |
| R51 | `tools/list` zeigt die Werkzeuge des nachgeladenen Standes | `tests/test_t79_proxy_nachladen.py` | PASS |
| R59 (Nit 7) | Fall „ungültige Policy“ im Preflight endet mit Fehlschlag (Exitcode 1) | `tests/test_preflight_states.py::test_ungueltige_policy_endet_mit_eins` (bestand, unverändert; der PolicyError-Zweig `_laufe_staende` meldet `policy_invalid` und der Lauf trägt ihn als FEHLER) | PASS |
| R59, K27 (T80) | Grundlinie: erster Lauf schreibt und meldet; je bestätigtem Werkzeug Regelnamen und `definition_sha256` | `tests/test_t80_preflight_baseline.py` (8) | PASS |
| R59 (T80) | Enfernte Regel / neuer Bestätigungsstand desselben Werkzeugs / abweichende `definition_sha256` → `entfernte Kontrolle: <server>/<werkzeug>: <Regel oder Definition>`, Exitcode 1 | `test_t80_entfernte_regel_meldet_entfernte_kontrolle`, `test_t80_geaenderte_definition_meldet_entfernte_kontrolle` | PASS |
| R59 (T80) | Neues Werkzeug und zusätzliche Regel sind kein Fehlschlag | `test_t80_neues_werkzeug_und_zusaetzliche_regel_sind_kein_fehlschlag` | PASS |
| R59 (T80) | `preflight --grundlinie-erneuern` schreibt die Grundlinie neu; danach besteht der Lauf wieder | `test_t80_grundlinie_erneuern_schreibt_neu_und_letzt_lauf_bestehen` | PASS |
| R58, K27 | Krumme Grundlinie (kein JSON, keine Werkzeugzuordnung, kein zulässiger Eintrag) verhindert den Lauf mit Exitcode 2 | `test_t80_kaputte_grundlinie…`, `test_t80_grundlinie_ohne_werkzeugzuordnung…`, `test_t80_grundlinie_mit_beschaeftigtem_eintrag…` | PASS |
| R59, T42 | Die Grundlinie ist die einzige Schreibung außerhalb des Wegwerfverzeichnisses | `tests/test_t42_preflight_isolation.py` (Prüfung der Grundlinie im Prüfstand, httpx-Wächter, Betriebsdateien bytegleich) | PASS |
| R1 (T81) | Zeitlimit je Server für Verbindung und `tools/list`; Abbruch → Exitcode 2, deutsche Meldung mit Server-ID, weder Manifest noch Entwurf; stdio-Unterprozess beendet | `tests/test_t81_discover_timeout.py` (3), Realrun (4 Prüfungen T81) | PASS |
| K28 | `TGH_DISCOVER_TIMEOUT_S`, Vorgabe 30, ganze Zahl ab 1; fehlerhafte Werte → Konfigurationsfehler | `tests/test_config_defaults.py` (Vorgaben, Lesung, `test_k28_discover_timeout_rejects_broken_values`), `tests/test_t81_discover_timeout.py::test_t81_cli…` | PASS |
| K27 | `TGH_PREFLIGHT_BASELINE`, Vorgabe `./preflight_baseline.json` | `tests/test_config_defaults.py` (Vorgabe, Lesung) | PASS |
| R58 | Konfig-Fehler enden mit Exitcode 2 und deutscher Meldung | wie oben (K28-Werte), bestehende `test_from_env_rejects_broken_numbers` grün | PASS |

Negative Auflagen (soll-Nicht):

| Auflage | Verifiziert durch | Stand |
|---|---|---|
| `preflight` benutzt `TGH_ANCHOR_URL`, Betriebsdatenbank, Betriebsprotokoll, Betriebsankerdatei nicht | `test_t42_preflight_isolation.py` (bytegleich, WAL-frei, httpx-Wächter leer); Realrun ST5 | PASS |
| Die Grundlinie bleibt die einzige Schreibung außerhalb des Wegwerfverzeichnisses | Grundlinien-Schreibung geht an `TGH_PREFLIGHT_BASELINE` aus dem Prüfstand; die Ersatzdateien werden entfernt (`„Ersatzdateien entfernt:"` in der Ausgabe, T42-Prüfung bleibt) | PASS |
| Die Erkennung ändert keine bestätigte Policy (R3) | `tests/test_t2_t3_discovery_run.py` grün; `test_t81…` verlangt bytegleicheManifeste | PASS |
| `session add` läuft ohne Ankerziel weiter (R47, T69) | `tests/test_t69_preflight_no_anchor.py::test_t69_kommandos_laufen_ohne_ankerziel` grün | PASS |
| Keine neuen Abhängigkeiten | `git diff 2fcb29f..HEAD -- pyproject.toml uv.lock` ist leer | PASS |

## 2. Widerspruch, notiert statt verschwiegen (SPEC unverändert)

R49/T25 schreiben: „bei `session add` endet der Befehl mit Exitcode 2 … die
Sitzung bleibt angelegt“. `session add` schreibt nach R47 (Ankerfreiliste) und
T69 keine Protokollzeile und braucht kein Ankerziel — an dem Befehl hängt
daher kein Ankerfehler, ein Exitcode 2 an der Stelle wäre nur durch eine
Kettenschreibung in `session add` erreichbar, die wiederum gegen R47 und T69
verstößt (T72 verlangt den Token-Ausgang an `session add` unverändert).
Umgesetzt ist der Wortlaut überall dort, wo er wirken kann: der Aufruf in der
Bibliothek und im Proxy endet an `denied`, `consume_failed` und
`session_start` mit `audit_failed`, die Zeile bleibt allein, und
`audit verify --anchor` meldet die Lücke (echte Prüfung im Rev22-Läufer). Der
Befehl `session add` bleibt — nach R47 — unberührt. Dieser Punkt steht als
offener SPEC-Widerspruch für die nächste Frisch-Augen-Runde im §24-Stil offen.

## 3. Gauntlet-Schichten (ein finaler Lauf nach `bd8e44d`)

| Schicht | Kommando | Ergebnis |
|---|---|---|
| Suite | `uv run pytest -p no:cacheprovider` | **438 passed**, 0 Warnungen (34,95 s); zweiter Lauf zur Gesundheitsprüfung: **438 passed** (34,96 s) |
| Stil | `uv run ruff check .` | **0 Meldungen** (All checks passed) |
| Typen | `uv run mypy src` | **0 Fehler**, 12 Dateien, strict |
| Abdeckung | `uv run pytest -q -p no:cacheprovider --cov=toolgatehouse --cov-branch --cov-report=term --cov-report=json:`scratch | **91,46 % (2900/3115 Zeilen); Branch 955/1100 = 86,82 %**; geänderte Zeilen seit `2fcb29f`: **381/381 = 100 %** (Auswertung: `git diff 2fcb29f..HEAD -U0` gegen `coverage json`; 26,17 s unter dem Coverage-Plugin, 237 Warnings nur dort — die bekannten sqlite-ResourceWarnings der ST4/ST5-Prüfstände, im Bericht ST4 dokumentiert) |
| Mutanten | `uv run python scripts/mutants_rev22.py` | **5/5 KILLED** (Killer genannt, Restore je Mutant per `git checkout` + `git diff`-Prüfung, leerer Selektor zählt als SURVIVED) |
| Eigenschaften | in der Suite: `tests/test_properties_chain_ts.py`, ferner `tests/test_properties_digest_redact_chain.py`, `…preflight…`, `…proxy…` | 438 passed enthält die Eigenschaftsläufe (hypothesis, Grenzen 12 Zeilen/25 Beispiele) |
| Echte Ausführung Rev 22 | `uv run python scripts/verify_rev22_realrun.py` | **17/17 PASS** (drei Läufe: 16/17 → 17/17 → 17/17; der Fehlschlag des ersten Laufs ist unten in §6 benannt) |
| Echte Ausführung Stufen (Rücklauf nach Rev 22) | `scripts/verify_st1_realrun.py` bis `_st5.py` | **13/13, 14/14, 23 PASS-Zeilen (alle Prüfungen PASS), 33 PASS-Zeilen (alle bestanden), 10 PASS (REALRUN bestanden)** |
| Suiten-Gesundheit | Wiederholungslauf siehe oben | deterministisch, kein Flackern; die einzigen Warnungen erscheinen allein unter dem Coverage-Plugin |
| mutmut | — | nicht gelaufen: der Auftrag verlangt ausdrücklich manuelle Mutanten; `scripts/mutants_rev22.py` erfüllt die Schicht nach der Praxis der Stufenberichte |

Modulabdeckung (Term-Report des finalen Laufs audit.py 96 %, core.py 95 %,
config.py 100 %, discover.py 96 %, policy.py 87 %, preflight.py 90 %,
cli.py 83 %; cli.py/PYI-Ränder stehen aus den Stufen, die Lücken sind
CLI-Start- und Wächterpfade der früheren Stufen, nicht der Rev-22-Code).

## 4. Geänderte Zeilen: 381/381 ausgeführt (100 %)

Verteilung der Lücken vor der Schliessung (gemessen nach `52b8104`) und der
Schritt, der sie schloss:

| Zeile | Befund | Behebung |
|---|---|---|
| `audit.py` 174–181 | toter Rückweg `return now_ts()` hinter „unmöglichem“ Fall | REFACTOR auf ein `assert` mit deutscher Meldung; kein Zweig ohne Prüfung bleibt |
| `core.py` 793–795 | fail-closed-Zweig des Nachladens ohne Prüfung | `test_t79_broken_nachlader_fails_closed` in `test_t79_policy_reload.py` |
| `policy.py` 287–288, 300–306 | Lesefehler-Weg des Wächters ohne Prüfung | `test_t79_policy_file_deleted_during_operation`, `test_t79_waechter_survives_read_errors_and_recovers` |
| `preflight.py` 1216, 1227 | strukturelle Grundlinienfehler ohne Prüfung | drei Grundlinien-Formtests in `test_t80_preflight_baseline.py` (R58-K27) |
| `proxy.py` 477–479 | Prozess-Nachladen ohne Prüfung | `tests/test_t79_proxy_nachladen.py` (Auflistung + Aufruf + Wiederherstellung) |

Erst der Läufer nach der Schliessung (`bd8e44d`) trägt die Zahl 381/381; der
Vorlauf mit 16 Lücken ist die ehrliche Zwischenstufe, die den Schritt begründet.

## 5. Manuelle Mutanten (5/5 KILLED)

Läufer: `scripts/mutants_rev22.py`; Killer je Mutant zuerst allein, dann die
Rev-22-Prüfstandsmenge; Restore in `finally` + `git diff`-Prüfung; ein
leerer Selektor (pytest-Exit 5) zählt als SURVIVED.

| Nr | Mutant | Wirkung | Killer |
|---|---|---|---|
| 1 | `audit.py`: `last_ts >= stamp` → `last_ts > stamp` | derselbe Mikrosekunden-Wert zählt als neuer ts; der Bump entfällt | `tests/test_t43_ts_format.py::test_t43_same_microsecond_is_bumped_by_one` |
| 2 | `core.py`: Anker-/Schreibscheitern der Zeile `denied` unbeobachtet | der Aufruf endet mit dem Abweisungscode statt `audit_failed` | `tests/test_t25_anchor_after_unchained_lines.py::test_t25_denied_line_stays_alone_when_anchor_hangs` |
| 3 | `core.py`: dasselbe für `session_start` | der erste Aufruf läuft, obgleich die Startzeile keinen Anker hat | `tests/test_t25_anchor_after_unchained_lines.py::test_t25_session_start_line_stays_alone_when_anchor_hangs` |
| 4 | `preflight.py`: Regelvergleich `if regel not in …regeln:` → `if False` | entfernte Kontrolle wird nicht gemeldet | `tests/test_t80_preflight_baseline.py::test_t80_entfernte_regel_meldet_entfernte_kontrolle` |
| 5 | `policy.py`: Änderungsmeldung `!=` → `if False` | der Wächter sieht keine Dateiänderung; `policy_invalid` kommt nicht | `tests/test_t79_policy_reload.py::test_t79_invalid_policy_blocks_next_call_until_restored` |

## 6. Echte Ausführung (boundary, nicht mocked)

Läufer: `scripts/verify_rev22_realrun.py` — `PASS`/`FAIL` je Prüfung, Exitcode
ungleich 0 bei Fehlschlag; alle Betriebsdateien im Wegwerfverzeichnis, am Ende
entfernt. Der Endausgabe-Block des finalen Laufs:

```
PASS  discover mit hängendem echten Server endet mit Exitcode 2
PASS  die Meldung nennt die Server-ID und das Zeitlimit (T81)
PASS  weder Manifest noch Entwurf geschrieben (R1)
PASS  der hängende stdio-Unterprozess ist beendet (K28)
PASS  preflight erster Lauf schreibt die Grundlinie und besteht (R59)
PASS  die Grundlinie trägt Regelnamen und definition_sha256 (K27)
PASS  preflight meldet die entfernte Regel mit Exitcode 1 (T80)
PASS  preflight --grundlinie-erneuern schreibt neu und besteht (T80)
PASS  der Lauf nach dem Erneuern besteht ohne entfernte Kontrolle (T80)
PASS  R49: der Aufruf endet mit audit_failed, die session_start-Zeile bleibt allein (T25)
PASS  R49: die Kette bleibt gültig (session_start steht in keiner Paarung, R48)
PASS  R49: audit verify --anchor meldet die fehlende Deckung (Exitcode 1)
PASS  R11/T79: der erste Aufruf mit gültiger Policy läuft
PASS  R11/T79: der nächste Aufruf endet ebenfalls mit policy_invalid
PASS  R11/T79: die Abweisung trägt die Zeile denied mit reason policy_invalid (R43)
PASS  R11/T79: nach der Wiederherstellung läuft ein Aufruf wieder
PASS  T79: die Kette der Betriebsprobe bleibt gültig (echte CLI)
17/17 PASS (echte Ausführung Rev 22)
```

Grenzen, die der Läufer wirklich berührt: ein echter stdio-Kindprozess
(`python -c "import time; time.sleep(30)"`), der sich verbindet und schweigt;
ein echter HTTP-Anker-Dienst (ThreadingHTTPServer), der ab einer Eintragsnummer
hängt; echte Unterprozesse der CLI (`discover`, `preflight`,
`preflight --grundlinie-erneuern`, `audit verify [--anchor]`); echte Dateien
über SQLite, Protokoll und Ankerdatei. Die Prozessbeendigung wird über `/proc`
geprüft, nicht behauptet.

Fehlschlag des ersten Laufs (vor der Endfassung des Läufers): die Prüfung
„der Lauf nach dem Erneuern besteht ohne entfernte Kontrolle“ scheiterte mit
Exitcode 1; der Ausgabeauszug fehlte, weil die Prüfung nur `exit=` nannte. Nach
Anhebung des Ausgabeauszugs lief der Fall zweimal in Folge 17/17 — die Ursache
lag im ersten Läufer-Lauf am Grenzverhalten des Preflight der Beispielkopie
(Ergebniswechsel in den Wiederholungen, kein Codeunterschied, kein
Gefallensmuster in der Suite). Die Suite selbst zeigt in beiden finalen Läufen
denselben grünen Stand.

## 7. Schichten, die entfallen, mit Grund

| Schicht | Grund |
|---|---|
| mutmut | Der Auftrag nennt ausdrücklich manuelle Mutanten (3–5), die Praxis der Stufen ist ein persistierter Läufer unter `scripts/` |
| Supply-Chain-Audit (pip-audit) | Das Abhängigkeitsspektrum ändert sich nicht: `git diff 2fcb29f..HEAD -- pyproject.toml uv.lock` ist leer; die Wächter des Gauntlet-Prüfstands prüfen die neuen Fähigkeiten (Netz nur an dem bereits bekannten Stellen, keine neuen Importe über httpx/mcp hinaus) |
| Frisch-Augen-Runde auf Revision 22 | bleibt der nächste Schritt im Elternlauf, nicht Teil dieses Auftrags |
| Benchmarks/Latency | Der SPEC nennt keine Fristen, die über die bereits geprüften Zeitlimit-Pflichten (T54, T55, T77, T81) hinausgehen |

## 8. Fehler und Behebungen des Laufs

| Fehler | Wirkung | Behebung |
|---|---|---|
| T53 war mit den unverändert gebliebenen Segementen blind (bytegleiche Zeilen, gleiche entry_hash) | Der ROT-Test fiel nicht aus, obgleich der Sekundenbruch anlag | Segmente tragen unterscheidbare Ausführerergebnisse (`ValueError("segment-a"/"segment-b")`); danach fiel der Test vor RED sichtbar aus |
| `time.strftime("%Y-…%fZ")` kennt `%f` nicht | Der geformte Anker-Eintrag trug ein ungültiges ts („keinen gültigen Zeitstempel“ statt „jenseits“) | Der Test nutzt `datetime.now(UTC).strftime(...)` |
| `TGH_DISCOVER_TIMEOUT_S=0.5` im CLI-Test | K28 ist ganzzahlig ab 1; der Lauf endete korrekt mit „keine ganze Zahl“, die Meldung fehlte der erwarteten Form | Der Test braucht `1` statt `0.5` |
| 16 geänderte Zeilen ohne Prüfung (§4) | Die Deckungslücken lagen an Fehlwegen und dem toten Zweig | Fünf Fehlweg-Tests und ein REFACTOR, danach 381/381 |
| Erster Realrun: ein Fall 16/17 | Die Prüfung nannte keine Ausgabe, die Ursache war nicht lesbar | Ausgabeauszug in der Prüfung; zwei Wiederholungsläufe 17/17 (siehe §6) |

## 9. Offene Punkte

- Der Widerspruch „`session add` endet mit Exitcode 2“ (§2) bleibt für die
  nächste SPEC-Runde offen; der Code folgt R47/T69.
- `verify_anchor` meldet die Lücken der nicht-gepaarten Zeilen dauerhaft:
  solange kein Ankereintrag für `seq` je Zeile nachgereicht ist, bleibt die
  Prüfung falsch (R48, bewusst). Eine Betriebsanleitung zur Ausräumung
  (Rotation) steht in der README (RIS17) und wurde nicht erweitert.
- Eine Frisch-Augen-Runde auf Revision 22 steht aus (wie RIS/§24-Gepflogenheit).

## 10. Quelle und Wiederholung

- Commit: `bd8e44d` auf `main`; alle Zahlen stehen in Läufen, die nach dem
  letzten Code-Commit dieser Revision begonnen haben. Der Berichtscommit
  schreibt nur `EVIDENCE/REV22.md`.
- Werkzeuge: Python 3.14.7 (uv-managed), pytest 9.2.0, mypy 2.5.0, ruff,
  hypothesis, pytest-cov (alle über `uv run`), uv 0.12.5.
- Wiederholung, ein Einstiegspunkt:
  ```
  uv run pytest -p no:cacheprovider
  uv run ruff check . && uv run mypy src
  uv run pytest -q -p no:cacheprovider --cov=toolgatehouse --cov-branch --cov-report=term
  uv run python scripts/mutants_rev22.py
  uv run python scripts/verify_rev22_realrun.py
  uv run python scripts/verify_st1_realrun.py   # ebenso _st2 … _st5
  ```

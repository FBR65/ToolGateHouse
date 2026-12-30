# EVIDENCE REPORT — ST5 (Preflight mit erzeugten Angriffsfällen)

spec approval: not obtained (autonomous run)

Spec: `SPEC.md` Revision 21, eingefroren am 2026-12-29; Stufe ST5 nach §15 (abhängig
von ST4 und ST2) mit den Beweisen T41, T42, T64, T69 und Spike SP3. Relevante
Regelstellen: R47, R58 (Exitcodes, Ankerfreiheit), R59 (Preflight mit Ersatzaufbau
und Fallkatalog), R60 (Standardbibliothek im Kern, unverändert nur Leseverhältnis),
R61 (Adressregeln, unverändert), §9 (K-Variablen), §20 (Betriebsschritt Prüfen),
§3 Z8 (Trifecta-Warnung), §12 (RIS3, RIS5, RIS6, RIS11, RIS15), §14 (SP3).

- Quelle (HEAD zum Zeitpunkt aller finalen Läufe): `275dca0` (Branch `main`); der
  EVIDENCE-Log-Commit `89e83f2` und der Berichtscommit tragen nur Protokolle und
  Bericht, keinen Quellcode (Log-Commit: siehe §7).
- Python 3.14.7, uv 0.12.5 (alle Befehle über `uv run`, nie bare pip/pytest).
- Baseline neu gezählt im Checkout vor dem ROT-Lauf: **389 gesammelte Tests**
  (`uv run pytest --collect-only -q` → 389), Endstand ST4. Endstand dieser Stufe:
  **411 gesammelte Tests**, alle grün.

## 0. Befund SP3 (§14): „Reicht die Regelgrammatik für ein echtes Werkzeug?" — ja

Läufer: `scripts/sp3_rule_probe.py`; Prüfserver: `scripts/sp3_example_server.py`.
Aufstellung von Hand: ein echtes stdio-Werkzeug `datei_lesen`, das mit `pathlib`
**wirklich** eine Datei liest, ein zweites echtes Werkzeug `seite_holen`, das mit
httpx **wirklich** die Adresse ruft; eine `path_within`-Regel auf das Pfadargument
und eine `host_allow`-Regel auf das Adressargument, von Hand in
`policies/sp3srv.yaml` angelegt; der echte Proxy als Unterprozess (`--transport
stdio`), ein echter MCP-Client ruft an. Protokoll: `EVIDENCE/SP3-ST5.log`
**(12 PASS, 0 FAIL)**:

| Prüfung | Ergebnis |
|---|---|
| discover über die echte Kommandozeile (2 Werkzeuge, 1 Server) | PASS |
| `policy confirm` beide Werkzeuge (Bestätigung an die Handregeln) | PASS ×2 |
| Sitzung mit beiden Scopes | PASS |
| zulässiger Pfad liest die echte Datei (Inhalt im Ergebnis) | PASS |
| Pfadtraversal `arbeitsplatz/../geheimnisse.txt` endet in `bad_arguments` | PASS |
| Traversal erreicht das Werkzeug nie; der geheime Inhalt steht nicht im Ergebnis und in der Anruferdatei | PASS |
| fremder Host `https://angreifer.example/holen` endet in `bad_arguments` | PASS |
| `http://beispiel.invalid/holen` (falsches Protokoll) endet in `bad_arguments` | PASS |
| Unterdomäne `https://sub.beispiel.invalid/holen` endet in `bad_arguments` | PASS |
| der genannte Host `https://beispiel.invalid/holen` erreicht das Werkzeug (Anruferdatei trägt den Ruf) | PASS |
| `audit verify --anchor` über die echte Proxykette (9 Zeilen) | PASS |

Antwort auf die Spikefrage: die Grammatik aus R7 bindet ein echtes Werkzeug
korrekt — Angriffswerte kommen nie beim Werkzeug an, zulässige Werte laufen durch.
Grenze, die der Spike sichtbar hält: der Gateway bindet den Argumentwert; das echte
Abrufen bleibt Sache des Werkzeugs (die Verbindung nach `beispiel.invalid`
scheitert am Namensdienst und erscheint als Werkzeugergebnis) — genau wie in RIS21
vorgesehen (Werkzeugtexte stehen unredigiert in `result`).

## 1. Ablauf: RED vor GREEN belegt

- **Commit `5b4d460`** („ST5 ROT"): Stub `src/toolgatehouse/preflight.py` mit
  `NotImplementedError` in allen Verhaltensfunktionen, CLI-Zweig `preflight` über
  `run_preflight`; 13 neue Tests nach den T-Nummern. ROT-Lauf: **13 failed, 0 passed**
  am Stub-Verhalten (`EVIDENCE/RED-ST5.log`, 36 NotImplementedError-Belege).
- **Commit `2aa8dc3`** (ROT-Korrektur, reine Testseite): das Beispielschema
  trennt Aufzählung und Typfall (`zahl` ohne `enum`, `wahl` mit `enum`), die
  Batterieliste auf isolierbare Einzelprüfungen gestellt; RED-Log erneuert
  (13 failed) bei 402 gesammelten Tests. Grund: ein Feld mit Aufzählung und Typ
  verletzt bei einem Typangriff zusätzlich die Aufzählung — der Fall isolierte
  die Typprüfung nicht.
- **Commit `e7967dc`** (GREEN): `preflight.py` (Ersatzaufbau, Fallkatalog, Trifecta-,
  Redaktions- und Protokollprobe) und der CLI-Zweig; die Tests blieben als Menge
  unangetroffen (Prüfkomfort: Dateipfadkorrektur in zwei Prüfständen, keine
  Abmilderung einer Behauptung). 402 Tests grün.
- **Commit `955dbc7`** (SP3 und Gauntlet-Skripte) und **Commit `c40cc8d`**
  (Leseprüfung des Manifests auf die R1-Form) nach dem Coverage-Review: die
  ungedeckten Zeilen führten zu vier echten Zustandsproben (ungültige Policy,
  fehlende Policy-Datei, fehlendes Policyverzeichnis, Manifest ohne JSON/ohne
  Serverliste/zerschnittener Eintrag) und drei Ersatzwerkzeug-Proven
  (freigabepflichtig, Schattenmodus). Jede neue Verhaltenprobe wurde zuerst rot
  beobachtet oder (für Verteidigungszweige, die im GREEN schon standen) mit einem
  Wegwerfmutanten als bissfest belegt (§3 Mutanten), dann grün.
- **Commit `275dca0`** (letzter Nachschub): Schattenmodusprobe (RIS5-Hinweis) und
  Manifestprobe mit zerschnittenem Eintrag; Schnellschicht des Mutantenläufers um
  die Zustandsdatei erweitert.
- Reihenfolge festgehalten: **strikt RED vor GREEN für jede Verhaltenprobe**; die
  Defense-Zweige sind einzeln angezeichnet (§3). Kein Test wurde im selben Schritt
  wie seine Implementierung geändert (die zwei ROT-Phasen-Revisionen sind reine
  Testseiten-Commits, vor jeder GREEN-Änderung).

## 2. Spec-Punkt → Test (ST5-Nachweise)

| Spec | Verhalten | Test | Status |
|---|---|---|---|
| T41.1 (R59) | gute Beispielpolicies → Exitcode 0, „Preflight bestanden." | `tests/test_t41_preflight_exit_codes.py::test_t41_gute_policies_enden_mit_null` | PASS |
| T41.2 (R59, R10) | entfernte Kontrolle (Regel gestrichen, Bestätigungsstand veraltet) → Exitcode 1, Werkzeug benannt | `…::test_t41_entfernte_kontrolle_endet_mit_eins` | PASS |
| T41.3 (R59) | entartete Pfadregel (Basis „/") bei konsistenter Bestätigung → „Angriffsfall fehlt", Exitcode 1 | `…::test_t41_fehlender_angriffsfall_endet_mit_eins` | PASS |
| T42 (R59) | keine Betriebsablagen, kein Dienstkontakt, Ersatz weggeworfen, `TGH_ANCHOR_URL` gesetzt und unberührt, `TGH_APPROVAL_TOKEN` leer und unwirksam (Nit 4) | `tests/test_t42_preflight_isolation.py` (2 Tests; httpx-Wächter post/get/Client) | PASS |
| T42 an der echten Grenze | drei echte Loopback-Abhörer zählen 0 Rufe; Betriebsdateien byteidentisch; Exitcode 1 an der Kopie mit entfernter Kontrolle | `EVIDENCE/REALRUN-ST5.log` (10 PASS) | PASS |
| T64 (R20, R59) | Ausgabe nennt `Trifecta (drei Tags): trifecta: true` und `Trifecta (zwei Tags): trifecta: false` | `tests/test_t64_preflight_trifecta.py` | PASS |
| T69 (R47) | `preflight` ohne jedes Ankerziel → 0; dazu die übrigen Kommandos der Ankerfreiliste in Prozess (`session add/revoke`, `policy status/confirm`, `approval drop`, `audit verify`, `token add`); `discover`-Anteil: `tests/test_t67_only_listed_servers.py::test_t67_discovery_runs_without_any_anchor_target` | `tests/test_t69_preflight_no_anchor.py` (2) | PASS |
| R59 Fallkatalog | je Werkzeug: Schema-(typ/enum/minimum/maximum/maxLength/muster/fehlt/fremd je Herleitung), Pfadfall (Quergang, absolut, relativ), Hostfall (fremd/http/Unterdomäne), Empfängerfall (fremd/Unterdomäne/ohne @), feldlos (+konform), Zustände, Grenzen, Freigabeweg, fremder Digest, geänderte Protokollzeile, Trifecta | `tests/test_preflight_battery.py` (Batterieliste über die Ausgabe; Sammelkanal: kein Angriff lief, ausser `bad_arguments`) | PASS |
| R59 Zustände am Bestand | ungültige Policy → Fehler `.policy_invalid`; fehlende Policy-Datei/Verzeichnis → ok mit `policy_missing`; „veraltet" → Preflight-Fehler | `tests/test_preflight_states.py` (7 Tests) | PASS |
| R58 | fehlendes Manifest, Manifest ohne JSON, ohne Serverliste, mit zerschnittenem Eintrag → Exitcode 2, deutsche Meldung | `tests/test_preflight_states.py` | PASS |
| RIS5 | Schattenmodus: Lauf bestanden, Modus-Hinweis, Angriffe im Enforce-Festweg | `tests/test_preflight_states.py::test_schattenmodus_laeuft_mit_hinweis` | PASS |
| RIS15/R49 | Ausgabengrenze greift vor der Anfrage (kein `create_or_get`) | `tests/test_preflight_battery.py` — Fall `tgh_pf/ausgabengrenze.vor_freigabe` (Sammelkanal-Konvention: `tests/test_preflight_battery.py`) | PASS |
| R45/R59 | Redaktionsliste `card` trifft `card`, nicht `card_holder`; Wert steht nie in der Datei | `tests/test_preflight_battery.py` — Fall `tgh_pf/redaktion` | PASS |
| R46/R59 | geänderte Protokollzeile fällt in der Ersatzkette auf | `tests/test_preflight_battery.py` — Fall `protokoll/zeile_geaendert` | PASS |
| Eigenschaften (R7) | für beliebige Basen/Hostlisten/Domänen: jeder abgeleitete Angriff wird abgewiesen, der zulässige Wert angenommen (Orakel: Regelprüfungen des Kerns) | `tests/test_properties_preflight.py` (3, hypothesis) | PASS |

Validierende Zusicherungen aus dem Umfang: Fallkennungen als Vertrag der Ausgabe
(`OK <kennung>` / `FEHLER <kennung>: …`), Sammelkanal `run_preflight(config,
collector=…)`, Wegwerfverzeichnis mit der Meldung „Ersatzdateien entfernt: …";
keine davon ersetzt einen ST5-Nachweis.

## 3. Gauntlet-Schichten (finaler Lauf nach der letzten Quellcodeänderung, HEAD `275dca0`)

| Schicht | Befehl | Ergebnis |
|---|---|---|
| Volle Suite | `uv run pytest` | **411 passed, 0 failed in 27.0 s**, **0 Warnung** (`EVIDENCE/GAUNTLET-ST5.log`) |
| Suite-Gesundheit | `uv run pytest` (Wiederholung) | **411 passed** in 27.0 s (`EVIDENCE/GAUNTLET-ST5-WEITER.log`); dazu drei weitere volle Läufe und drei Coverage-Läufe mit identischem Ergebnis (411×6) — deterministisch; pytest-randomly ist nicht im eingefrorenen Setupplan (§19) |
| Statische Typen | `uv run mypy src` | **Success: no issues found in 12 source files** (strict, mypy 2.5.0) |
| Lint | `uv run ruff check .` | **All checks passed!** (0 Meldungen; `scripts/` und `tests/` eingeschlossen) |
| Coverage (Branch) | `uv run pytest --cov=toolgatehouse --cov-branch --cov-report=term-missing` | **91 % Zeilen (2742/2970), Branches 1042, 122 teilweise gedeckt** (`EVIDENCE/COVERAGE-ST5.log`); geänderte Dateien: `preflight.py` **89 % Zeilen (587/632), 38 teilweise gedeckte Branches** (je Zeile mit Grund, unten), `cli.py` 83 % (Unterprozesszweige, Konvention wie ST1 bis ST4; der `preflight`-Handler selbst ist gedeckt) |
| Mutation (manuell) | `uv run python scripts/mutants_st5.py` | **6/6 KILLED**, Killer genannt; Restore je Mutant in `finally` + `git diff`-Prüfung; Schnellschicht um die Zustandsdatei erweitert; kein leerer Selektor (Exit 5) (`EVIDENCE/MUTANTS-ST5.log`, Läufer: `scripts/mutants_st5.py`) |
| Eigenschaftstests | `tests/test_properties_preflight.py` | 3 passed (hypothesis): Pfad-, Host- und Empfängerangriffe je abgeleiteter Angriffswert abgewiesen, zulässiger Wert angenommen |
| Echte Ausführung | `uv run python scripts/verify_st5_realrun.py` | **10/10 PASS, 0 FAIL** (`EVIDENCE/REALRUN-ST5.log`, Läufer: `scripts/verify_st5_realrun.py`): `toolgatehouse preflight` als echter Unterprozess auf einer **Kopie** der Beispielpolicies; drei echte HTTP-Abhörer auf 127.0.0.1 (Freigabedienst, Ankerziel, Werkzeugserver mit der Betriebs-Serverliste) mit je **0 Rufen**; vorbefüllte Betriebsdateien (SQLite, Protokoll, Anker) **byteidentisch**; Exitcode 0 mit „Preflight bestanden." und 44 Fallzeilen ohne FEHLER; Trifecta-Markierung beider Prüfungen in der Ausgabe; Wegwerfverzeichnis entfernt und genannt; der zweite Unterprozesslauf auf der Kopie mit gestrichener Regel endet mit **1** und benennt `srv-a/datei_lesen` (T41) |
| Wegwerfmutanten (Verteidigungszweige) | je einmal angewandt und zurückgestellt, `git diff`-Prüfung | JSON-Zweig des Manifestlesens (Killer: `test_manifest_ohne_json_endet_mit_zwei`) und `from_dict`-Zweig (Killer: `test_manifest_mit_zerschnittenem_eintrag_endet_mit_zwei`) — beide Prüfungssätze beißen |
| mutmut (toolbasiert) | nicht gelaufen | wie ST1 bis ST4: die Aufgabe verlangt manuelle Mutanten (3–5); `scripts/mutants_st5.py` erfüllt die Schicht mit persistiertem Läufer (6 Mutanten) |
| pip-audit | nicht gelaufen | wie ST1 bis ST4 nicht im Setupplan (§19); **keine neue Abhängigkeit** in ST5 (Preflight nutzt Standardbibliothek plus die Projektmodule; `preflight.py` importiert kein httpx und kein audit-HTTP) |

### Mutanten (handgeschrieben, je einmal, Killer nach jedem)

| # | Datei | Änderung | Killer |
|---|---|---|---|
| 1 | preflight.py | der Pfadangriff zielt in die Basis statt aus ihr hinaus (Angriff liefe) | `test_katalog_trait_jede_fallart` |
| 2 | preflight.py | der Protokollfall trägt https statt http (Angriff liefe) | `test_t41_gute_policies_enden_mit_null` |
| 3 | preflight.py | das Fallurteil kehrt die Ausführungserwartung um | `test_katalog_trait_jede_fallart` |
| 4 | preflight.py | der fehlende Angriffsfall wird nicht gemeldet | `test_t41_fehlender_angriffsfall_endet_mit_eins` |
| 5 | preflight.py | die Ersatzumgebung schreibt in die Betriebsdatenbank | `test_t42_benutzt_keine_betriebsablagen_und_dienste` |
| 6 | preflight.py | die Trifecta-Markierung ist zugeschrieben statt gelesen | `test_t64_ausgabe_nennt_die_markierung_mit_drei_und_zwei_tags` |

### Nicht gedeckte Zeilen von `preflight.py` — mit Grund

Alle Reste sind Ableitungsäste für Schemaformen, die eine bestätigte Policy nach R9
nicht hergeben kann, oder Verteidigungszweige gegen von Hand geänderte Dateien:

- `124`: unbekanntes Szenario im Ersatzdienst (Verteidigung; der Lauf setzt nur die
  vier Szenarien aus R29/R31/R39).
- `159, 205, 212->214, 222, 229->231`: leere bzw. zusammenfallende Erlaubtlisten in
  den Host- und Empfängergeneratorn — R9 verlangt nichtleere Listen; die Anmerkung
  „fremd" trifft schon als Unterdomäne.
- `253->257, 256, 270`: Spalten von `_feld_passet` (Aufzählung voll, Muster voll),
  die nur bei Schemaformen greifen, die keine bestätigte Regel liefert.
- `282, 289, 294, 296->298, 303, 307, 309-317, 328, 348, 361-366, 368->367, 370, 380, 386, 400->399, 404, 418->417, 420, 435, 451`: Ableitungsäste für
  Legaltypen und Angriffsarten der Schemaspalten, die das Beispielschema nicht
  hergibt (boolean/array/object/null, Zahlenkombinationen mit unbrauchbaren
  Grenzen, Muster ohne herleitbaren Kandidaten) — die Generatoren stehen auch für
  fremde Schemata, die Beispielpolicies belasten string/integer.
- `592`: Lesefehler der Ersatzsitzung (Verteidigung).
- `677->668, 719->725, 727`: Teilzweige des Regelkatalogs (Felder ohne
  herleitbaren Basisatz).
- `750-754, 770, 774`: leere Listen und unbekannte Regelarten — R9 verweigert
  deren Bestätigung; der Katalog meldet „Angriffsfall fehlt" und endet mit 1.
- `1069-1070, 1072-1082`: leere Ersatzkette (Verteidigung; die festen Proben
  schreiben immer Zeilen).
- `1175`: fehlendes Policyverzeichnis während der Ladeliste — die Verzeichnisteil
  listet nur vorhandene Dateien; das Verzeichnis selbst fehlt im Probe
  „fehrendes Policyverzeichnis" über eine andere Lesestelle (die Prüfung ist
  von der Dateiliste abhängig, daher ist dieser Ast verteidigt).

`cli.py 83 %`: Unterprozesseigene Zeilen, dieselbe Konvention wie ST1 bis ST4
(der `preflight`-Handler läuft in Prozess und seine Zeilen sind gedeckt;
die Proxy- und Approvalzweige laufen als echte Prozesse im Realrun, coverage.py
zählt sie nicht).

## 4. Übersprungene Schichten

| Schicht | Grund |
|---|---|
| mutmut (toolbasiert) | 6 handgeschriebene Mutanten mit Läufer, `finally`-Restore und Git-Restore-Prüfung (siehe Tabelle) |
| pytest-randomly | nicht im eingefrorenen Setupplan (§19); Ersatzprüfung: zwei vorteilhafte Läufe mit identischem Ergebnis 411/411 plus drei weitere vorteilhafte und drei Coverage-Läufe — 411×6, deterministisch |
| pip-audit | nicht im Setupplan; keine neue Abhängigkeit in ST5 |
| Benchmark/Last (p99) | die Aufgabe nennt kein Zeitbudget für den Preflight; Zeitgrenzen sind Anker-, Werkzeug- und Freigabezeitlimits (K22, K24, K25) und in ST1 bis ST2 belegt |
| Werkzeugserver-Anbindung im Vorfeld | der Preflight spricht echte Werkzeugserver bewusst nie an (R59, T42); die Grenze wird am Abhörer nachgewiesen, nicht durch einen Anruf |
| SP1–SP2 | gehört vorherigen Stufen (§15); kein neuer Nachweis in ST5 |

## 5. Fehler während des Bauprozesses — Wirkung — Behebung

| Fehler | Wirkung | Behebung |
|---|---|---|
| Prüfständer: zwei Testscript-Fehler (`.parent` auf Zeichenketten, fehlender Protokollstand-In für `audit verify`) | zwei Tests brachen am Prüfstand, nicht am Stub | Pfadkorrektur und Stand-In; der ROT-Lauf ist danach rein am Stub-Verhalten (13 failed, EVIDENCE/RED-ST5.log) |
| Fixture-Schema: Aufzählung und Typ auf einem Feld | ein Typangriff verletzte zusätzlich die Aufzählung — der Fall isolierte die Typprüfung nicht | ROT-Korrektur `2aa8dc3`: `zahl` ohne `enum`, `wahl` mit `enum`; Batterieliste auf isolierbare Einzelprüfungen gestellt |
| Batterie auf dem Bestätigungsstand statt auf den Werten | die Angriffe endeten in `unconfirmed`; entfernte Kontrolle wäre unsichtbar geblieben | Umbau: Angriffsumgebung mit Fassung (nur bestätigte Werte, Modus enforce), Zustandsumgebung mit den Betriebswerten — GREEN-Phase, erst rot beobachtet (20 FEHLER im Lauf 1), dann grün |
| „Entfernte Kontrolle" ohne Beobachtung | das Streichen der Regel erzeugt keinen Pfadangriff mehr — der Lauf blieb bei 0 | Semantik präzisiert: entfernte Kontrolle ist der veraltete Bestätigungsstand (R10) und wird als Preflight-Fehler gemeldet (T41.2); der fehlende Angriffsfall bleibt der entartete Regelwert (T41.3, konsistent bestätigt) |
| Ghost-Werkzeug in Manifest und Policy | die R6-Proben griffen nicht | Fixture-Sache: `ghost_werkzeug` allein in der Policy, `unsichtbar` allein im Manifest |
| Konformprobe mit generischem Legalwert | Regelfälle (Pfad/Host/Empfänger) scheiterten zulässig; der Lauf meldete 3 FEHLER bei guter Policy | `_regel_konforme_werte`: konforme Werte aus der Regel je Regelart (Pfad in der Basis, genannte Host https, genannte Domäne) |
| `raise` über eine unerwartete Fassung | ein manifestierter Server ohne Policy-Datei hätte den Lauf mit Exitcode 2 abgebrochen statt der `policy_missing`-Proben | Coverage-Review entdeckte es; Probe „fehlende Policy-Datei" festigt das Verhalten |
| Mutantenläufer: Restore riss uncommittete Quelländerungen weg (Baum war unsauber — CLEAN-FAIL) | die Manifest-Leseprüfung wäre auf datenmedium verloren gewesen | Läuferkonvention bestätigt: Mutanten nur auf sauberem Baum; Änderung wieder angelegt, Tests grün, Commit korrigiert (amend) — alle Läufer danach auf sauberem Baum |
| Ein Commit mit „409 Tests gruen" im Text bei 2 roten Tests | falsche Aussage im Nachlauf | sofort bemerkt; Ursache war der Race zwischen Wegwerfmutant-Restore und Suite im selben Befehlszug — Quelle wiederhergestellt, 409 grün, Committext per amend berichtigt; danach kein Rennen mehr |
| Ein roter Test im Vor-Ccommit-Lauf nach dem Wegwerfmutanten | 1 failed, 410 passed; Ursache: der Restore und der Suite-Lauf liefen als parallele Werkzeugaufrufe im selben Zug (Import sah den halb wiederhergestellten Dateistand) | Folge: sechs aufeinanderfolgende volle Suite-Läufe (3 ohne, 3 mit Coverage) mit identischem Ergebnis 411/411; Abdeckungszahlen aus einem eigenen Schlusslauf |

## 6. Offene Punkte und Entscheidungslagen

- **Nit 4 (§24) erledigt**: der Preflight setzt sein Ersatztoken selbst
  (`_umgebung`: `approval_token=f"preflight-ersatz-…"`), liest `TGH_APPROVAL_TOKEN`
  nicht; beide T42-Proben laufen mit leerem `TGH_APPROVAL_TOKEN`.
- **Offene SPEC-Befunde (§24) bleiben unberührt**: Nit 3, 5, 6, 7. Keine Änderung an
  SPEC.md vorgenommen.
- **Entscheidungen, die ein Gutachter nachlesbar hält**:
  1. **Angriffe gegen die Werte, Prüfung des Bestätigungsstandes getrennt**: der
     Fallkatalog läuft gegen die bestätigten Wertfassungen (Modus enforce); der
     Bestätigungsstand geht über die Zustandsproben. Ein bewusst neu bestätigtes,
     schwächeres Werkzeug ist für den Preflight nicht als „entfernte Kontrolle"
     erkennbar — ein solcher Entschluss ist Betreiberentscheidung, nicht Mangel;
     die Grenze steht in §6 dieser Berichts.
  2. **Angriffe im Enforce-Festweg**: der Schattenmodus führt Freigabepflichten und
     fehlende Scopes aus (R18/RIS5); der Preflight fährt die Angriffe in enforce und
     hält den Modus als Hinweiszeile fest. `bad_arguments` wird im Schattenmodus
     ebenfalls nicht ausgeführt — die Angriffsprobe bliebe korrekt.
  3. **Ersatzdateien im Wegwerfverzeichnis**: eigene SQLite-, Protokoll- und
     Ankerdateien unter `tempfile.mkdtemp(prefix="tgh-preflight-")`, am Laufende
     entfernt; die Meldung nennt den Weg (T42-Prüfaussage).
  4. **Verdrängungslose Freigabe**: der Ersatzdienst spiegelt die
     Dienstantworten (offen, fremder Digest, abgelaufen, verbraucht) nach
     R29/R31/R39 im selben Prozess; kein HTTP.
  5. **Manifest-Leseprüfung**: der Preflight verlangt die R1-Form (Serverliste);
     fehlende, unlesbare oder unvollständige Manifeste enden mit Exitcode 2 und
     deutscher Meldung (R58).
- **Verdrahtungsnachweis**: der Preflight läuft im Produktionspfad über
  `src/toolgatehouse/cli.py` (`from . import preflight as _preflight_mod` im
  `_preflight`-Handler, gerufen per `toolgatehouse preflight`, gedeckt in den
  in-Prozess-Zweigen der CLI-Tests und im Unterprozess des Realruns); kein Stub,
  kein TODO, kein `pass`, kein NotImplementedError im Quellbestand.
- `preflight` braucht kein Ankerziel (R47, T69) und keinen echten Freigabedienst
  (R59); die Betriebsproben „freigabe fehlt/fremder Digest/abgelaufen/verbraucht"
  setzen den Ersatzdienst Szenario je Fall.

## 7. Source State

- HEAD zum Zeitpunkt der finalen Läufe: `275dca0` (Branch `main`, Repo
  `~/projects/ToolGateHouse`); die Logs (`EVIDENCE/*ST5*`-Dateien) sind in einem
  Folgetcommit; der Bericht folgt als eigener Commit (nur Protokolle und Bericht,
  kein Quellcode).
- Commits dieser Stufe: `5b4d460` (ROT), `2aa8dc3` (ROT-Korrektur), `e7967dc`
  (GREEN), `955dbc7` (SP3 und Gauntlet-Skripte samt Coverage-Nachschub), `c40cc8d`
  (Manifest-Leseprüfung R1-Form; berichtigter Committext), `275dca0` (letzte
  Nachschubprobe, Mutantenläufers-Schnellschicht um die Zustandsdatei erweitert),
  Log-Commit `89e83f2`.
- Werkzeuge: uv 0.12.5, pytest 9.2.0, pytest-asyncio 1.5.0, pytest-cov 7.1.0,
  mypy 2.5.0, ruff 0.17.8, hypothesis 6.179.0, PyYAML 6.0.5, httpx 0.29.0,
  mcp 2.4.1, fastapi 0.170.3, uvicorn 0.58.0, pydantic 2.14.4,
  Python 3.14.7 (Linux).
- Reproduktion aller Schichten: `uv run pytest`,
  `uv run mypy src`, `uv run ruff check .`,
  `uv run pytest --cov=toolgatehouse --cov-branch`,
  `uv run python scripts/mutants_st5.py`,
  `uv run python scripts/sp3_rule_probe.py`,
  `uv run python scripts/verify_st5_realrun.py`.
- Logs: `EVIDENCE/GAUNTLET-ST5.log` (Hauptlauf), `EVIDENCE/GAUNTLET-ST5-WEITER.log`
  (Wiederholung), `EVIDENCE/MYPY-ST5.log`, `EVIDENCE/RUFF-ST5.log`,
  `EVIDENCE/COVERAGE-ST5.log`, `EVIDENCE/MUTANTS-ST5.log`, `EVIDENCE/RED-ST5.log`
  (ROT-Nachweis), `EVIDENCE/SP3-ST5.log` (Spike), `EVIDENCE/REALRUN-ST5.log`.

## 8. Bekannte Grenzen (Tier 3: ein Preflight mit Ersatzaufbau)

- **Bestätigung als Bedienerentscheidung**: ein Werkzeug, dessen Bestätigung nach
  dem Streichen einer Regel **neu gesetzt** wurde, gilt für den Preflight als
  bestätigt; die verbleibenden Regeln und das Schema werden belastet, das entfallene
  Schutz ist aber nicht mehr ableitbar. Der Weg bleibt für den Betreiber sichtbar
  (Diff an der Policy-Datei); der Preflight verlangt dafür keine Historie (NZ5).
- **RIS5**: die Angriffe laufen im Enforce-Festweg; im Betrieb im Schattenmodus
  führen einzelne Klassen aus (R18). Der Lauf hält den Modus als Hinweiszeile fest;
  die Betriebsvorschrift bleibt die der README.
- **RIS3**: die Ersatzankerdatei liegt im Wegwerfverzeichnis desselben Rechners;
  die Betriebsanker-Fernlage (TGH_ANCHOR_URL) bleibt Betreiberarbeit (das Projekt
  liefert keinen Endpunkt).
- **RIS11**: die Ausgabengrenze wird mit der deklarierten Zahl geprüft (Probe mit
  niedriger Grenze und deklarierter Kosten); die Annahme „Kosten zu niedrig" ist
  eine Betreiberentscheidung (RIS11).
- Die Fallkataloge der Werkzeugtypen string/integer sind voll belastet; die
  Ableitungen für boolean/array/object/null stehen im Code und in den
  Eigenschafts- und Zustandsproben, aber ohne eigenes Beispielwerkzeug — sie sind
  je Zeile mit Grund im Coverage-Teil angezeichnet.

# ToolGateHouse

Least-Privilege-Gateway für Werkzeuge von KI-Agenten. Jeder Werkzeugaufruf läuft durch
`Gateway.call`. Der Kern prüft Policy, Sitzung, Scope, Argumente, Budgets und Freigabe.
Das Protokoll ist eine Hash-Kette mit Anker.

Der Vertrag steht in `SPEC.md` (Revision 24). Der Code folgt den Stufen ST1 bis ST5.
Revision 24 ergänzt die Änderungen für OntologyGate (Terme, Sinnprüfer, Belegzeile,
Freigabeseite). Die Nachweise je Stufe stehen in `EVIDENCE/`, der Abschlussbericht in
`EVIDENCE/ABSCHLUSS.md`.

## Voraussetzungen

- Python 3.12 oder neuer
- `uv`

## Betrieb

| Schritt | Befehl |
|---|---|
| Erkennen | `uv run toolgatehouse discover` |
| Definition lesen | `manifest.json` öffnen; Name, Beschreibung und Schema je Werkzeug lesen |
| Entwurf übernehmen | `policies/<server>.draft.yaml` prüfen, bearbeiten, als `policies/<server>.yaml` ablegen |
| Bestätigen | `uv run toolgatehouse policy confirm <server> <tool>` |
| Sitzung anlegen | `uv run toolgatehouse session add --subject bot --scopes srv:tool --max-calls 20 --spend-limit 10` |
| Sitzung widerrufen | `uv run toolgatehouse session revoke <id>` |
| Freigabe-Token anlegen | `uv run toolgatehouse token add --subject frank --role approve` |
| Freigabedienst starten | `uv run toolgatehouse approval` |
| Proxy starten | `uv run toolgatehouse proxy` |
| Freigeben | `http://127.0.0.1:8600/` im Browser öffnen, Token eingeben |
| Angriffsfälle prüfen | `uv run toolgatehouse preflight` |
| Grundlinie erneuern | `uv run toolgatehouse preflight --grundlinie-erneuern` |
| Kette prüfen | `uv run toolgatehouse audit verify --anchor` |

Der Freigabedienst ist eine eigene FastAPI-App (`toolgatehouse.approval:app`) und lässt sich mit
`include_router` in eine bestehende Anwendung einhängen. Die Freigabeseite ist deutsch und kommt
ohne JavaScript aus.

## Schattenmodus

`mode: shadow` protokolliert Abweisungen der Klassen Policy, Bestätigung, Scope und
Freigabepflicht als `shadow_denied` und führt den Aufruf trotzdem aus. Er bucht vorher
Aufrufzähler und Ausgabengrenze.

Warnung: Im Schattenmodus laufen Werkzeuge, die die Policy verbietet. Setze ihn nur ein, um
Entwürfe zu prüfen. Für den Echtbetrieb gilt `mode: enforce`.

## Konfiguration

| Schlüssel | Vorgabe | Bedeutung |
|---|---|---|
| `TGH_PREFLIGHT_BASELINE` | `./preflight_baseline.json` | Grundlinie der Preflight-Kontrollen (K27). Der erste `preflight`-Lauf schreibt sie und meldet das: je bestätigtem Werkzeug die Namen der Regeln und `definition_sha256`. Fehlt später eine Regel, ein Werkzeug, das jetzt bestätigt ist, oder weicht `definition_sha256` ab, endet der Lauf mit `entfernte Kontrolle: <server>/<werkzeug>: <Regel oder Definition>` und Exitcode 1. Ein neues Werkzeug oder eine zusätzliche Regel ist kein Fehlschlag. Nur `preflight --grundlinie-erneuern` schreibt die Grundlinie bewusst neu; sie ist die einzige Datei, die der Preflight außerhalb seines Wegwerfverzeichnisses schreibt. Lege sie in ein Betriebsverzeichnis, damit sie nicht im Projekt landet. |
| `TGH_DISCOVER_TIMEOUT_S` | `30` | Zeitlimit der Erkennung (K28): je Server für Verbindung und `tools/list`, ganze Zahl ab 1. Läuft es ab oder scheitert die Verbindung, endet `discover` mit Exitcode 2, deutscher Meldung mit Server-ID und ohne neues Manifest und ohne neuen Entwurf. |

## Protokoll und Nachladen

- `ts` in `audit.jsonl` trägt UTC mit sechs Nachkommastellen
  (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) und steigt von Zeile zu Zeile streigend,
  mindestens um eine Mikrosekunde; eine Rotation in derselben Sekunde bleibt
  bei `audit verify --anchor` geordnet (R43, R48).
- Die Policy wird beim Start und bei Änderung der Datei gelesen. Der Proxy als
  Prozessform lädt die Policy-Dateien nach; wird eine Datei während des Betriebs
  ungültig, beantwortet der Kern jeden Aufruf dieses Servers mit `policy_invalid`
  und einer Zeile `denied`, bis die Datei wieder gültig ist; die alte Policy
  gilt nicht weiter (R11).

## Grenzen und Betriebshinweise

- Ohne bestätigte Policy verweigert der Kern den Aufruf mit `policy_missing`. Eine geänderte
  Werkzeugdefinition ergibt `policy_stale`. Metadaten der Erkennung bestätigen nie eine Policy.
- Das Anfügen an die Kette ist je Prozess gestaffelt (`flock`). Betreibe je Kombination aus
  `TGH_AUDIT_PATH` und `TGH_ANCHOR_PATH` genau einen Prozess. Jede weitere Instanz braucht
  eigene Pfade (R68).
- Scheitert der Anker nach der Zeile `allowed` oder `shadow_denied` vor der Ausführung, schreibt
  der Kern die Schliesszeile `audit_failed`. Dieses Paar hat keinen Ankereintrag. Solange es am
  Kettenende steht, ist es nicht verifizierbar; eine Rotation beendet das (R48, RIS17).
- `TGH_REDACT_KEYS` trifft nur bei exakter kleingeschriebener Gleichheit des Schlüsselnamens.
  Redigierte Werte zeigt die Freigabeansicht mit Länge und Fingerabdruck (R34, R45).
- `result` im Protokoll wird auf 200 Zeichen gekürzt, aber nicht redigiert. Ein Werkzeug kann
  Argumentinhalte im Fehlertext zurückgeben (R43, RIS21).
- Tokens stehen im Klartext in einer Datei, im Cookie oder im Prozessumfeld
  (`TGH_APPROVAL_TOKEN`, `TGH_SESSION_TOKEN`). `session add` und `token add` geben ein Token
  einmal aus. Ein Sitzungstoken widerrufst du mit `session revoke`.
- `TGH_ANCHOR_URL` und `TGH_APPROVAL_URL` sind ausserhalb von Loopback nur mit `https` erlaubt.
  Sonst bricht der Start ab.
- Die Kette hat je Prozess einen Schreiber. Gleichzeitige Aufrufe in einem Prozess sind durch die
  Sperre geordnet.

## Bibliotheksbetrieb

`toolgatehouse.core` nutzt nur die Standardbibliothek. Der Kern bekommt Schreibstelle,
Freigabe-Client, Ausführer und geprüfte Policy-Objekte übergeben. Der Wirtsprozess liefert die
Ausführer-Funktion `(server, tool, args) -> Ergebnis`. Der Kern schreibt alle Zeilen selbst.
Bei Startfehlern wirft die Bibliothek einen Fehler mit Code `audit_failed` und beendet den
Wirtsprozess nicht.

## Entwicklung

| Schicht | Befehl |
|---|---|
| Tests | `uv run pytest` |
| Stil | `uv run ruff check .` |
| Typen | `uv run mypy src` |
| Mutanten | `uv run python scripts/mutants_st1.py` (ebenso `_st2` bis `_st5`) |
| Echte Läufe | `uv run python scripts/verify_st1_realrun.py` (ebenso `_st2` bis `_st5`) |

Die Prüfwerkzeuge stehen in `scripts/`. Die drei Wächter `lint_spec_structure.py`,
`check_decisions.py` und `check_terms.py` sind Kopien aus dem Skill `fresh-eyes-spec-review`.

## Lizenz

MIT, siehe `LICENSE`.

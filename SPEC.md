# SPEC: ToolGateHouse — Least-Privilege-Gateway für Werkzeuge von KI-Agenten

Status: **Umgesetzt: Stufen ST1 bis ST5. Revision 24 enthält die Änderungen für OntologyGate (Terme, Sinnprüfer, Belegzeile, Freigabeseite). Nicht freigegeben. Prüflauf offen: Revision 23 hat keinen Prüflauf, ST1 bis ST5 sind mit EVIDENCE belegt.**
Revision: 24 · Datum: 2026-12-31 · Projekt: `~/projects/ToolGateHouse` · Lizenz: MIT

Hinweis zur Einfrierung: Die Schleife der Frisch-Augen-Prüfung endete mit Runde 20 auf Fassung 20. Der Bericht
`~/.hermes/reviews/ToolGateHouse/SPEC-2026-12-29-fassung20.md` nennt 2 Major und 6 Nit. Revision 21 behebt die
zwei Major-Befunde, Revision 22 die Nit-Befunde 3, 5, 6, 7 und zwei Befunde aus ST5 und ST3 (Preflight-Grundlinie,
Zeitlimit der Erkennung), Revision 23 die Befunde der Runde 21 auf Fassung 22. Kein Prüflauf auf Revision 23;
der Text ist nicht majorfrei geprüft.

Frisch-Augen-Prüfung je Runde, Zahlen aus den Berichten; „zusammengefasst“ ist um Doppelungen
zwischen den Läufen bereinigt. Runde 1 auf Fassung 1: Lauf A 5 Major und 9 Nit, Lauf B 5 Major
und 8 Nit (zusammengefasst 10 Major, 17 Nit). Runde 2 auf Fassung 2: Lauf A 2 Major und 2 Nit,
Lauf B 4 Major und 3 Nit (zusammengefasst 6 Major, 5 Nit). Runde 3 auf Fassung 3: Lauf A 3 Major
und 6 Nit, Lauf B 1 Major und 7 Nit (zusammengefasst 3 Major, 12 Nit). Runde 4 auf Fassung 4:
Lauf A 2 Major und 7 Nit, Lauf B 3 Major und 5 Nit (zusammengefasst 5 Major, 10 Nit). Runde 5
auf Fassung 5: Lauf A 0 Major und 9 Nit, Lauf B 1 Major und 8 Nit (zusammengefasst 1 Major,
15 Nit). Runde 6 auf Fassung 6: Lauf A 2 Major und 5 Nit, Lauf B 2 Major und 7 Nit
(zusammengefasst 4 Major, 11 Nit). Runde 7 auf Fassung 7: Lauf A 1 Major und 2 Nit, Lauf B
0 Major und 3 Nit (zusammengefasst 1 Major, 5 Nit). Runde 8 auf Fassung 8: Lauf A 1 Major und
3 Nit, Lauf B 1 Major und 9 Nit (zusammengefasst 2 Major, 12 Nit). Runde 9 auf Fassung 9:
Lauf A 0 Major und 2 Nit, Lauf B 2 Major und 1 Nit (zusammengefasst 2 Major, 3 Nit). Runde 10
auf Fassung 10: Lauf A 6 Major (2 Hauptprobleme, 4 nicht umgesetzte Anforderungen) und 0 Nit,
Lauf B 0 Major und 3 Nit (zusammengefasst 6 Major, 3 Nit). Runde 11 auf Fassung 11: Lauf A
0 Major und 3 Nit, Lauf B 1 Major und 4 Nit (zusammengefasst 1 Major, 7 Nit). Runde 12 auf
Fassung 12: Lauf A 0 Major und 0 Nit, Lauf B 0 Major und 2 Nit. Runde 13 auf Fassung 13: Lauf A 0 Major
und 2 Nit, Lauf B 1 Major und 2 Nit (zusammengefasst 1 Major, 4 Nit). Runde 14 auf Fassung 14:
Lauf A 0 Major und 2 Nit, Lauf B 0 Major und 1 Nit. Runde 15 auf Fassung 15: Lauf A 1 Major und 4 Nit,
Lauf B 0 Major und 4 Nit (zusammengefasst 1 Major, 8 Nit). Runde 16 auf Fassung 16: Lauf A
0 Major und 1 Nit, Lauf B 0 Major und 2 Nit. Runde 17 auf Fassung 17: Lauf A 1 Major und 2 Nit,
Lauf B 1 Major und 1 Nit (zusammengefasst 2 Major, 3 Nit). Runde 18 auf Fassung 18: Lauf A
0 Major und 2 Nit, Lauf B 2 Major und 3 Nit (zusammengefasst 2 Major, 5 Nit). Runde 19 auf
Fassung 19: Lauf A 1 Major und 2 Nit, Lauf B 0 Major und 3 Nit (zusammengefasst 1 Major, 5 Nit).
Runde 20 auf Fassung 20: Lauf A 1 Major und 2 Nit, Lauf B 1 Major und 4 Nit (zusammengefasst
2 Major, 6 Nit); eingearbeitet in die Revisionen 21 und 22 (Abschnitt 24). Die Befunde der Runden 1
bis 20 sind eingearbeitet; Berichte unter `~/.hermes/reviews/ToolGateHouse/SPEC-2026-12-29-fassung1.md`
bis `SPEC-2026-12-29-fassung20.md`. Runde 21 auf Fassung 22: Lauf A 2 Major, Lauf B 1 Major und
1 Nit (zusammengefasst 3 Major, 1 Nit); eingearbeitet in Revision 23,
Bericht `SPEC-2026-12-29-fassung21.md`. Keine offenen Fragen.

Grundlage: der Artikel „Building Least-Privilege AI Agents: Scoped Tool Permissions in Python"
(Shittu Olumide, MachineLearningMastery, 17.12.2026) als Vorbild für den Prüfkern, und die
Vorgaben von Frank vom 2026-12-29. Der Artikelcode wird nicht kopiert; Aufbau und Regeln sind
neu geschrieben und um Erkennung, Bestätigung und einen eigenen Freigabedienst erweitert.

---

## 0. In einfacher Sprache: was das System tut

Ein KI-Agent kann Werkzeuge aufrufen: Dateien lesen, Mails senden, Datensätze löschen. Ist der
Agent gehijackt, tut er, was ein Angreifer will. Regeln im Prompt helfen nicht, weil der
Angreifer im selben Text schreibt. ToolGateHouse setzt die Grenzen in Code: Jeder Aufruf läuft
durch eine Prüfung, die das Modell nicht ändern kann. Der Betreiber entscheidet nach der
Erkennung der Werkzeuge, was erlaubt ist. Riskante Aufrufe gibt ein Mensch in einem getrennten
Dienst frei, notfalls im Browser auf einer schlichten deutschen Seite. Jeder Aufruf steht in
einem Protokoll, das nachträgliche Änderungen zeigt.

| Teil | Was es tut | Was du davon hast |
|---|---|---|
| Erkennung | liest die Werkzeugliste eines MCP-Servers und schreibt sie mit Prüfsumme in ein Manifest | du siehst, welche Werkzeuge es gibt, ohne sie von Hand zu listen |
| Policy | YAML-Datei je Server: Scope, Regeln, Freigabe, Kosten, Tags, Bestätigung | du legst fest, was erlaubt ist; das System entscheidet es nicht |
| Gateway | prüft jeden Aufruf der Reihe nach, protokolliert und führt aus | ein gehijackter Agent kommt nicht an den Werkzeugen vorbei, solange er nur über den Proxy Zugang hat |
| Freigabedienst | eigene FastAPI-App: Anfragen anzeigen, freigeben, ablehnen, verbrauchen | ein Mensch gibt frei, ein Agent kann das nicht selbst |
| Freigabeseite | schlichte HTML-Seite im Freigabedienst, ohne JavaScript | du gibst im Browser frei, ohne Hilfsmittel |
| Protokoll | JSON-Zeilen mit Hash-Kette und Anker | Änderungen an der Geschichte fallen auf |
| MCP-Proxy | MCP-Server für stdio und HTTP hinter dem Gateway | jeder MCP-Client nutzt es, ohne eigene Anpassung |

So läuft ein Aufruf ab:

1. Der Betreiber startet die Erkennung. Sie schreibt `manifest.json` und je Server einen Entwurf.
2. Der Betreiber liest die Definition im Manifest (Name, Beschreibung, Schema), prüft den Entwurf, setzt Scope, Regeln und Freigabe und bestätigt jedes Werkzeug.
3. Der Agent schickt `tools/call` an den Proxy, mit seinem Sitzungstoken.
4. Das Gateway prüft: Policy bekannt und bestätigt, Scope, Argumente, Budget, Freigabe.
5. Braucht der Aufruf eine Freigabe, schickt das Gateway die Anfrage an den Freigabedienst; der legt sie an. Der Aufruf endet mit `approval_required`.
6. Der Mensch gibt auf der Freigabeseite frei. Der Agent wiederholt denselben Aufruf. Das Gateway verbraucht die Freigabe und führt aus.
7. Jede Entscheidung steht im Protokoll, auch jede Ablehnung.

Was das System **nicht** tut: es erkennt keine Risiken selbst, es ersetzt keine Sandbox um die
Werkzeugserver, und es verwaltet keine Benutzerkonten.

## 1. Problem

Ein Agent mit Werkzeugzugriff kann in wenigen Sekunden Schaden anrichten. Der Artikel nennt einen
Fall vom April 2026: ein Cursor-Agent löschte in neun Sekunden eine Produktionsdatenbank samt
Sicherungen, weil er ein Zugangsproblem selbst lösen wollte. Der Agent konnte danach die Regeln
aufzählen, die er verletzt hatte. Regeln, die ein Modell nur lesen soll, sind keine Kontrolle.

Zwei Lagen kommen zusammen: Prompt-Injection in abgerufenen Inhalten (Simon Willisons „lethal
trifecta": privater Datenzugriff, fremder Inhalt, Weg nach draussen) und zu breite Werkzeuge.
Der Artikel nennt Excessive Agency auf Platz 3 der OWASP-Liste 2026. Der Betreiber braucht eine
Stelle, an der jeder Werkzeugaufruf geprüft wird, und eine Entscheidung, was erlaubt ist, die er
selbst trifft. Fertige Frameworks bieten das nicht als einhängbaren Baustein an.

## 2. Ziele

| ID | Ziel |
|---|---|
| Z1 | Jeder Werkzeugaufruf läuft durch genau eine Prüfung. Ohne bestätigte Regel wird nicht ausgeführt. |
| Z2 | Die Werkzeuge werden automatisch erkannt. Sicherheitsentscheidungen und Regeln legt der Betreiber danach fest. |
| Z3 | Das System ist einhängbar: Kern als Bibliothek, MCP-Proxy für fremde Clients, Freigabe als FastAPI-App. |
| Z4 | Freigaben liegen ausserhalb des Agent-Prozesses und haben eigene Anmeldung und Rollen. |
| Z5 | Jede Entscheidung des Gateways steht in einem Protokoll, das Änderung und Kürzung zeigt. |
| Z6 | Eine Ablehnung kommt als lesbarer Fehler zurück, damit das Modell umlenken kann. |
| Z7 | Zustand und Regeln überleben einen Neustart und sind im Dateisystem prüfbar. |
| Z8 | Ein Mensch gibt ohne Hilfsmittel frei: im Browser auf einer schlichten deutschen Seite. |

## 3. Nicht-Ziele

| ID | Nicht-Ziel | Grund |
|---|---|---|
| NZ1 | Keine Oberfläche zum Verwalten von Policies. | Policies sind YAML-Dateien in der Hand des Betreibers; eine Verwaltungs-API wäre eine zweite Angriffsfläche. Die Freigabeseite ist nicht gemeint, sie steht in R40 bis R42. |
| NZ2 | Keine automatische Bewertung von Werkzeugen durch ein Modell. | Metadaten des Werkzeugservers sind Fremdinhalt; ein Angreifer könnte die Regeln schreiben. E2. |
| NZ3 | Keine eigenen Adapter für LangChain, OpenAI oder Anthropic in dieser Fassung. | Die Bibliotheksfunktion ist die Adapterfläche; ein MCP-Proxy deckt MCP-Clients ab. |
| NZ4 | Keine Sandbox für die Werkzeugserver. | Das ist Betriebsarbeit (Podman, eigener Benutzer). Das Gateway begrenzt Aufrufe, nicht die Rechte des Servers. Der Agent darf die Server nicht direkt erreichen; diese Auflage steht in der README (RIS19). |
| NZ5 | Keine Signatur der Protokollzeilen mit einem Schlüssel. | Die Hash-Kette mit Anker erkennt Änderung; Schlüsselverwaltung wäre eigener Umfang. |
| NZ6 | Keine Kostenverwaltung über eine Zahl je Werkzeug hinaus. | `cost` ist eine Regel je Werkzeug; Abrechnung ist nicht Teil des Auftrags. |

## 4. Begriffe

| Begriff | Bedeutung |
|---|---|
| MCP | Model Context Protocol: JSON-RPC über stdio oder Streamable HTTP, Methoden `tools/list`, `tools/call` |
| Werkzeug | eine aufrufbare Funktion eines MCP-Servers, mit Name, Beschreibung und JSON Schema |
| Manifest | Momentaufnahme aller erkannten Werkzeuge mit Hash je Definition |
| Policy | bestätigte Regeln je Server und Werkzeug in einer YAML-Datei |
| Bestätigung | menschliche Freigabe einer Werkzeugdefinition samt Regeln, gebunden an Hashes |
| Sitzung | Rechteausweis eines Aufrufers: Subjekt, Scopes, Aufrufgrenze, Ausgabengrenze, Frist |
| Gateway | die eine Prüfstelle zwischen Modell und Werkzeug |
| Anfrage | eine offene oder entschiedene Freigabeanfrage mit eigener `id` und Digest |
| Digest | 32 Hexzeichen, binden Subjekt, Server, Werkzeug und Argumente an eine Anfrage |
| Anker | zweite Ablage der Kettenhashes je Protokollzeile (`seq`, `entry_hash`, `ts`), ausserhalb der Protokolldatei |
| Schattenmodus | Betrieb, in dem das Gateway nur protokolliert und trotzdem ausführt |

## 5. Annahmen

| ID | Annahme | Wenn falsch |
|---|---|---|
| A1 | Die Werkzeugserver sprechen MCP und liefern `tools/list` mit JSON Schema; die Eingabeschemata führen ihre Felder unter `properties` auf. | Andere Quellen brauchen einen eigenen Adapter; der Kern bleibt derselbe. |
| A2 | Der Betreiber kann YAML-Dateien auf dem Gateway-Rechner bearbeiten. | Ein Verwaltungsweg müsste gebaut werden; das wäre eigener Umfang. |
| A3 | Freigaben entscheidet ein Mensch über HTTP mit einem Token der Rolle `approve`. | Ein anderes Anmeldeverfahren (OIDC) kommt über einen vorgelagerten Proxy, siehe ALT8. |
| A4 | Das Modell wiederholt einen abgewiesenen Aufruf nach einer Freigabe mit denselben Argumenten. | Die Freigabe bleibt ungenutzt und läuft ab; der Aufruf muss neu angefragt werden. |
| A5 | SQLite reicht für Sitzungen, Freigaben und Zähler bei einem Gateway und einem Freigabedienst; die Kette hat einen Schreiber je Pfad-Ziel und ist im Prozess gestaffelt (R68). | Ein Mehrprozessbetrieb mit vielen Schreibern braucht eine Datenbank; für eine zweite Instanz sind eigene Pfade nötig (R68); die Schnittstelle bleibt gleich. |

## 6. Alternativen

| ID | Alternative | Warum abgelehnt |
|---|---|---|
| ALT1 | Regeln im Systemprompt statt Gateway. | Eingeschleuster Text liegt im selben Kontext wie die Regel. Kein Kontrollmechanismus. |
| ALT2 | Policy automatisch aus Werkzeugnamen und Beschreibung erzeugen. | Die Beschreibung kommt vom Werkzeuganbieter und ist Fremdinhalt (Tool Poisoning). Der Angreifer schriebe dann die Regeln. |
| ALT3 | Freigabe als Dict im Agent-Prozess, wie im Artikel. | Der Agent könnte selbst freigeben; kein Nachweis, wer freigegeben hat. |
| ALT4 | Policy in der Datenbank statt in YAML. | Regeln sind dann nicht als Diff prüfbar und nicht ohne Werkzeug lesbar. |
| ALT5 | Sitzungen und Zähler nur im Arbeitsspeicher. | Ein Neustart setzt Budgets zurück; zwei Prozesse sehen einander nicht. |
| ALT6 | Eigener JSON-RPC-Client für MCP statt SDK. | Handshake, Sitzungskennung und Streaming sind Protokollarbeit, die das SDK liefert; ein eigener Client driftet mit der Spezifikation. |
| ALT7 | Fertiges Proxy-Projekt von Dritten einsetzen. | Sicherheitskern aus fremder Hand, Regeln nicht trennbar von der Erkennung; der Betreiber kann die Prüfkette nicht belegen. |
| ALT8 | OIDC im Freigabedienst. | Ein vorgelagerter Proxy liefert es; der Dienst prüft weiter seine Tokens. Kein eigener Code für Konten. |
| ALT9 | Freigabe durch ein zweites Modell. | Ersetzt die menschliche Entscheidung und ist selbst manipulierbar. |

## 7. Anforderungen

### 7.1 Erkennung und Manifest

| ID | Anforderung |
|---|---|
| R1 | `toolgatehouse discover` liest die Server aus `TGH_SERVERS_FILE`, ruft je Server `tools/list` und schreibt `manifest.json`: je Server `id`, `fetched_at`, je Werkzeug `name`, `description`, `input_schema`, `annotations` (falls geliefert) und `definition_sha256`. Eine Server-ID besteht aus `[a-z0-9-]` mit 1 bis 32 Zeichen und enthält nie `__`; jede ID steht nur einmal in der Serverliste; ein Fehler beendet den Lauf mit Exitcode 2. Für jeden Server gilt das Zeitlimit `TGH_DISCOVER_TIMEOUT_S` (K28) für Verbindung und `tools/list`; läuft es ab, endet der Lauf mit Exitcode 2, deutscher Meldung mit Server-ID und ohne neue Dateien. |
| R2 | `definition_sha256` ist sha256 über das kanonische JSON mit sortierten Schlüsseln von `{server, name, description, input_schema, annotations}`. Gleiche Definition ergibt gleichen Hash; jede Feldänderung ergibt einen anderen. |
| R3 | Die Erkennung ändert nie eine bestätigte Policy. Sie schreibt das Manifest und einen Entwurf `policies/<server>.draft.yaml`: fehlt die Policy-Datei, mit allen Werkzeugen; besteht sie, mit jedem Werkzeug des Manifests, das in der Datei fehlt. Vorhandene Dateien bleiben sonst unberührt. Der Betreiber übernimmt den Entwurf nach `policies/<server>.yaml` und bestätigt dann. |
| R4 | Der Entwurf führt je Werkzeug `name`, einen Scope-Vorschlag `server:name`, `tags: []`, `approval: false`, `cost: 0`, `rules: {}` und die drei `confirmed_*`-Felder leer. Die Prüfungen aus dem JSON Schema (Typ, Pflichtfelder, `enum`, `minimum`, `maximum`, `maxLength`, `pattern`, keine weiteren Felder) stehen nicht im Entwurf; ihre einzige Quelle ist das Manifest (R13, R16). |
| R5 | Die Erkennung spricht nur Server aus `TGH_SERVERS_FILE` an. Keine Netzsuche, kein automatisches Eintragen von Servern. |
| R6 | Ein Werkzeug, das nicht im Manifest steht, wird abgewiesen (`not_allowlisted`). |

### 7.2 Policy und Bestätigung

| ID | Anforderung |
|---|---|
| R7 | Die Policy-Datei `policies/<server>.yaml` hat je Server `mode` (`enforce` oder `shadow`, Standard `enforce`) und je Werkzeug `name`, `scope`, `tags`, `approval`, `cost`, `rules`, `confirmed_sha256`, `confirmed_by`, `confirmed_at`. Pflicht sind `name`, `scope`, `tags`, `cost`, `rules` und die drei Felder `confirmed_*`; fehlt `name`, `scope`, `tags`, `cost` oder `rules`, ist die Datei fehlerhaft (R11) und `policy confirm` verweigert (R9). `tags` ist eine Teilmenge aus `private`, `untrusted`, `external`, `write`. `approval` ist ein Wahrheitswert, fehlt er, gilt `false`. `cost` ist eine Zahl ab 0 in Punkten und gilt je gebuchtem Aufruf nach R23. `rules` ist eine Zuordnung von Argumentfeld zu Regel: der Schlüssel ist ein Feldname aus dem Schema, der Wert ein Objekt aus `kind` und `value`. `kind` ist `path_within`, `host_allow` oder `domain_allow`. `rules` darf leer sein; eine fehlende Regelart fällt aus. |
| R8 | `confirmed_sha256` ist sha256 über kanonisches JSON von `{definition_sha256, scope, tags, approval, cost, rules}`. Eine Änderung an Regeln oder Definition macht die Bestätigung ungültig. |
| R9 | `toolgatehouse policy confirm <server> <tool>` setzt `confirmed_sha256`, `confirmed_by` (Benutzername des Betriebssystems) und `confirmed_at` (UTC, ISO 8601) aus Manifest und aktueller Datei. Der Befehl verweigert mit Exitcode 2: fehlender Manifest-Eintrag, fehlender Pflichtwert (`name`, `scope`, `tags`, `cost` oder `rules`), ein Tag ausserhalb `private`, `untrusted`, `external`, `write`, `approval` ohne Wahrheitswert, `cost` keine Zahl ab 0, `mode` ausserhalb `enforce`, `shadow`, eine Regel für ein Feld, das nicht im Schema steht, ein unbekannter `kind` oder ein falscher Wertetyp, eine Regel auf einem Feld, dessen Name nach R45 redigiert wird, und den Tag `write` mit `cost` 0. |
| R10 | `toolgatehouse policy status` nennt je Werkzeug `bestaetigt`, `veraltet` oder `unbestaetigt` mit dem Grund. Ändert sich `definition_sha256` im Manifest oder eine bestätigte Regel, lautet der Status `veraltet`. |
| R11 | Die Policy wird beim Start und bei Änderung der Datei gelesen. Fehlerhaftes YAML, ein unbekannter `mode`, ein Tag ausserhalb der Aufzählung, `approval` ohne Wahrheitswert oder ein `cost` unter 0 oder ohne Zahl verhindern den Start mit Exitcode 2; die Meldung ist deutsch und nennt die Zeile. Scheitert das Nachladen, verweigert das Gateway jeden Aufruf mit `policy_invalid`, bis die Datei wieder gültig ist; die alte Policy gilt dann nicht weiter. Ein neues Werkzeug im Manifest bleibt `unbestaetigt`. Beim Start und beim Nachladen prüft das Gateway, dass keine bestätigte Regel auf einem Feld sitzt, dessen Name nach der dann geltenden Redaktionsliste (R45, K17) redigiert wird; trifft es eine solche Regel, gilt die Policy als `policy_stale`. |
| R12 | Scopes sind freie Zeichenketten mit exakter Gleichheit. Kein Muster, kein Sternchen. Ein Sternchen im Scope der Sitzung passt auf keinen Scope. |

Beispiel für `rules` an einem Werkzeug mit den Feldern `path`, `url` und `to`:

```
rules:
  path:
    kind: path_within
    value: /data/workspace
  url:
    kind: host_allow
    value: [docs.example.com]
  to:
    kind: domain_allow
    value: [example.com]
```

Treffermethode: `path_within` nimmt eine Zeichenkette als absoluten Verzeichnispfad; der aufgelöste Pfad muss darin liegen (`is_relative_to`), sonst `bad_arguments`. `host_allow` nimmt eine Liste von Hostnamen; die Adresse muss `https` nutzen, und ihr Hostname ohne Port, kleingeschrieben, muss genau einem Eintrag gleichen; Unterdomänen passen nicht; sonst `bad_arguments`. `domain_allow` nimmt eine Liste von Domains; der Wert muss eine Zeichenkette der Form `lokal@domain` ohne Leerzeichen mit genau einem `@` sein; der Domainteil ist der Text nach dem `@`, kleingeschrieben; er muss genau einem Eintrag gleichen; Unterdomänen passen nicht; sonst `bad_arguments`. Ein Empfängerfeld ist damit eine E-Mail-Adresse, ein URL-Feld nutzt `host_allow`.

### 7.3 Prüfkette des Gateways

| ID | Anforderung |
|---|---|
| R13 | Jeder Aufruf geht durch `Gateway.call(session, server, tool, args)`. Ein Schema ohne Aufzählung unter `properties` gilt als Schema ohne Felder: jedes nichtleere Argument ergibt `bad_arguments` (R16). Beim ersten Aufruf einer Sitzung schreibt das Gateway vor allen anderen Schritten die Zeile `session_start` nach R20. Die Reihenfolge ist fest: Policy und Bestätigung, Sitzung nicht abgelaufen, Scope, Argumentnamen gleich den Schemafeldern des Manifests, Typen und Werte aus dem Manifest-Schema, Zusatzregeln, Grössengrenze der Argumente (R65), Aufrufgrenze buchen, Ausgabengrenze lesen, Freigabe prüfen, Freigabe verbrauchen, Ausgabengrenze buchen, Zeile `allowed` schreiben, den Ausführer aufrufen, Zeile `tool_result` schreiben. Braucht das Werkzeug eine Freigabe (`approval: true`) und liegt keine gültige vor, endet der Aufruf mit `approval_required`. Gibt R29 eine bestehende abgelehnte Anfrage (`denied`) zurück, endet der Aufruf mit `approval_denied`; eine offene Anfrage (`pending`) oder eine neu angelegte ergibt `approval_required`. Der Digest der Antwort wird mit dem nach R30 selbst berechneten Wert verglichen; ein Unterschied ergibt `approval_unreachable`, keine Ausführung. Ist ein Werkzeug `unbestaetigt` oder `veraltet`, endet der Aufruf mit `unconfirmed` oder `policy_stale`. |
| R14 | Das Gateway schreibt vor der Ausführung eine Protokollzeile, bei Erlaubnis und bei Ablehnung. |
| R15 | Jede Ablehnung ist ein Ergebnis mit `ok: false`, einem festen Code und einem deutschen Text. Codes: `policy_missing`, `policy_invalid`, `not_allowlisted`, `unconfirmed`, `policy_stale`, `missing_scope`, `session_expired`, `bad_arguments`, `budget`, `approval_required`, `approval_denied`, `approval_expired`, `approval_unreachable`, `audit_failed`, `store_busy`, `tool_error`. Die Codes gehen bewusst an das Modell (Z6); die Abwägung steht in RIS12. |
| R16 | Ein zusätzliches Argument und ein fehlendes Argument ergeben `bad_arguments`. Unbekannte Argumente werden nie still entfernt. Die Typprüfung kommt aus dem Manifest-Schema (R13); eine Kopie in der Policy gibt es nicht. |
| R17 | Das Gateway verweigert bei jedem Fehler in der Prüfung, bei fehlender Datei und bei nicht erreichbarem Freigabedienst. Es führt nie aus, wenn die Entscheidung nicht `allowed` ist; einzige Ausnahme ist der Schattenmodus nach R18. |
| R18 | Im Schattenmodus wird eine Abweisung aus den Klassen Policy, Bestätigung, Scope oder Freigabepflicht (`not_allowlisted`, `policy_missing`, `unconfirmed`, `policy_stale`, `missing_scope`, `approval_required`) als `shadow_denied` protokolliert, und der Aufruf wird ausgeführt. Vor der Ausführung bucht der Kern für jeden ausgeführten Schattenaufruf den Aufrufzähler und die Ausgabengrenze bedingt nach R26, unabhängig von der abgewiesenen Klasse; kein Treffer ergibt `budget`, und der Aufruf wird nicht ausgeführt. Danach folgt eine Zeile `tool_result` mit dem Ergebnis. Eine Freigabeanfrage entsteht nicht. In beiden Modi nicht ausgeführt werden `bad_arguments`, die Grössengrenze nach R65, `budget`, `session_expired`, `store_busy`, `audit_failed`, `policy_invalid`, `approval_denied`, `approval_expired` und `approval_unreachable`; sie werden als `denied` protokolliert. Im Modus `enforce` wird bei Abweisung nie ausgeführt. |
| R19 | Der Aufrufzähler wird bei bestandener Prüfung von Policy, Sitzung, Scope, Argumenten und Aufrufgrenze gebucht, auch bei `approval_required` und `tool_error`. Im Schattenmodus wird der Aufrufzähler für jeden ausgeführten Aufruf gebucht (R18), auch wenn die Abweisung aus den Klassen Policy, Bestätigung, Scope oder Freigabepflicht kam. Ein freigabepflichtiger Aufruf kostet damit zwei Zähler: Anfrage und Wiederholung. Der Ausgabenzähler steigt mit der Buchung nach R26, auch im Schattenmodus. |
| R20 | `trifecta` ist wahr, wenn die mit den Scopes der Sitzung erreichbaren bestätigten Werkzeuge die Tags `private`, `untrusted` und `external` zusammen tragen. Das Gateway schreibt beim ersten Aufruf einer Sitzung eine Protokollzeile mit `decision: session_start`, leerem `server` und `tool` und dem Grund `trifecta: true` oder `trifecta: false`; das Ergebnis steht auch in der Preflight-Ausgabe. Es blockiert nicht. |

### 7.4 Sitzung und Budgets

| ID | Anforderung |
|---|---|
| R21 | Eine Sitzung steht in Tabelle `sessions`: `id`, `subject`, `scopes`, `max_calls`, `spend_limit`, `calls`, `spent`, `created_at`, `expires_at`, `token_sha256`. `toolgatehouse session add` legt sie an und gibt ein Token aus 32 zufälligen Bytes als Hex zurück; gespeichert wird nur sein sha256. Der Befehl nimmt `--subject <Name>`, `--scopes <Scope>` (mehrfach), `--max-calls <N>` und `--spend-limit <Zahl>`; fehlt eine Zahl, gilt der Vorgabewert nach R23. |
| R22 | Der Proxy löst das Token zum Sitzungsdatensatz auf und vergleicht den sha256 in konstanter Zeit wie in R35. Ein unbekanntes oder fehlendes Token ergibt HTTP 401, ohne Werkzeugaufruf. |
| R23 | Fehlen `max_calls` oder `spend_limit` in der Sitzung, gelten `TGH_MAX_CALLS` und `TGH_SPEND_LIMIT`. Die Vorgabe 0.0 für `spend_limit` heisst: kein Aufruf mit Kosten, bis der Betreiber einen Wert setzt. Ausgaben sind die Summe von `cost` der Aufrufe, deren Ausgabebuchung nach R26 erfolgt ist; ein Aufruf, der nach der Buchung an `audit_failed` scheitert, bleibt gebucht. Scheitert die Ausgabebuchung selbst an der Grenze (RIS15), wird der Betrag nicht in `spent` gebucht; die verbrauchte Freigabe gilt als Verlust. |
| R24 | Eine Sitzung ist nach `TGH_SESSION_TTL_S` abgelaufen; jeder weitere Aufruf ergibt `session_expired`. |
| R25 | Sitzungen und Zähler liegen in SQLite und überleben einen Neustart des Gateway-Prozesses. |
| R26 | Die Aufrufgrenze wird in einer bedingten Transaktion gebucht: `UPDATE sessions SET calls = calls + 1 WHERE id = ? AND expires_at > ? AND calls < max_calls`. Kein Treffer ergibt `budget` oder `session_expired`. Die Ausgabengrenze wird vor der Freigabe gelesen und nach dem Verbrauch, vor der Zeile `allowed`, gebucht: `UPDATE sessions SET spent = spent + ? WHERE id = ? AND spent + ? <= spend_limit`. Im Schattenmodus entfällt der Verbrauch; dort bucht jeder ausgeführte Aufruf die Ausgabengrenze vor der Ausführung bedingt wie hier, unabhängig davon, ob eine Aufrufgrenze gebucht worden ist. Kein Treffer ergibt `budget`. Ist die Datenbank nach `busy_timeout` gesperrt, ergibt der Aufruf `store_busy`. |

### 7.5 Freigabe

| ID | Anforderung |
|---|---|
| R27 | Die Freigabe ist eine eigene FastAPI-Anwendung `toolgatehouse.approval:app`. Sie hört auf `TGH_APPROVAL_HOST` und `TGH_APPROVAL_PORT`. Der Router lässt sich mit `include_router` in eine bestehende FastAPI-App einhängen. |
| R28 | Freigaben stehen in Tabelle `approvals` derselben SQLite-Datei. Ein Neustart des Gateways verliert keine Freigabe. |
| R29 | `POST /v1/requests` sucht zur Kennung aus Subjekt, Server, Werkzeug und Argumenten die neueste Anfrage: eine offene (`pending`), eine gültige (`granted` ohne Ablauf) und eine abgelehnte (`denied`) werden unverändert zurückgegeben; fehlt sie, ist sie verbraucht oder abgelaufen, entsteht eine neue Anfrage mit neuer `id`. Je Digest gibt es höchstens eine Anfrage in `pending`, gesichert durch einen Teilindex; zwei gleichzeitige Aufrufe erzeugen eine Anfrage, der zweite bekommt sie zurück. „Die neueste“ ist die mit dem grössten `created_at`, bei Gleichstand die mit der grössten `id`. Die Antwort ist `{id, digest, state, request_reason, decision_reason}`; `decision_reason` ist leer, solange keine Entscheidung vorliegt. Den Anlagegrund `request_reason` bildet das Gateway aus bestätigten Werten (Server, Werkzeug, Scope); Text aus dem Modell wird nicht übernommen. Der Dienst speichert die Anzeige nach R34, den `args_sha256` und den Anlagegrund. Ein erneuter Aufruf setzt eine entschiedene Anfrage nie zurück. Das Gateway verbraucht die Freigabe mit der `id` aus dieser Antwort. |
| R30 | `args_sha256` ist der volle sha256 (64 Hexzeichen) über kanonisches JSON von `args` und dient dem Vergleich wiederkehrender Argumente. Der Digest sind die ersten 32 Hexzeichen von sha256 über kanonisches JSON von `{subject, server, tool, args}`; er bindet die Anfrage. |
| R31 | `POST /v1/requests/{id}/consume` verbraucht in einer Transaktion: `UPDATE` auf `consumed`, nur bei `state = granted` und `expires_at` in der Zukunft. Genau ein Aufruf gewinnt; jeder andere bekommt HTTP 409 mit dem Zustand. |
| R32 | `POST /v1/requests/{id}/approve` setzt `granted` mit `expires_at = jetzt + TGH_APPROVAL_TTL_S` und `decided_by` aus dem Token; `deny` setzt `denied` mit `decision_reason` und lässt `expires_at` leer; `approve` setzt `decision_reason` aus dem optionalen Grund. Beide nur aus `pending`, sonst HTTP 409. `deny` ohne Grund ergibt HTTP 422. |
| R33 | Eine Freigabe gilt nach `expires_at` als `expired`; geprüft wird bei jedem Zugriff, nicht per Zeitgeber. |
| R34 | `GET /v1/requests` und `GET /v1/requests/{id}` liefern `id`, `digest`, `subject`, `server`, `tool`, `args_redacted`, `state`, `created_at`, `expires_at`, `decided_by`, `request_reason`, `decision_reason`. Ein redigierter Wert steht als `"[redacted]"`; ein gekürzter Wert steht mit Hinweis auf die Kürzung. Für beide nennt die Antwort die Gesamtlänge und die ersten acht Hexzeichen von sha256 des vollen Wertes, damit der Mensch sieht, was gebunden ist, ohne es zu lesen. |
| R35 | Tokens stehen in `TGH_APPROVAL_TOKENS_FILE`: Liste aus `{sha256, subject, role}`, Rolle in `gateway`, `read`, `approve`. `toolgatehouse token add --subject <name> --role <rolle>` erzeugt ein Token aus 32 zufälligen Bytes, schreibt nur den sha256 und gibt das Token einmal aus; die Datei hat die Rechte 600. Vergleich in konstanter Zeit; fehlendes oder unbekanntes Token ergibt HTTP 401, falsche Rolle HTTP 403. |
| R36 | Rollen: `gateway` legt an und verbraucht; `approve` liest, gibt frei und lehnt ab; `read` liest. Ein Token hat genau eine Rolle. |
| R37 | Das Gateway schickt sein Token aus `TGH_APPROVAL_TOKEN`. Ist es leer, startet der Proxy nicht (Exitcode 2), und die Bibliothek wirft beim Erzeugen einen Fehler mit Code `audit_failed` (R58). Der Dienst antwortet mit deutschen Fehlertexten und englischen Feldnamen. |
| R38 | Ist der Dienst nicht erreichbar, ergibt der Aufruf `approval_unreachable` und wird nicht ausgeführt. Jede Antwort des Dienstes ausser HTTP 200 und HTTP 409 (auch 401, 403, 422 und 5xx) wird gleich behandelt: `approval_unreachable`, keine Ausführung. Ein Aufruf an den Freigabedienst endet nach `TGH_APPROVAL_TIMEOUT_S` und ergibt dasselbe. |
| R39 | Meldet `consume` HTTP 409, gilt: Zustand `pending` und `consumed` ergeben `approval_required`, `denied` ergibt `approval_denied`, `expired` ergibt `approval_expired`. Das ist der Nebenweg aus einem Rennen; der normale Weg läuft über R29: nach Ablauf oder Verbrauch entsteht eine neue Anfrage, und der Aufruf endet mit `approval_required`. |
| R40 | `GET /` liefert die Freigabeseite auf Deutsch. Ohne gültiges Cookie `tgh_approve` rendert sie das Anmeldeformular mit Status 200; `POST /login` mit dem Token der Rolle `approve` setzt das Cookie `tgh_approve` auf den sha256 des Tokens, mit `HttpOnly`, `SameSite=Strict` und der Frist `TGH_COOKIE_TTL_S`, und leitet auf die Seite; die Prüfung des Cookies läuft in konstanter Zeit gegen `TGH_APPROVAL_TOKENS_FILE` (R35). Ein ungültiges Token ergibt HTTP 401, ein gültiges Token ohne Rolle `approve` ergibt HTTP 403. |
| R41 | Die Seite listet offene Anfragen mit Subjekt, Server, Werkzeug, Argumenten nach R34, Anlagegrund, Entscheidungsgrund und Zeiten. Freigeben und Ablehnen sind Formulare mit POST an `/ui/requests/{id}/approve` und `/ui/requests/{id}/deny`; Ablehnen verlangt einen Grund. GET auf diese Pfade ändert nichts. Die Seite braucht kein JavaScript. Jeder gerenderte Wert, auch Werkzeugname und Argument, wird HTML-maskiert (`html.escape`); die Antwort trägt `Content-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'` und `X-Frame-Options: DENY`. |
| R42 | Die Seite nutzt dieselben Tabellen und Regeln wie die JSON-Endpunkte; die Endpunkte API1 bis API7 bleiben unverändert. |

### 7.6 Protokoll und Anker

| ID | Anforderung |
|---|---|
| R43 | `audit.jsonl` hat eine Zeile je Eintrag: `seq`, `ts`, `subject`, `session`, `server`, `tool`, `request_id`, `args_redacted`, `result`, `decision`, `reason`, `prev`, `entry_hash`. `request_id` ist leer, wenn der Aufruf keine Freigabe brauchte. `ts` ist ein Zeitstempel in UTC im Format `YYYY-MM-DDTHH:MM:SS.ffffffZ` mit sechs Stellen nach dem Punkt; `ts` steigt von Zeile zu Zeile streng an, damit zwei Zeilen derselben Sekunde eindeutig geordnet sind (R48). `result` trägt bei `tool_result` den Text `ok` oder den Fehlertext, sonst leer; ein längerer Text wird auf 200 Zeichen gekürzt, mit Hinweis auf die Kürzung; eine Redaktion nach R45 findet auf `result` nicht statt. `decision` ist `allowed`, `denied`, `shadow_denied`, `session_start`, `tool_result`, `consume_failed` oder `audit_failed`; der Code einer Ablehnung steht in `reason`. Die Zeile `audit_failed` schliesst eine `allowed`- oder `shadow_denied`-Zeile, die nicht ausgeführt wurde, weil der Anker nach dieser Zeile und vor der Ausführung scheiterte; sie trägt kein `result`. |
| R44 | `entry_hash` ist sha256 über kanonisches JSON der Zeile ohne `entry_hash`; `prev` ist der `entry_hash` der vorigen Zeile; die erste Zeile hat 64 Nullen. |
| R45 | Die Redaktion arbeitet rekursiv über Objekte und Listen. Ein Schlüssel, dessen Name kleingeschrieben `token`, `secret`, `password` oder `api_key` enthält, wird zu `"[redacted]"`. Ein Eintrag aus `TGH_REDACT_KEYS` trifft bei kleingeschriebener exakter Gleichheit: `card` trifft `card`, nicht `card_holder`. Die Freigabeansicht ergänzt Länge und Fingerabdruck nach R34. |
| R46 | `toolgatehouse audit verify` prüft die Kette; eine geänderte Zeile in der Mitte macht die Prüfung falsch. |
| R47 | Nach jedem Schreiben geht `{seq, entry_hash, ts}` an das Ankerziel: `TGH_ANCHOR_PATH` oder `TGH_ANCHOR_URL` mit Zeitlimit `TGH_ANCHOR_TIMEOUT_S`. Genau eines von beiden ist gesetzt; sind beide gesetzt, startet der Proxy nicht (Exitcode 2) und die Bibliothek wirft `audit_failed` (R58). Bei `TGH_ANCHOR_URL` schreibt ein POST einen Eintrag, und ein GET auf dieselbe Adresse liefert alle Einträge als JSON-Liste; ein Lesefehler gilt als falsche Prüfung. Der Proxy startet nicht ohne Ankerziel (Exitcode 2); die Bibliothek wirft `audit_failed` (R58); die CLI-Befehle `discover`, `policy confirm`, `policy status`, `session add`, `session revoke`, `token add`, `approval` mit `approval drop <id>`, `audit verify` und `preflight` brauchen keines. |
| R48 | `audit verify` prüft die Kette. `audit verify --anchor` verlangt volle Deckung: der Anker enthält je `seq` von 1 bis n mindestens einen Eintrag mit gleichem `entry_hash`; je `seq` genügt ein passender Eintrag, weitere Einträge für dasselbe `seq` nach einer Rotation sind erlaubt, wenn ihr `ts` vor dem `ts` der ersten Zeile der aktuellen Kette liegt. Ein Eintrag, dessen `entry_hash` nicht zur Kettenzeile seines `seq` passt und dessen `ts` nicht älter als die erste Zeile der Kette ist, macht die Prüfung falsch. Fehlt ein passender Eintrag oder weicht jeder Eintrag eines `seq` ab, ist die Prüfung falsch, auch bei einer Lücke in der Mitte. `verify` prüft zusätzlich die Paarung als Warteschlange je Sitzung und Werkzeug: jede Zeile `allowed` und jede Zeile `shadow_denied` bindet der Reihe nach an die nächste Zeile `tool_result` oder `audit_failed` derselben Sitzung und desselben Werkzeugs; ein Rest macht die Prüfung falsch. Für eine Zeile `audit_failed` ist kein Ankereintrag nötig; folgt auf eine Zeile `allowed` oder `shadow_denied` unmittelbar die Schliesszeile `audit_failed` derselben Sitzung und desselben Werkzeugs, braucht auch diese Zeile keinen Ankereintrag. Alle anderen Zeilen brauchen volle Deckung. Das Paar aus `allowed`-/`shadow_denied`-Zeile und Schliesszeile bleibt ohne Ankereintrag; eine nachträgliche Änderung oder Löschung dieses Paares am Kettenende erkennt die Prüfung nicht (RIS17). Ein Ankereintrag mit `seq` über n hinaus ist nur zulässig, wenn sein `ts` vor dem `ts` der ersten Zeile der aktuellen Kette liegt; ein Eintrag mit `seq` über n und nicht älterem `ts` macht die Prüfung falsch. |
| R49 | Die Reihenfolge im Aufruf ist fest: Policy und Argumente prüfen, Aufrufgrenze buchen, Freigabe verbrauchen, Ausgabengrenze bedingt buchen, Zeile `allowed` schreiben und Anker setzen, den Ausführer aufrufen, Zeile `tool_result` mit `result` `ok` oder dem Fehlertext schreiben. Die Zeile `tool_result` schreibt der Kern selbst, nach der Rückkehr des Ausführers. Scheitert der Verbrauch, folgt die Zeile `consume_failed`, und der Aufruf wird nicht ausgeführt. Scheitert die Ausgabengrenze, folgt die Zeile `denied` mit Grund `budget`, und der Aufruf wird nicht ausgeführt; die Freigabe ist dann verbraucht (RIS15). Scheitert Protokoll oder Anker vor der Ausführung, ergibt der Aufruf `audit_failed`; die Freigabe ist dann verbraucht. Zeigt schon das Lesen der Ausgabengrenze `spent + cost > spend_limit`, folgt die Zeile `denied` mit Grund `budget`, der Aufruf endet mit `budget` und die Freigabe bleibt unverbraucht. Scheitert der Anker nach geschriebener `allowed`- oder `shadow_denied`-Zeile, schreibt der Kern eine Zeile `audit_failed` mit `reason` `audit_failed`; der Ausführer wird nicht aufgerufen, der Aufruf endet mit `audit_failed`. Scheitert der Anker nach einer Zeile `denied`, `consume_failed` oder `session_start`, bleibt diese Zeile allein stehen, es folgt keine Schliesszeile, nichts wird ausgeführt, und der Aufruf endet mit `audit_failed`. Die fehlende Ankerdeckung dieser Zeilen ist über `audit verify --anchor` sichtbar (R48). Scheitert das Schreiben der `allowed`-Zeile selbst, entsteht keine Zeile und der Aufruf endet mit `audit_failed`. Scheitert der Anker nach der Ausführung, bleibt die `tool_result`-Zeile stehen, die Antwort ändert sich nicht, und die Lücke ist über R48 sichtbar. Scheitert das Schreiben der `tool_result`-Zeile, endet die Kette auf `allowed` ohne Partner; R48 meldet das, und der Aufrufer erhält das Ergebnis des Ausführers (R52). Deshalb entsteht in keinem dieser Zweige eine Waise aus einem Fehlschlag der Ausgabengrenze. |

### 7.7 MCP-Proxy

| ID | Anforderung |
|---|---|
| R50 | `toolgatehouse proxy` spricht MCP über stdio oder Streamable HTTP unter `/mcp`. Die Sitzung kommt aus `Authorization: Bearer` (HTTP) oder aus `TGH_SESSION_TOKEN` (stdio). Ein fehlendes oder unbekanntes Token beendet den Proxy im stdio-Betrieb mit Exitcode 2 und deutscher Meldung. |
| R51 | `tools/list` liefert nur Werkzeuge, deren Policy bestätigt und aktuell ist und deren Scope die Sitzung hält. |
| R52 | `tools/call` geht durch `Gateway.call`. Der Proxy übergibt dem Kern den Ausführer, der den MCP-Aufruf an den Server schickt. Erlaubt kommt der Inhalt des Servers zurück; abgewiesen kommt ein Ergebnis mit `isError: true` und dem Text `Code: Grund` zurück; ein Werkzeugfehler oder eine Zeitüberschreitung kommt mit `isError: true` und dem Text `tool_error: <Grund>` zurück. Der Server wird bei Abweisung nicht aufgerufen; die Zeile `tool_result` schreibt der Kern. |
| R53 | Der Name nach aussen ist `server__tool` aus einer Tabelle, die beim Start aus Manifest und Serverliste gebaut wird; er dient nur der Anzeige nach aussen, Antworten werden über die JSON-RPC-Kennung der Anforderung zugeordnet, nicht über den Namen. Server-IDs folgen R1. Ein Name, der doppelt vergeben ist, verhindert den Start mit Exitcode 2. |
| R54 | Der Proxy spricht nur Server aus `TGH_SERVERS_FILE` an und reicht keine Anfrage an ein anderes Ziel weiter. |
| R55 | Der Proxy ist ein eigener Prozess. Die Bibliothek `toolgatehouse.core` ist derselbe Kern für eigene Schleifen im selben Prozess; diese Betriebsart ist schwächer, weil der Agent die Prüfung überspringen kann (RIS9). |

### 7.8 Betrieb und Grenzen

| ID | Anforderung |
|---|---|
| R56 | Verbindliche CLI-Kommandos: `discover`, `policy confirm`, `policy status`, `session add`, `session revoke`, `token add`, `approval`, `proxy`, `audit verify`, `preflight`. `approval` startet die FastAPI-Anwendung aus R27, `approval drop <id>` hebt eine Anfrage auf (R62), `proxy` den Proxy aus R50, `session revoke <id>` beendet eine Sitzung (R67). |
| R57 | SQLite läuft mit `journal_mode=WAL` und `busy_timeout=5000`. Schreibtransaktionen sind kurz. |
| R58 | Konfigurationsfehler und ungültige Dateien beenden den Start mit Exitcode 2 und deutscher Meldung auf der Standardfehlerausgabe. Der Proxy ist die einzige ausgelieferte Prozessform des Gateways. Für die Bibliothek `toolgatehouse.core` gilt das nicht: sie wirft beim Erzeugen bei jedem startblockierenden Konfigurationsfehler (fehlendes, doppeltes oder `http`-Ankerziel ausserhalb Loopback, leeres `TGH_APPROVAL_TOKEN`, `http`-URL nach R61) einen Fehler mit Code `audit_failed` und beendet den Wirtsprozess nicht. |
| R59 | `toolgatehouse preflight` arbeitet mit Ersatzwerkzeugen, eigener SQLite-Datei, eigener Protokolldatei, eigener Ankerdatei und einem Ersatz für den Freigabedienst im selben Prozess; `TGH_ANCHOR_URL` wird nicht benutzt, und es spricht die echten Dienste nie an. Die Ausgabe nennt die Trifecta-Markierung nach R20. Fälle je Werkzeug: alle Schemaprüfungen, die das Schema hergibt; Pfadfall bei `path_within`; Hostfall bei `host_allow`; Empfängerfall bei `domain_allow`; ein Werkzeug ohne aufgezählte Felder unter `properties`, das jedes Argument mit `bad_arguments` abweist; Grenzfall der Redaktionsliste (`card` trifft `card`, nicht `card_holder`); dazu Scope fehlt, unbestaetigt, veraltet, ungültige Policy, Aufrufgrenze, Ausgabengrenze, Freigabe fehlt, fremder Digest, abgelaufene Freigabe, verbrauchte Freigabe, geänderte Protokollzeile. Jedes Werkzeug braucht mindestens einen Fall. Preflight setzt für seinen Ersatzaufbau `TGH_APPROVAL_TOKEN` auf einen Nicht-Leerwert, auch wenn die Umgebung es leer lässt; der Ersatz-Freigabedienst im selben Prozess nimmt diesen Wert. Preflight führt eine Grundlinie in `TGH_PREFLIGHT_BASELINE` (K27): je bestätigtem Werkzeug die Namen der Regeln und `definition_sha256`. Fehlt die Datei, schreibt Preflight sie und meldet das. Ein Fehlschlag mit der Meldung `entfernte Kontrolle: <server>/<werkzeug>: <Regel oder Definition>` liegt in drei Fällen vor: ein Werkzeug der Grundlinie ist nicht mehr bestätigt, eine Regel der Grundlinie fehlt beim Werkzeug, oder `definition_sha256` weicht von der Grundlinie ab. Ein Werkzeug, das nicht in der Grundlinie steht, und eine Regel, die nicht in der Grundlinie steht, sind kein Fehlschlag; die Grundlinie wächst nicht von selbst. Mit `preflight --grundlinie-erneuern` schreibt der Betreiber die Grundlinie neu; das ist der einzige Weg, eine Kontrolle bewusst wegzunehmen. Exitcode 1 bei jedem Fehlschlag und bei fehlendem Fall. |
| R60 | Python 3.12 oder neuer. Der Kern `toolgatehouse.core` nutzt nur die Standardbibliothek. |
| R61 | Freigabedienst und Proxy binden standardmässig an `127.0.0.1`. Für andere Adressen gilt: nur hinter einem TLS-Endpunkt; das Cookie trägt dann `Secure`. `TGH_APPROVAL_URL` und `TGH_ANCHOR_URL` ausserhalb von Loopback nur mit `https`; sonst startet der Proxy nicht (Exitcode 2) und die Bibliothek wirft `audit_failed` (R58). Die README enthält beide Auflagen. |
| R62 | `toolgatehouse approval drop <id>` setzt eine Anfrage auf `expired`; danach erzeugt R29 eine neue Anfrage. Ein abgelehnter Aufruf ist damit nicht dauerhaft gesperrt. |
| R63 | `entry_hash` und die Kette schreibt allein `audit.py`. Im Paket nutzen `audit.py` (Anker-POST), `discover.py` (MCP) und `approval_client.py` (Freigabedienst) `httpx`; `core.py` importiert weder `audit` noch `httpx` und bekommt die Schreibstelle, den Freigabe-Client, den Ausführer und die geladenen, geprüften Policy-Objekte von `policy.py` als Aufruf übergeben; der Client liegt in `approval_client.py`. Der Ausführer ist eine Funktion `(server, tool, args) -> Ergebnis`, die der Proxy oder die eigene Schleife bereitstellt. |
| R64 | Der Proxy ruft beim Start je Server `tools/list` und vergleicht die Hashes mit dem Manifest. Weicht ein Werkzeug ab oder fehlt es im Manifest, startet der Proxy nicht, Exitcode 2, und nennt Server und Werkzeug. |
| R65 | Die Grösse der Argumente eines Aufrufs ist auf `TGH_ARG_LIMIT_BYTES` begrenzt (kanonisches JSON); darüber ergibt der Aufruf `bad_arguments`, ohne Ausführung. In `args_redacted`, im Protokoll und auf der Freigabeseite wird ein längerer Einzelwert auf 200 Zeichen gekürzt, mit Hinweis auf die Kürzung; in der Freigabeansicht nennt ein gekürzter Wert wie ein redigierter die Gesamtlänge und die ersten acht Hexzeichen von sha256 des vollen Wertes (R34). |
| R66 | Ein Werkzeugaufruf endet nach `TGH_TOOL_TIMEOUT_S`; danach gilt der Aufruf als `tool_error` mit dem Text der Zeitüberschreitung. Die Zeile `tool_result` trägt diesen Text im Feld `result`; die Zähler bleiben gebucht; an den Client geht ein Ergebnis mit `isError: true` und dem Text `tool_error: <Grund>` (R52). |
| R67 | `toolgatehouse session revoke <id>` setzt `expires_at` der Sitzung in die Vergangenheit; jeder weitere Aufruf mit ihrem Token ergibt `session_expired` (R24). |
| R68 | Das Anfügen an die Kette ist je Prozess durch eine Sperre gestaffelt (`flock` auf `audit.jsonl` oder gleichwertig); gelesen, `prev` gesetzt und geschrieben wird in einer Sperre, damit zwei gleichzeitige Aufrufe keine doppelten `prev`-Werte erzeugen. Nur ein Prozess nutzt eine Kombination aus `TGH_AUDIT_PATH` und `TGH_ANCHOR_PATH`; jeder weitere Proxy oder Dienst braucht eigene Pfade. Die README nennt die Auflage. |

## 8. Aufbau

| Baustein | Aufgabe | Technik | Datei |
|---|---|---|---|
| Kern | Policy prüfen, Prüfkette, Budgets, Digest, Redaktion | Standardbibliothek | `src/toolgatehouse/core.py` |
| Ablage | Sitzungen, Freigaben, Zähler | sqlite3 | `src/toolgatehouse/store.py` |
| Protokoll | JSON-Zeilen, Kette, Anker | Standardbibliothek, httpx für `TGH_ANCHOR_URL` | `src/toolgatehouse/audit.py` |
| Freigabe-Client | HTTP an den Freigabedienst, dem Kern übergeben | httpx | `src/toolgatehouse/approval_client.py` |
| Erkennung | `tools/list` lesen, Manifest und Entwurf schreiben | mcp, httpx | `src/toolgatehouse/discover.py` |
| Policy | YAML lesen, Regeln prüfen, Bestätigung schreiben | PyYAML | `src/toolgatehouse/policy.py` |
| Freigabedienst | FastAPI-App mit Tokens, Rollen, Transaktionen, Seite | FastAPI, Jinja2-freie HTML-Vorlage | `src/toolgatehouse/approval.py` |
| Proxy | MCP über stdio und HTTP, Werkzeugfilter, Aufrufweiterleitung | mcp, uvicorn | `src/toolgatehouse/proxy.py` |
| CLI | die Kommandos aus R56 | argparse | `src/toolgatehouse/cli.py` |
| Preflight | Angriffsfälle und Ausführung gegen den Kern | Standardbibliothek | `src/toolgatehouse/preflight.py` |
| Tests | die Tests aus §13 | pytest | `tests/` |

Datenfluss eines Aufrufs im Proxy:

1. Client schickt `tools/call` mit Token an `/mcp`.
2. Proxy löst das Token zur Sitzung auf (R22).
3. Proxy ruft `Gateway.call(session, server, tool, args)` mit der aufgelösten Sitzung.
4. Das Gateway prüft die Kette aus R13; braucht es eine Freigabe, ruft es den Dienst (R29, R31).
5. Das Gateway protokolliert und schickt den Anker (R43 bis R49).
6. Der Kern ruft den Ausführer; der Proxy reicht damit den MCP-Aufruf an den Server weiter. Der Kern schreibt die Zeile `tool_result` und gibt das Ergebnis an den Client (R49, R52).

## 9. Konfiguration

Umgebungsvariablen, Präfix `TGH_`:

| ID | Schlüssel | Standard | Bedeutung |
|---|---|---|---|
| K1 | `TGH_DB_PATH` | `./toolgatehouse.db` | SQLite-Datei für Sitzungen und Freigaben |
| K2 | `TGH_POLICY_DIR` | `./policies` | Verzeichnis der Policy-Dateien |
| K3 | `TGH_MANIFEST_PATH` | `./manifest.json` | Manifest aus der Erkennung |
| K4 | `TGH_SERVERS_FILE` | `./servers.yaml` | Liste der MCP-Server: `id`, `transport` (`stdio` oder `http`), `command` und `args` oder `url` |
| K5 | `TGH_AUDIT_PATH` | `./audit.jsonl` | Protokolldatei |
| K6 | `TGH_ANCHOR_PATH` | leer | Ankerdatei, eine Zeile je Eintrag |
| K7 | `TGH_ANCHOR_URL` | leer | Ankerziel per HTTP-POST |
| K8 | `TGH_APPROVAL_URL` | `http://127.0.0.1:8600` | Adresse des Freigabedienstes |
| K9 | `TGH_APPROVAL_HOST` | `127.0.0.1` | Bindeadresse des Dienstes |
| K10 | `TGH_APPROVAL_PORT` | `8600` | Port des Dienstes |
| K11 | `TGH_APPROVAL_TOKENS_FILE` | `./approval-tokens.yaml` | Tokens mit Subjekt und Rolle |
| K12 | `TGH_APPROVAL_TOKEN` | leer | Token der Rolle `gateway` für den Gateway-Prozess |
| K13 | `TGH_APPROVAL_TTL_S` | `300` | Lebensdauer einer Freigabe in Sekunden, wie im Artikel fünf Minuten |
| K26 | `TGH_COOKIE_TTL_S` | `28800` | Lebensdauer des Cookies `tgh_approve` in Sekunden (R40), acht Stunden |
| K14 | `TGH_SESSION_TTL_S` | `3600` | Lebensdauer einer Sitzung in Sekunden, eine Stunde |
| K15 | `TGH_MAX_CALLS` | `20` | Aufrufgrenze, wenn die Sitzung keine setzt, wie im Artikel; ein freigabepflichtiger Aufruf verbraucht zwei Einheiten (R19) |
| K16 | `TGH_SPEND_LIMIT` | `0.0` | Ausgabengrenze, wenn die Sitzung keine setzt; 0.0 sperrt Aufrufe mit Kosten (R23) |
| K17 | `TGH_REDACT_KEYS` | leer | zusätzliche Schlüsselnamen für die Redaktion, durch Komma getrennt |
| K18 | `TGH_PROXY_HOST` | `127.0.0.1` | Bindeadresse des Proxys |
| K19 | `TGH_PROXY_PORT` | `8700` | Port des Proxys |
| K20 | `TGH_LOG_LEVEL` | `info` | Protokollstufe für Fehlerdiagnose |
| K21 | `TGH_SESSION_TOKEN` | leer | Sitzungstoken für den stdio-Transport (R50) |
| K22 | `TGH_ANCHOR_TIMEOUT_S` | `2` | Zeitlimit des Anker-POST in Sekunden |
| K23 | `TGH_ARG_LIMIT_BYTES` | `65536` | Obergrenze der Argumente eines Aufrufs in Bytes (R65) |
| K24 | `TGH_TOOL_TIMEOUT_S` | `60` | Zeitlimit eines Werkzeugaufrufs in Sekunden (R66) |
| K25 | `TGH_APPROVAL_TIMEOUT_S` | `5` | Zeitlimit eines Aufrufs an den Freigabedienst in Sekunden (R38) |
| K27 | `TGH_PREFLIGHT_BASELINE` | `./preflight_baseline.json` | Grundlinie der Preflight-Kontrollen (R59) |
| K28 | `TGH_DISCOVER_TIMEOUT_S` | `30` | Zeitlimit der Erkennung je Server in Sekunden (R1) |

## 10. Schnittstellen des Freigabedienstes

| ID | Pfad | Methode | Rolle | Eingabe | Ausgabe | Fehler |
|---|---|---|---|---|---|---|
| API1 | `/v1/requests` | POST | `gateway` | `subject`, `server`, `tool`, `args`, `request_reason` | `id`, `digest`, `state`, `request_reason`, `decision_reason` | 401, 403, 422 |
| API2 | `/v1/requests/{id}/consume` | POST | `gateway` | — | `state` | 401, 403, 404, 409 |
| API3 | `/v1/requests/{id}/approve` | POST | `approve` | optional `decision_reason` | `state`, `expires_at` | 401, 403, 404, 409 |
| API4 | `/v1/requests/{id}/deny` | POST | `approve` | `decision_reason` | `state` | 401, 403, 404, 409, 422 |
| API5 | `/v1/requests` | GET | `read`, `approve` | Filter `state` | Liste der Anfragen | 401, 403, 422 |
| API6 | `/v1/requests/{id}` | GET | `read`, `approve` | — | eine Anfrage | 401, 403, 404 |
| API7 | `/healthz` | GET | keine | — | `{"ok": true}` | — |
| API8 | `/` | GET | `approve` per Cookie | — | Freigabeseite oder Anmeldeformular | — |
| API9 | `/login` | POST | keine | Formularfeld `token` | 303 auf die Seite, Cookie | 401, 403 |
| API10 | `/ui/requests/{id}/approve` | POST | `approve` per Cookie | — | 303 auf die Seite | 401, 403, 404, 409 |
| API11 | `/ui/requests/{id}/deny` | POST | `approve` per Cookie | Formularfeld `reason` | 303 auf die Seite | 401, 403, 404, 409, 422 |

## 11. Datenmodell

| ID | Objekt | Ort | Inhalt |
|---|---|---|---|
| DM1 | Manifest | `TGH_MANIFEST_PATH` | Server, `fetched_at`, Werkzeuge mit Definition und `definition_sha256` |
| DM2 | Policy | `TGH_POLICY_DIR/<server>.yaml` | `mode`, Werkzeuge mit Scope, Tags, Freigabe, Kosten, Regeln, Bestätigung |
| DM3 | Sitzung | Tabelle `sessions` | `id`, `subject`, `scopes`, `max_calls`, `spend_limit`, `calls`, `spent`, `created_at`, `expires_at`, `token_sha256` |
| DM4 | Freigabe | Tabelle `approvals` | `id`, `digest`, `subject`, `server`, `tool`, `args_redacted` (Anzeige je Wert: `[redacted]`, Länge, `hash8`), `args_sha256`, `state` (`pending`, `granted`, `denied`, `expired`, `consumed`), `created_at`, `expires_at`, `decided_by`, `decided_at`, `request_reason`, `decision_reason` |
| DM5 | Protokoll | `TGH_AUDIT_PATH` | Zeilen nach R43 |
| DM6 | Anker | `TGH_ANCHOR_PATH` oder `TGH_ANCHOR_URL` | `seq`, `entry_hash`, `ts` je Eintrag |
| DM7 | Serverliste | `TGH_SERVERS_FILE` | `id`, `transport`, `command`, `args`, `url` |
| DM8 | Tokens | `TGH_APPROVAL_TOKENS_FILE` | `sha256`, `subject`, `role` |

## 12. Risiken

| ID | Risiko | Wirkung | Gegenmassnahme |
|---|---|---|---|
| RIS1 | Ein Werkzeugserver schreibt Anweisungen in Name oder Beschreibung. | Das Modell folgt dem Fremdtext. | Das Schema speist nur den Entwurf. Wirksam wird eine Regel erst durch die menschliche Bestätigung, gebunden an den Hash (R8, R9); eine geänderte Definition macht sie ungültig (R2, R10). Die README verlangt, die Definition im Manifest vor `policy confirm` zu lesen (§0, §20). |
| RIS2 | Die Erkennung startet fremden Code. | Code läuft auf dem Gateway-Rechner. | Nur Server aus der Datei des Betreibers (R5); Betrieb unter eigenem Benutzer, Empfehlung Container (NZ4); Hinweis in der README. |
| RIS3 | Der Anker liegt auf derselben Platte. | Wer die Platte ändert, ändert beides. | Ankerziel ist konfigurierbar (R47); `TGH_ANCHOR_PATH` ist ein lokaler Pfad, `TGH_ANCHOR_URL` setzt einen Endpunkt mit POST und GET voraus, den der Betreiber selbst bereitstellt (das Projekt liefert keinen); die README nennt beides; Prüfung meldet fehlenden Anker. |
| RIS4 | Der Freigabedienst ist nicht erreichbar. | Kein Aufruf mit Freigabepflicht geht durch. | Bewusst: `approval_unreachable` statt Durchlass (R38); der Ausfall ist sichtbar, nicht still. |
| RIS5 | Schattenmodus führt aus, was verboten wäre. | Schaden im Lernbetrieb. | Modus steht je Server in der Datei (R7); Vorgabe `enforce`; `shadow_denied` im Protokoll; Test T19 prüft beide Modi; Aufruf- und Ausgabengrenze buchen auch im Schattenmodus (R18, R19, R26). |
| RIS6 | Ein Werkzeug ist zu grob, zum Beispiel liest und schreibt ein Werkzeug. | Scope schützt nicht die feine Wirkung. | Preflight verlangt je Werkzeug Angriffsfälle (R59); Tags und Regeln je Werkzeug; Hinweis in der README. |
| RIS7 | Zwei Schreiber auf SQLite blockieren einander. | Aufrufe warten bis `busy_timeout`, dann `store_busy`. | Kurze Transaktionen (R57); WAL; der Fehler ist ein fester Code (R15); bei Bedarf andere Datenbank hinter derselben Schnittstelle (A5). |
| RIS8 | Token stehen im Klartext in einer Datei, im Cookie oder im Prozessumfeld (`TGH_APPROVAL_TOKEN`, `TGH_SESSION_TOKEN`); `session add` und `token add` geben ein Token einmal aus. | Wer Datei, Browser oder Umfeld liest, gibt frei. | Tokens nur als Hash in der Datei (R35); Dateirechte 600; Cookie `HttpOnly`, `SameSite=Strict` und Frist `TGH_COOKIE_TTL_S` (R40); Bindung an Loopback oder TLS (R61); Klickjacking verhindert `frame-ancestors 'none'` (R41); ein Sitzungstoken widerruft der Betreiber mit `session revoke` (R67). Restrisiko: das Prozessumfeld und die einmalige Ausgabe sind für denselben Benutzer lesbar; die README nennt das. |
| RIS9 | Betrieb als Bibliothek im Agent-Prozess. | Der Agent kann die Prüfung überspringen. | Betriebsart ist getrennt benannt (R55); Produktion über den Proxy als eigenen Prozess; Hinweis in der README. |
| RIS10 | Das MCP-SDK ändert Schnittstellen. | Erkennung oder Proxy brechen. | Fassung gepinnt; SP1 prüft die Form vor dem Bau; Protokollfehler enden als deutscher Fehler. |
| RIS11 | Der Betreiber setzt `cost` zu niedrig. | Die Ausgabengrenze greift zu spät. | `cost` ist eine Pflichtzahl je Werkzeug (R7); ein Werkzeug mit Tag `write` und `cost` 0 wird nicht bestätigt (R9); Preflight prüft die Grenze mit der deklarierten Zahl (R59, T13). |
| RIS12 | Ein Agent tastet Grenzen über die Fehlercodes ab. | Er lernt Scope, Budget und Freigabepflicht. | Bewusst in Kauf genommen, weil das Modell umlenken soll (Z6): die Sitzung begrenzt Aufrufe und Ausgaben (R26), die Details stehen im Protokoll, im Zweifel enge Sitzung anlegen. |
| RIS13 | Ein Werkzeug trägt einen handlungsbestimmenden Wert unter einem Geheimnis-Schlüsselnamen, zum Beispiel eine Kontonummer im Feld `token`. | Der Mensch gibt frei, ohne den Wert zu sehen. | Die Freigabeansicht zeigt Länge und Fingerabdruck (R34, R45); der Digest bindet den vollen Wert (R30); Bestätigung verweigert Zusatzregeln auf solchen Feldern (R9); Hinweis in der README. Restrisiko: der Fingerabdruck hat 32 Bit und ist durchsuchbar, weshalb ein kleines Wertefeld erratbar bleibt; die README nennt das. |
| RIS14 | Ein versehentliches Ablehnen sperrt das Tupel aus Subjekt, Server, Werkzeug und Argumenten dauerhaft. | Der Aufruf bleibt abgelehnt, bis sich die Argumente ändern. | Bewusst: eine Ablehnung bleibt stehen (R29); der Betreiber hebt sie mit `approval drop` auf (R62), danach entsteht eine neue Anfrage (R29). |
| RIS15 | Die Ausgabengrenze scheitert erst nach dem Verbrauch der Freigabe. | Freigabe verbraucht, nichts ausgeführt; der Mensch muss neu freigeben. | Die Grenze wird vor der Freigabe gelesen (R13); gebucht wird bedingt nach dem Verbrauch (R26, R49); der Fall ist ein Rennen und wird gemeldet, nicht verschwiegen. |
| RIS16 | Wer die SQLite-Datei ändert, ändert `decided_by`, `decided_at`, `request_reason` und `decision_reason` in `approvals` spurlos. | Freigabenachweis ist nicht manipulationsfest. | Z5 ist auf die Entscheidungen des Gateways begrenzt; die Datenbank liegt auf dem Gateway-Rechner unter dessen Benutzer; die Kette nennt je Anfrage `request_id` und Zeit, und die Ausführung erscheint als `allowed` nur nach einem Verbrauch. |
| RIS17 | Protokoll, Anker und SQLite wachsen ohne Grenze; ist die Platte voll, scheitert jedes Schreiben. | Jeder Aufruf endet mit `audit_failed`; die Prüfstelle steht still. | Bewusst fail-closed (R49). Aufbewahrung und Rotation sind Betriebsarbeit: vor einer Rotation `audit verify --anchor` laufen lassen, danach den Anker weiterführen; die Einträge des alten Segments bleiben nach R48 zulässig. Das Vorgehen steht in der README. Eine Störung des Ankerziels erzeugt eine `audit_failed`-Schliesszeile; sie und die von ihr geschlossene Zeile brauchen nach R48 keinen Ankereintrag, die Prüfung besteht also. Restrisiko: dieses Paar ist unverifizierbar, solange es am Kettenende steht; wer `audit.jsonl` schreiben kann, ändert oder löscht es unbemerkt; eine spätere Rotation beendet das. Die README nennt das. |
| RIS18 | Ein Werkzeugserver ändert ein Werkzeug während der Laufzeit des Proxys. | Der Proxy arbeitet mit einer Bestätigung auf die alte Definition weiter. | Der Proxy vergleicht beim Start jeden Hash mit dem Manifest und startet bei Abweichung nicht (R64); nach jeder Server-Änderung laufen `discover`, `policy confirm` und ein Neustart; die README nennt das. Der laufende Betrieb bis zum Neustart bleibt offen. |
| RIS19 | Der Agent erreicht einen Werkzeugserver direkt, am Proxy vorbei. | Die Prüfung wird umgangen. | Betriebsvoraussetzung: Der Server ist nur für den Proxy-Prozess erreichbar (Loopback oder eigenes Netz); die README nennt die Auflage; §0 und NZ4 sagen sie. |
| RIS20 | Ein Werkzeugserver hängt und beantwortet den Aufruf nicht. | Der Proxy blockiert bis zur Zeitgrenze; Zähler und Freigabe sind gebucht. | Zeitlimit `TGH_TOOL_TIMEOUT_S` (R66); danach `tool_error` mit Text in `result`; die Grenze ist eine bewusste Obergrenze, kein Abbruch des Servers. Eine Wirkung des Werkzeugs kann nach dem Zeitlimit noch eintreten; `tool_result` hält die Beobachtung des Gateways fest, nicht den Endzustand des Werkzeugs. |
| RIS21 | Ein Werkzeug gibt Argumentinhalte, auch redigierte Werte, im Fehlertext zurück. | Der Fehlertext steht unredigiert im Protokoll (`result`). | `result` wird auf 200 Zeichen gekürzt (R43), aber nicht redigiert; die README nennt das; der Digest und die Argumente bleiben geschützt, nur der Werkzeugtext nicht. |
| RIS22 | Zwei Schreiber auf derselben Kette, durch gleichzeitige Aufrufe oder zwei Proxy-Prozesse mit denselben Pfaden. | Doppelte `prev`-Werte; `audit verify` ist dauerhaft falsch. | Gestaffeltes Anfügen je Prozess und ein Pfad-Ziel je Prozess (R68); `audit verify` meldet den Schaden sofort; die README nennt die Auflage. |

## 13. Tests

| ID | Test | Prüft |
|---|---|---|
| T1 | Gleiche Werkzeugdefinition ergibt gleichen `definition_sha256`; eine geänderte Beschreibung ergibt einen anderen. | R2 |
| T2 | Erkennung schreibt Manifest und Entwurf; ein zweiter Lauf lässt eine bestätigte Policy unverändert und markiert ein geändertes Werkzeug als veraltet; ein neues Werkzeug auf einem Server mit bestehender Policy erscheint im Entwurf. | R3, R10 |
| T3 | Ein Entwurf setzt `approval: false`, `cost: 0`, `tags: []` und `rules: {}` und trägt keine Kopie der Schemaprüfungen. | R4 |
| T4 | `policy confirm` setzt Bestätigung, Benutzer und Zeitpunkt; `policy status` meldet `bestaetigt`. | R9, R10 |
| T5 | Nach Änderung einer Regel oder der Definition an der bestätigten Datei meldet `policy status` `veraltet` und das Gateway verweigert mit `policy_stale`. | R8, R10, R13 |
| T6 | Fehlerhaftes YAML verhindert den Start; die Meldung nennt die Zeile, Exitcode 2. | R11, R58 |
| T7 | Eine Server-ID mit `..` oder `__` oder eine doppelt genannte ID in der Serverliste beendet die Erkennung mit Exitcode 2. | R1, R58 |
| T8 | `policy confirm` verweigert eine Regel für ein fehlendes Feld, eine Regel auf einem Feld mit `token` im Namen, einen unbekannten `kind`, einen fehlenden Pflichtwert (`name`, `scope`, `tags`, `cost` oder `rules`), einen Tag ausserhalb der Aufzählung, `approval` ohne Wahrheitswert, `cost` keine Zahl ab 0, `mode` ausserhalb `enforce`, `shadow`, den Tag `write` mit `cost` 0 und einen fehlenden Manifest-Eintrag; eine gültige Regel auf einem Schemafeld wird angenommen. | R9, R7, R11 |
| T9 | Unbekanntes Werkzeug ergibt `not_allowlisted`; fehlende Policy-Datei ergibt `policy_missing`. | R6, R13, R15 |
| T10 | Unbestätigtes Werkzeug ergibt `unconfirmed`; fehlender Scope ergibt `missing_scope`; Sternchen im Scope passt auf nichts. | R12, R13 |
| T11 | Schemafälle (falscher Typ, fremdes oder fehlendes Argument, Wert ausserhalb des Bereichs oder `enum`, Wert gegen `pattern`) ergeben `bad_arguments` gegen das Manifest-Schema; Pfadfälle (`..`, absoluter Pfad) gegen eine `path_within`-Regel; Hostfälle (anderer Host, `http` statt `https`, Unterdomäne) gegen eine `host_allow`-Regel; Empfängerfälle (fremde Domain, Unterdomäne, fehlendes `@`) gegen eine `domain_allow`-Regel; nichts wird ausgeführt. | R13, R16, R7 |
| T12 | Aufrufgrenze 3: die drei ersten bestehen, der vierte ergibt `budget`. | R13, R26 |
| T13 | Ausgabengrenze 60 mit vier Aufrufen zu 20: drei bestehen, der vierte ergibt `budget`, schreibt eine Zeile `denied` mit Grund `budget` und keine Zeile `allowed`. | R23, R26, R49 |
| T14 | Zwei gleichzeitige Aufrufe an der Aufrufgrenze: genau die erlaubte Zahl läuft, der Rest bekommt `budget`. | R26 |
| T15 | Ein Aufruf nach `TGH_SESSION_TTL_S` ergibt `session_expired`. | R24 |
| T16 | Erlaubter Aufruf erzeugt zwei Zeilen (`allowed`, `tool_result`); abgewiesener eine; beim ersten Aufruf einer Sitzung kommt die Zeile `session_start` hinzu; der abgewiesene läuft nicht. | R14, R49 |
| T17 | Ein Werkzeugfehler ergibt `tool_error`, eine `tool_result`-Zeile mit Fehlertext, die Zähler sind gestiegen. | R19, R49 |
| T18 | Ein Schreibfehler der `allowed`-Zeile nach dem Verbrauch ergibt `audit_failed`, nichts läuft, die Freigabe ist verbraucht. | R49 |
| T19 | Schattenmodus führt die Klassen aus R18 aus, bucht für jeden ausgeführten Aufruf Aufrufzähler und Ausgaben bedingt (R18, R19, R26), legt keine Anfrage an und schreibt `denied` für `bad_arguments` und `budget`; scheitert der Anker nach der `shadow_denied`-Zeile, folgt die Schliesszeile `audit_failed` und nichts läuft; `enforce` führt nicht aus. | R18, R19, R26, R49 |
| T20 | Drei Tags in den erreichbaren Werkzeugen ergeben die Trifecta-Meldung, zwei nicht; die erste Protokollzeile einer Sitzung trägt `decision: session_start` und das Ergebnis im Grund. | R20 |
| T21 | Die erste Protokollzeile trägt 64 Nullen als `prev`, die Kette ist gültig; die Prüfung erkennt eine geänderte Zeile in der Mitte. | R44, R46 |
| T22 | Eine gelöschte letzte Zeile fällt mit `audit verify --anchor` auf: ihr Ankereintrag liegt jenseits des Kettenendes und ist nicht älter als die erste Zeile der Kette. | R48 |
| T23 | Ein Schlüssel mit `token` im Namen erscheint als `[redacted]`, auch in einem Unterobjekt und in einer Liste; der geheime Wert steht nicht in der Datei. | R45 |
| T24 | Der Kern lässt sich ohne Ankerziel, bei beiden Ankerzielen und mit leerem `TGH_APPROVAL_TOKEN` nicht erzeugen und meldet Code `audit_failed`; der Wirtsprozess läuft weiter (R58). | R47, R58, R37 |
| T25 | Ein Ankerziel, das langsamer als `TGH_ANCHOR_TIMEOUT_S` antwortet, ergibt vor der Ausführung `audit_failed`, nichts läuft, und die Kette endet mit `allowed` und `audit_failed`; beide Zeilen brauchen keinen Ankereintrag, `audit verify --anchor` besteht. Nach der Ausführung bleibt die `tool_result`-Zeile stehen und der Aufruf liefert sein Ergebnis. Scheitert der Anker nach `denied`, `consume_failed` oder `session_start`, bleibt diese Zeile allein, der Aufruf endet mit `audit_failed`, und `audit verify --anchor` meldet die Lücke. | R47, R49, R48 |
| T26 | Anlegen liefert `id` und Digest; gleiche Werte ergeben den gleichen Digest, eine geänderte Zahl einen anderen; ein zweiter Aufruf liefert dieselbe `id`. | R29, R30 |
| T27 | Freigeben und Verbrauchen führt genau einmal aus; der zweite Verbrauch ergibt HTTP 409. | R31, R32 |
| T28 | Eine Freigabe für Argumente A deckt einen Aufruf mit Argumenten B nicht; der zweite Aufruf braucht eine eigene Freigabe. | R30, R31 |
| T29 | Eine Freigabe älter als die Frist ergibt beim erneuten Aufruf `approval_required` mit neuer Anfrage; ein Verbrauch einer abgelaufenen Freigabe im Rennen ergibt HTTP 409 und `approval_expired`. | R29, R33, R39 |
| T30 | Ablehnen ergibt `approval_denied`, lässt `expires_at` leer; ein erneuter Aufruf bleibt abgelehnt. | R32, R29, R39 |
| T31 | Ein nicht erreichbarer Dienst und eine Antwort mit HTTP 403 oder 401 ergeben `approval_unreachable`; nichts wird ausgeführt. | R37, R38 |
| T32 | Das Gateway-Token kann nicht freigeben (HTTP 403), das Freigabe-Token kann nicht anlegen (HTTP 403), Lesen geht mit `read` und `approve`, ohne Token und mit unbekanntem Token HTTP 401. | R22, R35, R36 |
| T33 | Zwei gleichzeitige Verbrauche derselben Freigabe: genau einer bekommt HTTP 200; der Verlierer bekommt HTTP 409 und als Aufrufantwort `approval_required`. | R31, R39 |
| T34 | Nach einem Verbrauch entsteht beim nächsten Aufruf eine neue Anfrage mit neuer `id` und Zustand `pending`; der Aufruf ergibt `approval_required`. | R29 |
| T35 | Die Seite: ohne Cookie das Anmeldeformular mit Status 200, ungültiges Token HTTP 401, Token ohne Rolle `approve` HTTP 403, nach der Anmeldung Liste offener Anfragen mit Anlagegrund und Entscheidungsgrund; Freigeben setzt `granted`, Ablehnen ohne Grund HTTP 422; GET auf die Aktionspfade ändert nichts. | R40, R41, R42 |
| T36 | `token add` gibt ein Token aus; die Datei enthält nur den Hash und hat die Rechte 600; das Token wird angenommen, ein anderes nicht. | R35 |
| T37 | `tools/list` führt nur bestätigte Werkzeuge mit passendem Scope. | R51 |
| T38 | Eine Abweisung kommt als `isError` mit Code und Text zurück, der Server wird nicht aufgerufen; ein erlaubter Aufruf liefert das Ergebnis. | R52 |
| T39 | Zwei Server mit gleichem Werkzeugnamen erscheinen als `server__tool` und kollidieren nicht; ein doppelt vergebener Name verhindert den Start. | R53 |
| T40 | Ein Proxy-Aufruf ohne oder mit unbekanntem Sitzungstoken ergibt über HTTP 401; im stdio-Betrieb endet der Proxy mit Exitcode 2. | R22, R50 |
| T41 | `preflight` endet mit 0 bei guter Policy und bei einem Werkzeug oder einer Regel, die nicht in der Grundlinie stehen; mit 1 bei entfernter Kontrolle (Werkzeug der Grundlinie nicht mehr bestätigt, Regel der Grundlinie fehlt, `definition_sha256` weicht ab; auch nach neuer Bestätigung, T80) und mit 1, wenn einem Werkzeug ein Angriffsfall fehlt. | R59 |
| T42 | `preflight` spricht den echten Freigabedienst nicht an, erreicht ein gesetztes `TGH_ANCHOR_URL` nicht, benutzt weder die Betriebsdatenbank noch das Betriebsprotokoll noch die Betriebsankerdatei und läuft auch bei leerem `TGH_APPROVAL_TOKEN` in der Umgebung (R59). | R59 |
| T43 | `approval drop` setzt eine abgelehnte Anfrage auf `expired`; der nächste Aufruf erstellt eine neue Anfrage, und der Betreiber kann erneut freigeben. | R62 |
| T44 | Ein Schreibfehler der `tool_result`-Zeile lässt die Kette auf `allowed` ohne Partner enden; `audit verify` meldet das falsch; der Aufrufer erhält das Ergebnis des Ausführers. | R48, R49 |
| T45 | Ein Argument mit Markup erscheint auf der Freigabeseite nur als Text; die Antwort trägt die CSP mit `frame-ancestors 'none'` und den Kopf `X-Frame-Options: DENY`. | R41 |
| T46 | Ein zweiter Verbrauch derselben Freigabe im Gateway erzeugt die Zeile `consume_failed`, und nichts läuft. | R49 |
| T47 | Eine gesperrte SQLite-Datei, die `busy_timeout` überschreitet, ergibt `store_busy`. | R26, R57 |
| T48 | Der Proxy startet nicht (Exitcode 2, Server und Werkzeug genannt), wenn ein Server eine geänderte Werkzeugdefinition liefert, die vom Manifest abweicht. | R64 |
| T49 | Eine Ankerlücke mitten in der Kette bleibt auch nach späteren Ankereinträgen bei `audit verify --anchor` sichtbar. | R48 |
| T50 | `approval` startet ohne Ankerziel; der Proxy verweigert den Start ohne Ankerziel mit Exitcode 2. | R47, R58 |
| T51 | Nach einem Neustart von Gateway und Freigabedienst sind Sitzungen, Zähler, offene Freigaben und die Kette unverändert; `audit verify` besteht. | R25, R28 |
| T52 | Argumente über `TGH_ARG_LIMIT_BYTES` ergeben `bad_arguments`; ein langer Einzelwert wird im Protokoll auf 200 Zeichen gekürzt mit Hinweis. | R65 |
| T53 | Nach einer Protokollrotation, die wieder bei `seq` 1 beginnt, besteht `audit verify --anchor` mit den Einträgen beider Segmente, auch wenn die Rotation in derselben Sekunde geschieht (`ts` aus R43 mit sechs Stellen). | R48, R43 |
| T54 | Ein Werkzeugserver, der länger als `TGH_TOOL_TIMEOUT_S` nicht antwortet, ergibt `tool_error` mit Text in `result`; die Zähler sind gebucht. | R66 |
| T55 | Ein Freigabedienst, der länger als `TGH_APPROVAL_TIMEOUT_S` nicht antwortet, ergibt `approval_unreachable`; nichts wird ausgeführt. | R38 |
| T56 | Ein Fehlertext eines Werkzeugs mit mehr als 200 Zeichen erscheint in `tool_result` gekürzt mit Hinweis. | R43 |
| T57 | Zwei gleichzeitige `POST /v1/requests` mit gleichem Digest erzeugen genau eine `id`; beide Antworten tragen sie. | R29 |
| T58 | Eine umgeschriebene Kette mit neu hinzugefügten Ankereinträgen für alte `seq` fällt bei `audit verify --anchor` auf, weil diese Einträge nicht älter als die erste Zeile sind. | R48 |
| T59 | wird `TGH_REDACT_KEYS` um einen Schlüssel erweitert, auf dem eine bestätigte Regel sitzt, meldet das Gateway nach Neustart `policy_stale`; ein Listeneintrag trifft nur bei exakter kleingeschriebener Gleichheit. | R11, R45 |
| T60 | Die Freigabeansicht nennt bei einem redigierten oder gekürzten Wert Gesamtlänge und Fingerabdruck. | R34, R45, R65 |
| T61 | Der Kern ruft den übergebenen Ausführer auf und schreibt die Zeile `tool_result` selbst. | R49, R52, R63 |
| T62 | Ändert sich `definition_sha256` im Manifest, verweigert ein Aufruf mit `policy_stale` und `policy status` meldet `veraltet`. | R10, R13 |
| T63 | Ein Aufruf an einen Freigabedienst, dessen Antwort einen anderen Digest trägt als der selbst berechnete, ergibt `approval_unreachable` und führt nicht aus. | R13 |
| T64 | Die Preflight-Ausgabe nennt die Trifecta-Markierung mit drei Tags und nicht bei zwei Tags. | R20, R59 |
| T65 | `TGH_APPROVAL_URL` mit `http` auf einer Adresse ausserhalb von Loopback lässt den Kern nicht erzeugen (`audit_failed`); der Proxy startet nicht (T75). | R61, R58 |
| T66 | Eine Policy-Datei mit unbekanntem `mode`, Tag ausserhalb der Aufzählung, `approval: "ja"` oder `cost: -1` verhindert den Start mit Exitcode 2 und deutscher Meldung mit Zeile. | R7, R11, R58 |
| T67 | Die Erkennung ruft einen zusätzlich erreichbaren, nicht in `TGH_SERVERS_FILE` genannten Server nicht auf und schreibt keine Zeile. | R5 |
| T68 | Ein `tools/call` auf eine Server-ID ausserhalb von `TGH_SERVERS_FILE` wird nicht weitergeleitet und ergibt einen festen Fehler. | R54 |
| T69 | `discover`, `policy confirm`, `policy status`, `session add`, `session revoke`, `token add`, `approval drop <id>`, `audit verify` und `preflight` laufen ohne Ankerziel. | R47 |
| T70 | Ein leeres `TGH_APPROVAL_TOKEN` verhindert den Start des Proxys mit Exitcode 2. | R37, R58 |
| T71 | `TGH_APPROVAL_URL` mit `http` ausserhalb von Loopback verhindert den Start des Proxys mit Exitcode 2. | R61, R58 |
| T72 | Nach `session add` enthält `sessions.token_sha256` nur den Hash und nie das Hex-Token; die Ausgabe ist das Hex-Token; ein falsches Token ergibt HTTP 401. | R21, R22 |
| T73 | `TGH_ANCHOR_URL` mit `http` auf einer Adresse ausserhalb von Loopback lässt den Kern nicht erzeugen (`audit_failed`); der Proxy startet nicht (T75). | R61, R58 |
| T74 | Nach `session revoke` ergibt jeder Aufruf mit dem alten Token `session_expired`. | R67, R24 |
| T75 | Der Proxy startet nicht mit Exitcode 2: ohne Ankerziel, bei beiden Ankerzielen, mit leerem `TGH_APPROVAL_TOKEN`, mit `http`-Adresse ausserhalb Loopback für `TGH_APPROVAL_URL` oder `TGH_ANCHOR_URL`. | R37, R47, R58, R61 |
| T76 | Der Proxy schreibt keine Protokollzeile; Schreiber jeder Zeile ist der Kern. | R52, R63 |
| T77 | Beim Zeitlimit nach R66 geht an den Client `isError: true` mit dem Text `tool_error: <Grund>`. | R52, R66 |
| T78 | Zwei gleichzeitige erlaubte Aufrufe erzeugen zwei verschiedene `prev`-Werte und eine gültige Kette; ein zweiter Prozess mit denselben Pfaden wird nach der README nicht betrieben. | R68 |
| T79 | Wird die Policy-Datei während des Betriebs ungültig, verweigert der nächste Aufruf mit `policy_invalid` und einer Zeile `denied`; die alte Policy gilt nicht weiter; nach Wiederherstellung einer gültigen Datei läuft ein Aufruf wieder. | R11, R43 |
| T80 | Preflight schreibt beim ersten Lauf die Grundlinie und meldet das; nach Entfernen einer Regel und neuer Bestätigung meldet er `entfernte Kontrolle: <server>/<werkzeug>: <Regel>` mit Exitcode 1; `preflight --grundlinie-erneuern` schreibt die Grundlinie neu und der Lauf besteht wieder; ein Werkzeug oder eine Regel, die nicht in der Grundlinie stehen, ist kein Fehlschlag. | R59 |
| T81 | Ein Server, der nicht verbindet oder länger als `TGH_DISCOVER_TIMEOUT_S` nicht antwortet, beendet `discover` mit Exitcode 2, deutscher Meldung mit Server-ID und ohne neues Manifest und ohne neuen Entwurf. | R1 |

## 14. Spikes

| ID | Frage | Vorgehen | Ergebnis geht nach |
|---|---|---|---|
| SP1 | Liefert das MCP-SDK `tools/list` mit Schema und Anmerkungen über stdio und Streamable HTTP in der gepinnten Fassung? | Kleiner Testserver, Aufruf über beide Transporte, Antwortform und Feldnamen festhalten | R1, R2, R4, R50, RIS10 |
| SP2 | Verhindern SQLite mit WAL und bedingte Transaktionen Überbuchung von Zählern und Verbrauchen? | Zwei Prozesse, ein bedingtes `UPDATE`, Ergebnis zählen | R26, R31, T14, T33 |
| SP3 | Reicht die Regelgrammatik für ein echtes Werkzeug? | Ein echtes MCP-Werkzeug mit Pfadargument, eine `path_within`-Regel und eine `host_allow`-Regel von Hand anlegen, Pfadtraversal und fremden Host prüfen | R7, R59 |

## 15. Stufen

| Stufe | Inhalt | Beweis | Abhängig von |
|---|---|---|---|
| ST1 | Kern, Policy, Sitzung, Budgets, Protokoll, Anker, SQLite | T9 bis T25, T44, T47, T49, T52, T53, T54, T56, T58, T59, T61, T65, T72, T73, T74, T78, T79, SP2 | — |
| ST2 | Freigabedienst mit Tokens, Rollen, Verbrauch, Seite | T26 bis T36, T43, T45, T46, T51, T55, T57, T60, T63 | ST1 |
| ST3 | Erkennung, Entwurf, Bestätigung, Status | T1 bis T5, T7, T8, T62, T67, T81 | ST1, ST2, SP1 |
| ST4 | MCP-Proxy über stdio und HTTP | T6, T37 bis T40, T48, T50, T66, T68, T70, T71, T75, T76, T77 | ST3 |
| ST5 | Preflight mit erzeugten Angriffsfällen | T41, T42, T64, T69, T80, SP3 | ST4, ST2 |

## 16. Abnahmekriterien

| ID | Kriterium |
|---|---|
| AK1 | Ein abgewiesener Aufruf wird nie ausgeführt und kommt als lesbarer Code zurück (T11, T38). |
| AK2 | Kein Werkzeug läuft ohne Bestätigung der aktuellen Definition und Regeln (T5, T10). |
| AK3 | Eine Freigabe deckt genau einen Aufruf und nur die bestätigten Argumente (T27, T28, T33). |
| AK4 | Der Freigabedienst läuft als eigene FastAPI-App; Rollen sind getrennt (T32). |
| AK5 | Der Betreiber legt die Regeln nach der Erkennung fest; die Erkennung ändert sie nicht (T2, T4). |
| AK6 | Eine Änderung in der Mitte und eine gelöschte letzte Zeile im Protokoll fallen auf (T21, T22). |
| AK7 | Beliebige MCP-Clients nutzen das Gateway über stdio oder HTTP (T37 bis T40). |
| AK8 | Die Trifecta-Warnung erscheint für eine Sitzung mit privaten, fremden und äusseren Werkzeugen (T20). |
| AK9 | Ein Mensch gibt eine Anfrage im Browser auf der deutschen Seite frei und lehnt eine andere mit Grund ab (T35). |
| AK10 | Sitzungen, Freigaben und Kette überstehen einen Neustart (T51). |

## 17. Entscheidungen

| ID | Entscheidung | Quelle |
|---|---|---|
| E1 | Die Werkzeuge werden automatisch erkannt. | wörtlich: „Sicherheitsentscheidung und Policies müssen vom Nutzer nach der Werkzeugerkennung festgelegt werden." |
| E2 | Sicherheitsentscheidungen und Policies legt der Nutzer fest; das System trifft sie nicht. | wörtlich: „Sicherheitsentscheidung und Policies müssen vom Nutzer nach der Werkzeugerkennung festgelegt werden." |
| E3 | Die Freigabe ist eine eigene FastAPI-App, die der Nutzer in seine Umgebung einhängt. | wörtlich: „Das System soll eine Freigabe FastAPI erhalten, dann kann der Nutzer das in seine Umgebung integrieren." |
| E4 | Das System ist als Bibliothek mit Adaptern gebaut, damit man es überall einsetzen kann. | wörtlich: „als plugable aufbauen, um es im Zweifel überall einsetzen zu können" |
| E5 | Das Projekt heißt ToolGateHouse. | wörtlich: „ToolGateHouse ist der Name." |
| E6 | Der Freigabedienst liefert zusätzlich eine schlichte deutsche Seite zum Freigeben und Ablehnen (Antwort b auf die Frage nach der Oberfläche). | wörtlich: „b, nach fresh-eye durchlauf" |

## 18. Offene Entscheidungen

Es gibt keine offenen Entscheidungen. Die frühere Frage nach einer Freigabeseite ist mit E6 beantwortet.

## 19. Setup-Plan

| Schritt | Inhalt |
|---|---|
| Verzeichnis | `~/projects/ToolGateHouse` mit `src/toolgatehouse`, `tests`, `policies`, `scripts` |
| Versionierung | `git init`, MIT-Lizenz, `README.md`; ein Commit je Stufe und einer für die Freigabe |
| Werkzeuge | `uv` für Abhängigkeiten und Kommandos; Python 3.12 oder neuer, auf diesem Rechner 3.14.9 |
| Prüfwerkzeuge | pytest, pytest-asyncio, pytest-cov, mypy, ruff, hypothesis, mutmut |
| Prüflauf | `uv run pytest`, `uv run ruff check`, `uv run mypy src`, `uv run mutmut run` |
| Testbestand | neues Projekt, 0 gesammelte Tests vor der ersten Stufe |
| Wächter | `scripts/lint_spec_structure.py`, `scripts/check_decisions.py` und `scripts/check_terms.py` liegen als Kopie der Skill-Fassung aus `~/.hermes/skills/software-development/fresh-eyes-spec-review/scripts/` in `scripts/` (Werkzeug, kein Projektcode). Die drei Skripte sind eigene Dateien des Skills und stehen wie er unter MIT; die aus `google/elephant-goldfish-model` übernommenen Dateien des Skills (Persona, Standard) sind Apache-2.0 und nicht Teil dieses Projekts. In Stufe 1 kommt ein Test dazu, der die Skripte byteweise gegen diese Fassung prüft |
| Dateien für die Prüfung | `EVIDENCE/GAUNTLET-<stufe>.log`, `EVIDENCE/ST<stufe>.md` je Stufe |

Abhängigkeiten mit Begründung:

| Paket | Zweck | Begründung |
|---|---|---|
| fastapi | Freigabedienst, Seite und Proxy-HTTP | Vorgabe aus E3; Router lässt sich in bestehende Apps einhängen |
| uvicorn | ASGI-Server | Begleiter von FastAPI, ein Prozess je Dienst |
| httpx | HTTP für MCP, Freigabedienst und Anker | eigener HTTP-Client für Anker-POST und Freigabe-Client; das MCP-SDK bringt ihn mit; im Teststack für den TestClient von Starlette (FastAPI selbst hängt nicht von httpx ab) |
| mcp | MCP-Client in Erkennung und Proxy | offizielles SDK; ein eigener JSON-RPC-Client wäre ALT6 (SP1 prüft die Fassung) |
| PyYAML | Policy und Serverliste lesen und schreiben | YAML ist Vorgabe aus R7 und ALT4 |
| pydantic | Konfiguration und Request-Modelle des Freigabedienstes | kommt mit FastAPI, keine zweite Abhängigkeit; die Argumentprüfung im Kern bleibt Standardbibliothek |
| pytest, pytest-asyncio, pytest-cov | Tests und Abdeckung | Standard für den Prüflauf nach old-coder |
| mypy, ruff | Typen und Stil | Gauntlet-Schichten |
| hypothesis | Eigenschaftstests | Digest, Pfadprüfung, Kette haben Invarianten |
| mutmut | Mutationsprüfung | Gauntlet-Schicht; ohne es manuelle Mutanten |

## 20. Betrieb

| Schritt | Befehl | Wirkung |
|---|---|---|
| Erkennen | `uv run toolgatehouse discover` | Manifest und Entwürfe schreiben |
| Definition lesen | `manifest.json` öffnen, Name, Beschreibung und Schema je Werkzeug lesen | Menschliche Prüfung vor der Bestätigung (§0 Schritt 2) |
| Entwurf übernehmen | `policies/<server>.draft.yaml` prüfen, bearbeiten, als `policies/<server>.yaml` ablegen | Datei, die `policy confirm` liest; ohne sie endet der Aufruf mit `policy_missing` |
| Bestätigen | `uv run toolgatehouse policy confirm <server> <tool>` | Bestätigung in die Datei schreiben |
| Sitzung | `uv run toolgatehouse session add --subject bot --scopes srv:tool --max-calls 20 --spend-limit 10` | Sitzung anlegen, Token ausgeben |
| Sitzung widerrufen | `uv run toolgatehouse session revoke <id>` | Sitzung vor Ablauf sperren (R67) |
| Token | `uv run toolgatehouse token add --subject frank --role approve` | Freigabe-Token ausgeben, Hash ablegen |
| Dienste | `uv run toolgatehouse approval`, `uv run toolgatehouse proxy` | Freigabedienst und Proxy starten |
| Freigeben | `http://127.0.0.1:8600/` im Browser öffnen, Token eingeben | offene Anfragen freigeben oder ablehnen |
| Prüfen | `uv run toolgatehouse preflight` | Angriffsfälle prüfen |
| Nachsehen | `uv run toolgatehouse audit verify --anchor` | Kette und Anker prüfen |

## 21. Lieferumfang

| Teil | Inhalt |
|---|---|
| Bibliothek | `toolgatehouse` mit Kern, Ablage, Protokoll, Policy, Freigabe-Client, Erkennung, Preflight |
| Dienste | Freigabedienst mit Seite (FastAPI-App), Proxy (stdio und HTTP) |
| CLI | die Kommandos aus R56 |
| Dokumentation | `README.md` mit Betrieb, Grenzen, Warnung vor Schattenmodus und Bibliotheksbetrieb |
| Nachweise | `EVIDENCE/` je Stufe |

## 22. Freigabe

Die Fassung ist ein Vorschlag. Der Bau beginnt nach der Freigabe durch Frank. Offen ist nichts;
die Freigabeseite ist mit E6 beschlossen.

## 23. Revisionshistorie

| Revision | Datum | Änderung |
|---|---|---|
| 1 | 2026-12-29 | Erste Fassung. Grundlage: Artikel, Antworten E1 bis E5, offene Frage nach der Freigabeseite. |
| 2 | 2026-12-29 | Befunde der Frisch-Augen-Prüfung eingearbeitet (10 Major, 17 Nit): ALT3-Zeile repariert; Budgetzähler und Verbrauch als bedingte Transaktion (R26, R31); Anfrage mit eigener `id` und neue Anfrage nach Verbrauch (R29 bis R39); Typ und Bedeutung von `approval` und `cost` und die Regelgrammatik festgelegt (R7, R59); Redaktion rekursiv mit Länge und Fingerabdruck (R34, R45); Ankerfrist, Ankerziel-Prüfung je Kommando, Bindung an Loopback oder TLS (R47, R61); CLI-Liste als eine Anforderung (R56); Testlücken geschlossen (T14, T15, T18, T21, T23 bis T25, T34, T42); Freigabeseite mit E6 beschlossen und aufgenommen (Z8, R40 bis R42, T35, AK9). |
| 3 | 2026-12-29 | Befunde der Runde 2 eingearbeitet (6 Major, 5 Nit): Schema allein im Manifest (R4, R13, R16), Tests T3, T11, T28, T29, T34 an das Modell angepasst, Wiederholung nutzt die `id` aus R29; Anzeige der Freigabe im Datenmodell (DM4); `GET /` rendert das Anmeldeformular (R40, API8, T35); `approval drop` (R56, R62, RIS14, T43); `session_start`-Zeile (R20, R43, T20); Ankerformat und Ankerfehler nach der Ausführung (R47, R49, T25); `approval` ohne Ankerziel (R47, T24). |
| 4 | 2026-12-29 | Befunde der Runde 3 eingearbeitet (3 Major, 12 Nit): Regelgrammatik mit Beispiel und Treffermethode festgelegt (R7, R9, T8, T11, SP3); HTML-Maskierung und CSP für die Freigabeseite (R41, T45); Paarregel in der Protokollprüfung und getrennte Schreib- und Ankerfehler (R48, R49, T44); `policy_invalid` beim fehlerhaften Nachladen (R11, R15); eine Ausgabebuchung erst nach dem Verbrauch (R13, R26, R49, RIS15); eine offene Anfrage je Digest und Ordnung der Anfragen (R29); Kettenmodul allein in `audit.py` (R63, §8); Z5 auf Gateway-Entscheidungen begrenzt mit RIS16; Wachstum und volle Platte als RIS17; Tests T44 bis T47, T16 und T30 angepasst. |
| 5 | 2026-12-29 | Befunde der Runde 4 eingearbeitet (5 Major, 10 Nit): `allowed`-Zeile erst nach Verbrauch und Ausgabebuchung, damit keine Waise entsteht (R13, R49, T13); Paarregel als Warteschlange je Sitzung und Werkzeug, auch für `shadow_denied` (R18, R48, T19); Anker verlangt volle Deckung (R48, T49); Pflichtwerte `tags`, `cost`, `rules` (R7, R9, T8); Proxy prüft das Manifest beim Start (R64, T48, RIS18); `request_reason` und `decision_reason` getrennt (R29, R32, R34, R41, DM4, API1, API3, API4, T35); `args_sha256` definiert (R30); `consumed` ergibt `approval_required` (R39, T33); stdio-Tokenfehler mit Exitcode 2 (R50, T40); Freigabe-Client als eigenes Modul (R63, §8, §19); direkter Zugang zu Werkzeugservern als RIS19; Stufentabelle um T43 bis T49 ergänzt; RIS5 verweist auf T19. |
| 6 | 2026-12-29 | Befunde der Runde 5 eingearbeitet (1 Major, 15 Nit): `frame-ancestors 'none'` und `X-Frame-Options` gegen Klickjacking (R41, RIS8, T45); Antwortfelder von R29 und API1 gleich (R29, API1); `state`-Werte in DM4; Quelle des Anlagegrunds festgelegt (R29); Schattenmodus legt keine Anfrage an (R18, T19); Dienstfehler 401, 403, 422 und 5xx ergeben `approval_unreachable`, leeres Gateway-Token verhindert den Start (R37, R38, T31); Obergrenze für Argumente (R65, K23, T52); eindeutige Server-IDs (R1, T7); Entwurf für neue Werkzeuge auf bestehenden Servern (R3, T2); `confirmed: false` aus dem Entwurf entfernt (R4); `request_id` in der Protokollzeile (R43, RIS16); Stufenplan und Tests in Übereinstimmung (T24, T50, §15); Neustarttest (T51, AK10); Weg vom Entwurf zur Policy in §20; Wächterpfade in §19. |
| 7 | 2026-12-29 | Befunde der Runde 6 eingearbeitet (4 Major, 11 Nit): T18 an die neue Reihenfolge angepasst; `domain_allow` und `host_allow` mit Adressform und Extraktionsregel bestimmt (T11); Schattenmodus auf die Klassen Policy, Bestätigung, Scope und Freigabepflicht begrenzt, R17 mit Ausnahme (R18, T19); Ankerprüfung verträgt Einträge aus mehreren Segmenten (R48, T53); `result`-Feld der Protokollzeile (R43, R49, T17); Leseweg des URL-Ankers (R47); Zeitlimit für Werkzeugaufrufe (R66, K24, RIS20, T54); Sitzung in `Gateway.call` (R13, §8); `policy confirm` in T24; leeres Gateway-Token in T31; gebuchte Aufrufe als Ausgaben (R23, R26); RIS16 auf `request_id` berichtigt; Kopfzeile mit Bereinigungsregel der Zahlen. |
| 8 | 2026-12-29 | Befunde der Runde 7 eingearbeitet (1 Major, 5 Nit): Zeitlimit für Aufrufe an den Freigabedienst (K25, R38, T55); Glossar des Ankers an die Deckung je `seq` angepasst; `result` auf 200 Zeichen gekürzt und Restrisiko als RIS21; R63 ohne Widerspruch (Paket, Kern, Client); `cost` je gebuchtem Aufruf (R7); Rolle `approve` am Login und auf der Seite mit HTTP 403 (R40, API8, API9, T35). |
| 9 | 2026-12-29 | Befunde der Runde 8 eingearbeitet (2 Major, 12 Nit): Ankereinträge jenseits des Kettenendes nur zulässig, wenn älter als die erste Zeile (R48, T22, RIS17); gekürzte Argumentwerte zeigen Gesamtlänge und Fingerabdruck wie redigierte (R34, R65, T52); API8 ohne 401/403; Gateway prüft Regeln gegen die Redaktionsliste (R11, RIS13); `denied` ergibt `approval_denied` (R13); `scope` ist Pflichtwert (R7, R9); `session_start` an erster Stelle der Kette (R13); Tests T56, T57; RIS3 nennt den selbst bereitgestellten URL-Endpunkt; ST5 hängt auch von ST2 ab; Lizenz der Wächter in §19; RIS20 nennt die Wirkung nach dem Zeitlimit. |
| 10 | 2026-12-29 | Befunde der Runde 9 eingearbeitet (2 Major, 3 Nit): Ausgabengrenze wird auch im Schattenmodus gebucht (R18, R19, R26, T19, RIS5); Ankereinträge mit abweichendem Hash sind nur zulässig, wenn älter als die erste Zeile, `ts` mit festem Format (R43, R48, T58); `policy.py` übergibt geladene Policy-Objekte an den Kern (R63, §8); Tests T59 (Redaktionsliste), T60 (Ansicht bei gekürztem Wert); T52 auf das Protokoll beschränkt. |
| 11 | 2026-12-29 | Befunde der Runde 10 eingearbeitet (6 Major, 3 Nit): Ausführer wird dem Kern übergeben, der Kern schreibt `tool_result` (R13, R49, R52, R63, §8, T61); Preflight nutzt eigene Ankerdatei und nie `TGH_ANCHOR_URL` (R59, T42); geänderte Definition ergibt `policy_stale` (R10, R13, T5, T62); beide Ankerziele gesetzt verhindert den Start (R47, T24); `TGH_APPROVAL_URL` ausserhalb Loopback nur mit `https` (R61, T65); Digest-Abgleich als Anforderung (R13, T63); Trifecta in der Preflight-Ausgabe (R59, T64); `scope` in T8; Revisionszeile 9 geprüft, sie nennt 12 Nit und ist richtig. |
| 12 | 2026-12-29 | Befunde der Runde 11 eingearbeitet (1 Major, 7 Nit): Wertebereiche von `mode`, `tags`, `approval` und `cost` werden geprüft (R9, R11, T8, T66); `name` Pflichtwert (R7, R9, T8); Tests T67 und T68 für R5 und R54; `session add` mit `--spend-limit` (R21, §20); R22 vergleicht in konstanter Zeit; R23 an R26 gebunden; Cookie `tgh_approve` trägt den sha256 mit Frist `TGH_APPROVAL_TTL_S` (R40); `approval_client.py` in der httpx-Aufzählung (R63). |
| 13 | 2026-12-29 | Befunde der Runde 12 eingearbeitet (0 Major, 2 Nit): Stufenlisten angepasst (T23, T24, T31, T65, T60 neu gefasst; T69 bis T71 neu, §15); die Definition im Manifest zu lesen ist ein Schritt vor der Bestätigung (§0, §20, RIS1). |
| 14 | 2026-12-29 | Befunde der Runde 13 eingearbeitet (1 Major, 4 Nit): T62 nach ST3 verschoben, T69 nach ST5, ST3 hängt auch von ST2 ab (§15); Satz zur Redaktionsprüfung aus RIS16 entfernt; Freigabe-Client in §21; Revisionszeile 13 ohne die zu starke Zusage. |
| 15 | 2026-12-29 | Befunde der Runde 14 eingearbeitet (0 Major, 3 Nit): Revisionszeile 14 auf 4 Nit berichtigt; T72 für das Sitzungstoken (R21, R22, ST1); Begründung für httpx auf die tatsächlichen Nutzer gestützt (§19). |
| 16 | 2026-12-29 | Befunde der Runde 15 eingearbeitet (1 Major, 8 Nit): `TGH_ANCHOR_URL` ausserhalb Loopback nur mit `https` (R61, T73, RIS3); eigene Cookie-Frist `TGH_COOKIE_TTL_S` (K26, R40); Drahtform für `tool_error` (R52, R66, T54); Kern wirft ohne Ankerziel statt Prozessende (R58, T24); RIS15-Fall nicht in `spent` (R23); Schattenmodus bucht Ausgaben unabhängig von der Aufrufgrenze (R26, T19); Restrisiko des Fingerabdrucks in RIS13; `session revoke` als Widerrufsweg (R56, R67, T74, §20, RIS8). |
| 17 | 2026-12-29 | Befunde der Runde 16 eingearbeitet (0 Major, 3 Nit): `session revoke` und `approval drop <id>` in der Ankerfreiliste (R47, T69); Antwort an den Aufrufer bei Fehlschlag der `tool_result`-Zeile (R49). |
| 18 | 2026-12-29 | Befunde der Runde 17 eingearbeitet (2 Major, 3 Nit): Schliesszeile `audit_failed` für den Ankerfehler vor der Ausführung (R43, R48, R49, RIS17, T25); Prozessform des Gateways bestimmt, Bibliothek wirft bei allen Startfehlern `audit_failed` (R37, R47, R58, R61, T24, T31, T65, T73); Proxy-Tests T75 bis T77, T54 entlastet; Treffersemantik von `TGH_REDACT_KEYS` exakt (R45, R59, T59); T44 prüft die Antwort an den Aufrufer. |
| 19 | 2026-12-29 | Befunde der Runde 18 eingearbeitet (2 Major, 5 Nit): Ausnahme von der Ankerdeckung für die Zeile vor der Schliesszeile (R48, T25, RIS17); Runde-17-Zahlen in Kopf und Revisionszeile berichtigt; Schliesszeile gilt auch im Schattenmodus (R43, R49, T19); leerer `TGH_APPROVAL_TOKEN` im Kern getestet (T24); RIS8 nennt Prozessumfeld und einmalige Ausgabe. |
| 20 | 2026-12-29 | Befunde der Runde 19 eingearbeitet (1 Major, 5 Nit): falsche Begründung in R48 gestrichen, Restrisiko des Paares am Kettenende in RIS17 und README; Leseprüfung der Ausgabengrenze ergibt `budget`, `denied`, Freigabe unverbraucht (R49); T6 und T66 nach ST4; T75 bis T77 ans Tabellenende; Schema ohne `properties` gilt als feldfrei (A1, R13, R59); R53 spricht von der Anforderungskennung. |
| 21 | 2026-12-29 | Die zwei Major-Befunde der Runde 20 behoben: Schattenmodus bucht für jeden ausgeführten Aufruf Aufrufzähler und Ausgaben (R18, R19, T19); gestaffeltes Anfügen an die Kette und ein Pfad-Ziel je Prozess (R68, A5, RIS22, T78). Die fünf Nit-Befunde der Runde 20 bleiben offen (Abschnitt 24). |
| 22 | 2026-12-30 | §24 Nit 3, 5, 6, 7 und zwei Grenzen behoben: `ts` mit sechs Stellen Nachkommastellen und streng steigend (R43, T53); Ankerfehler nach `denied`, `consume_failed`, `session_start` geregelt (R49, T25); Wortlaut in R49 berichtigt; `policy_invalid` mit Test T79 und in der Preflight-Liste (R59); Preflight-Grundlinie `TGH_PREFLIGHT_BASELINE` (K27) erkennt entfernte Kontrollen (Regel fehlt, Werkzeug nicht mehr bestätigt, Definition abweichend) (R59, T41, T80); Zeitlimit `TGH_DISCOVER_TIMEOUT_S` (K28) für die Erkennung (R1, T81). |
| 23 | 2026-12-30 | Befunde der Runde 21 auf Fassung 22 eingearbeitet (3 Major, 1 Nit): R59 fasst die drei Fälle der Grundlinie einzeln, T41 und T80 nachgezogen; R59 nennt das gesetzte Ersatz-Freigabetoken, T42 prüft leeres `TGH_APPROVAL_TOKEN`; `session add`-Klausel aus R49 und T25 gestrichen (R47, T69); Kopfzeile berichtigt. Kein neuer Prüflauf (Anweisung des Betreibers). |
| 24 | 2026-12-31 | Umsetzung ST1 bis ST5 und Änderungen für OntologyGate (dort §8.3): Termmodul `terms.py`, Feld `terms` in Policy und Bestätigung, Termbindung und Sinnprüfer im Kern, Zustand `blockiert`, Fehlercodes `term_stale`, `sinn_denied`, `sinn_unreachable`, `sinn_config`, Protokollzeile `decision: evidence` mit `beleg_sha256`, `detail` auf `denied`, Ausführer liefert `{text, belege}`, Freigabeanfrage mit Termliste und Freigabeseite mit Termen und Belegen, Auditprüfung der Paarung `tool_result` zu `evidence`, Schlüssel `SINN_TERMS_DIR`, `SINN_PRUEFER`, `SINN_CHECK_TIMEOUT_S`, `SINN_FACTS_URL`, `SINN_FACTS_TOKEN`, `SINN_FACTS_TIMEOUT_S`, `SINN_EVIDENCE_MAX_BYTES`, `SINN_ANSWER_MIN`. Kopfzeile von „Kein Projektcode geschrieben“ auf „Umgesetzt ST1 bis ST5“ berichtigt. |

## 24. Einfrierung und offene Befunde

Hinweis (Revision 24): Die Einfrierung vom 2026-12-29 beendete die Prüfschleife. Danach wurde
der Code in den Stufen ST1 bis ST5 umgesetzt (Nachweise in `EVIDENCE/ST1.md` bis `ST5.md` und
`EVIDENCE/ABSCHLUSS.md`), und Revision 24 ergänzt die Änderungen für OntologyGate. Die SPEC
gilt weiter als nicht freigegeben.

Der Betreiber hat die Schleife am 2026-12-29 beendet: Revision 20 gilt als eingefroren, auch mit offenen
Befunden. Der Bericht der Runde 20 nennt folgende Befunde:

| Nr. | Art | Stelle | Inhalt | Stand |
|---|---|---|---|---|
| 1 | Major | R13, R18, R19, R26, RIS5 | Im Schattenmodus buchen ausgeführte Aufrufe der Klassen Policy, Bestätigung, Scope und Freigabepflicht den Aufrufzähler nicht; nur `approval_required` bucht. RIS5 behauptet das Gegenteil. | behoben in Revision 21 (R18, R19, T19) |
| 2 | Major | §7.6 R43 bis R49, K5, K6, A5, RIS17 | Die Kette setzt einen einzelnen, gestaffelten Schreiber voraus, ohne Anforderung: gleichzeitige Aufrufe oder zwei Proxy-Prozesse mit denselben Pfaden erzeugen doppelte `prev`-Werte. | behoben in Revision 21 (R68, A5, RIS22, T78) |
| 3 | Nit | R43, R48, RIS17, T53 | `ts` hat Sekundenauflösung; ein alter Ankereintrag mit gleichem Zeitstempel wie die erste Zeile der aktuellen Kette macht `audit verify --anchor` falsch. | behoben in Revision 22 (R43, T53) |
| 4 | Nit | R59, R37, R58, K12 | Preflight erzeugt den Kern ohne Regel für `TGH_APPROVAL_TOKEN`; in der Vorgabeumgebung ist es leer, der Konstruktor wirft. | behoben in ST5; Regeltext und Test in Revision 23 (R59, T42) |
| 5 | Nit | R43, R47, R48, R49, T25 | Scheitert der Anker nach einer Zeile `denied`, `session_start` oder `consume_failed`, ist kein Pfad festgelegt. | behoben in Revision 22 (R49, T25) |
| 6 | Nit | R49, R43, T25 | „Diese Zeile wird nicht angesteuert“ in R49 ist unklar; gemeint ist, dass der Ausführer nicht mehr aufgerufen wird. | behoben in Revision 22 (R49) |
| 7 | Nit | R11, R15, T6, T66, §15, R59 | Für das Verhalten beim fehlerhaften Nachladen (`policy_invalid`) gibt es weder Test noch Preflight-Fall. | behoben in Revision 22 (T79, R59) |

Damit gilt: alle sieben Befunde der Runde 20 sind umgesetzt. Die beiden Grenzen aus ST5 und ST3 sind mit
Revision 22 geschlossen: Preflight-Grundlinie (R59, K27, T80) und Zeitlimit der Erkennung (R1, K28, T81).

### Befunde der Runde 21 auf Fassung 22 (in Revision 23 eingearbeitet)

| Nr. | Art | Stelle | Inhalt | erledigt in |
|---|---|---|---|---|
| 1 | Major | R59, T41, T80 | Grundlinie: „Werkzeug, das jetzt bestätigt ist" stand gegen „neues Werkzeug ist kein Fehlschlag"; „schwächere Werkzeuge" undefiniert. | R59 nennt die drei Fehlschläge einzeln; T41 und T80 nachgezogen |
| 2 | Major | R59, §24 Nr. 4 | Nit 4 galt als erledigt ohne Regeltext und Test. | R59 nennt das gesetzte Ersatz-Freigabetoken; T42 prüft leeres `TGH_APPROVAL_TOKEN` |
| 3 | Major | R47, R49, T25 | Ankerfehler „bei `session add`" mit Exitcode 2 war an R47 und T69 nicht anschliessbar; `session add` schreibt keine Kette. | Klausel aus R49 und T25 gestrichen |
| 4 | Nit | Kopfzeile | „Alle Befunde sind eingearbeitet" stand gegen „Runde 20 nicht eingearbeitet". | Kopfzeile nennt Runden 1 bis 20 und Runde 21 getrennt |

Der Text ist nicht majorfrei geprüft; auf Revision 23 lief kein Prüflauf (Anweisung des Betreibers).

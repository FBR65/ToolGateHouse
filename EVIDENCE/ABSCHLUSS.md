# Abschlussbericht ToolGateHouse

Stand: 2026-12-30 · Branch `main` · SPEC Revision 21 (unverändert, append-only) ·
`spec approval: not obtained (autonomous run)`

## Stufen

| Stufe | Inhalt | Bericht | Beweistests |
|---|---|---|---|
| ST1 | Kern, Policy, Sitzung, Budgets, Protokoll, Anker, SQLite | `EVIDENCE/ST1.md` | T9 bis T25, T44, T47, T49, T52 bis T54, T56, T58, T59, T61, T65, T72 bis T74, T78, SP2 |
| ST2 | Freigabedienst, Tokens, Rollen, Verbrauch, Seite | `EVIDENCE/ST2.md` | T26 bis T36, T43, T45, T46, T51, T55, T57, T60, T63 |
| ST3 | Erkennung, Entwurf, Bestätigung, Status | `EVIDENCE/ST3.md` | T1 bis T5, T7, T8, T62, T67, SP1 |
| ST4 | MCP-Proxy über stdio und HTTP | `EVIDENCE/ST4.md` | T6, T37 bis T40, T48, T50, T66, T68, T70, T71, T75 bis T77 |
| ST5 | Preflight mit erzeugten Angriffsfällen | `EVIDENCE/ST5.md` | T41, T42, T64, T69, SP3 |

Jede Stufe lief nach old-coder: RED vor GREEN, REFACTOR, Gauntlet, EVIDENCE. Die Einzelheiten,
Zahlen und Ablaufbestätigungen stehen in den Stufenberichten und den Logs daneben.

## Eigener finaler Lauf (nach der letzten Codeänderung, Commit mit README und LICENSE)

| Schicht | Kommando | Ergebnis |
|---|---|---|
| Suite | `uv run pytest` | 411 passed, 0 Warnungen, 26,91 s |
| Stil | `uv run ruff check .` | 0 Meldungen |
| Typen | `uv run mypy src` | 0 Fehler, 12 Dateien, strict |
| Abdeckung | `uv run pytest --cov=toolgatehouse --cov-branch` | 91 %, 2970 Zeilen, 228 verfehlt; 202 ResourceWarnings nur unter dem Coverage-Plugin (in ST4/ST5 dokumentiert) |
| Mutanten | `scripts/mutants_st1.py` bis `_st5` | 5/5, 5/5, 5/5, 6/6, 6/6 gekillt (in den Stufenberichten) |
| Echte Läufe | `scripts/verify_st1_realrun.py` bis `_st5` | 13, 14, 24, 33, 10 PASS (in den Stufenberichten) |
| Spikes | `scripts/sp1_mcp_probe.py`, `scripts/sp3_rule_probe.py` | 12/12, 12/12 PASS |

## Lieferumfang (§21)

| Teil | Stand |
|---|---|
| Bibliothek | `src/toolgatehouse` mit Kern, Ablage, Protokoll, Policy, Freigabe-Client, Erkennung, Preflight |
| Dienste | Freigabedienst `toolgatehouse.approval:app` mit Seite, Proxy über stdio und HTTP |
| CLI | `discover`, `policy confirm`, `policy status`, `session add`, `session revoke`, `token add`, `approval`, `approval drop`, `proxy`, `audit verify`, `preflight` |
| Dokumentation | `README.md`, `LICENSE` (MIT) |
| Nachweise | `EVIDENCE/` je Stufe und dieser Bericht |

## Offene Punkte

- SPEC §24 Nit 3, 5, 6 und 7 sind offen (Sekundenauflösung von `ts`, Ankerfehler an nicht
  ausgeführten Zeilen, Wortlaut in R49, `policy_invalid` ohne eigenen Test). Nit 4 hat ST5 erledigt.
- Die SPEC ist nicht majorfrei geprüft: Revision 21 behebt die zwei Majors der Runde 20, eine neue
  Frisch-Augen-Runde auf Revision 21 steht aus.
- Bekannte Grenze aus ST5: Ein bewusst neu bestätigtes, schwächeres Werkzeug erkennt der Preflight
  nicht als entfernte Kontrolle.
- Bekannte Grenze aus ST3: Die Erkennung hat kein eigenes Zeitlimit.

## Umgebung

- Python 3.14.9, `uv`, Linux Mint
- Abhängigkeiten: fastapi, uvicorn, httpx, mcp 2.4.1, pyyaml, pydantic
- dev: pytest, pytest-asyncio, pytest-cov, mypy, ruff, hypothesis, mutmut, types-pyyaml

## Reproduktion

```
git clone ~/projects/ToolGateHouse && cd ToolGateHouse
uv sync
uv run pytest
uv run ruff check .
uv run mypy src
uv run python scripts/verify_st1_realrun.py   # ebenso _st2 bis _st5
uv run python scripts/mutants_st1.py          # ebenso _st2 bis _st5
```

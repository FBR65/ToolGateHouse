# ToolGateHouse

Least-privilege gateway for tools of AI agents. Every tool call runs through
`Gateway.call`. The core checks policy, session, scope, arguments, budgets and approval.
The audit log is a hash chain with an anchor.

The contract is `SPEC.md` (revision 24). The code follows stages ST1 to ST5. Revision 24
adds the changes for OntologyGate (terms, sense checker, evidence row, approval page).
Evidence per stage is in `EVIDENCE/`, the final report in `EVIDENCE/ABSCHLUSS.md`.

## Table of contents

1. [Requirements](#requirements)
2. [Operation](#operation)
3. [Shadow mode](#shadow-mode)
4. [Configuration](#configuration)
5. [Audit log and reloading](#audit-log-and-reloading)
6. [Limits and operating notes](#limits-and-operating-notes)
7. [Library use](#library-use)
8. [Development](#development)
9. [License](#license)

## Requirements

- Python 3.12 or newer
- `uv`

## Operation

| Step | Command |
|---|---|
| Discover tools | `uv run toolgatehouse discover` |
| Read definitions | Open `manifest.json`; read name, description and schema per tool |
| Adopt a draft | Review and edit `policies/<server>.draft.yaml`, then save it as `policies/<server>.yaml` |
| Confirm a tool | `uv run toolgatehouse policy confirm <server> <tool>` |
| Create a session | `uv run toolgatehouse session add --subject bot --scopes srv:tool --max-calls 20 --spend-limit 10` |
| Revoke a session | `uv run toolgatehouse session revoke <id>` |
| Create an approval token | `uv run toolgatehouse token add --subject frank --role approve` |
| Start the approval server | `uv run toolgatehouse approval` |
| Start the proxy | `uv run toolgatehouse proxy` |
| Approve | Open `http://127.0.0.1:8600/` in a browser and enter the token |
| Run attack cases | `uv run toolgatehouse preflight` |
| Renew the baseline | `uv run toolgatehouse preflight --grundlinie-erneuern` |
| Verify the chain | `uv run toolgatehouse audit verify --anchor` |

The approval server is its own FastAPI app (`toolgatehouse.approval:app`) and can be mounted
into an existing application with `include_router`. The approval page is German and needs
no JavaScript.

## Shadow mode

`mode: shadow` logs refusals of the policy, confirmation, scope and approval classes as
`shadow_denied` and runs the call anyway. It books the call counter and the spend limit
beforehand.

Warning: in shadow mode, tools that the policy forbids will run. Use it only to test drafts.
Production uses `mode: enforce`.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `TGH_PREFLIGHT_BASELINE` | `./preflight_baseline.json` | Baseline of the preflight controls (K27). The first `preflight` run writes it and reports that: per confirmed tool, the names of the rules and `definition_sha256`. If a rule is missing later, a tool is now confirmed, or `definition_sha256` differs, the run ends with `entfernte Kontrolle: <server>/<tool>: <rule or definition>` and exit code 1. A new tool or an added rule is not a failure. Only `preflight --grundlinie-erneuern` writes the baseline again on purpose; it is the only file the preflight writes outside its throwaway directory. Put it in an operations directory so it does not land in the project. |
| `TGH_DISCOVER_TIMEOUT_S` | `30` | Time limit for discovery (K28): per server for connection and `tools/list`, integer of at least 1. If it expires or the connection fails, `discover` ends with exit code 2, a German message with the server id, and without a new manifest and without a new draft. |

## Audit log and reloading

- `ts` in `audit.jsonl` is UTC with six decimal places (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) and
  rises strictly from row to row, by at least one microsecond; a rotation within the same
  second stays ordered in `audit verify --anchor` (R43, R48).
- The policy is read at start and when the file changes. As a process, the proxy reloads
  policy files; if a file becomes invalid during operation, the core answers every call of
  that server with `policy_invalid` and a `denied` row until the file is valid again; the old
  policy does not stay in force (R11).

## Limits and operating notes

- Without a confirmed policy the core refuses the call with `policy_missing`. A changed tool
  definition results in `policy_stale`. Discovery metadata never confirms a policy.
- Appending to the chain is serialised per process (`flock`). Run exactly one process per
  combination of `TGH_AUDIT_PATH` and `TGH_ANCHOR_PATH`. Every further instance needs its own
  paths (R68).
- If the anchor fails after the `allowed` or `shadow_denied` row and before execution, the
  core writes the closing row `audit_failed`. This pair has no anchor entry. While it sits at
  the end of the chain it cannot be verified; a rotation ends that (R48, RIS17).
- `TGH_REDACT_KEYS` matches only on exact lower-case equality of the key name. Redacted values
  are shown on the approval page with length and fingerprint (R34, R45).
- `result` in the log is cut to 200 characters but not redacted. A tool can return argument
  content in an error text (R43, RIS21).
- Tokens are stored in plain text in a file, in a cookie or in the process environment
  (`TGH_APPROVAL_TOKEN`, `TGH_SESSION_TOKEN`). `session add` and `token add` print a token
  once. Revoke a session token with `session revoke`.
- `TGH_ANCHOR_URL` and `TGH_APPROVAL_URL` are allowed outside loopback only with `https`.
  Otherwise startup aborts.
- The chain has one writer per process. Concurrent calls within one process are ordered by
  the lock.

## Library use

`toolgatehouse.core` uses only the standard library. The core receives the writer, the
approval client, the executor and the confirmed policy objects. The host process supplies
the executor function `(server, tool, args) -> result`. The core writes all rows itself. On
startup errors the library raises an error with code `audit_failed` and does not terminate
the host process.

## Development

| Layer | Command |
|---|---|
| Tests | `uv run pytest` |
| Style | `uv run ruff check .` |
| Types | `uv run mypy src` |
| Mutants | `uv run python scripts/mutants_st1.py` (likewise `_st2` to `_st5`) |
| Real runs | `uv run python scripts/verify_st1_realrun.py` (likewise `_st2` to `_st5`) |

The check tools live in `scripts/`. The three guards `lint_spec_structure.py`,
`check_decisions.py` and `check_terms.py` are copies from the skill `fresh-eyes-spec-review`.

## License

MIT, see `LICENSE`.

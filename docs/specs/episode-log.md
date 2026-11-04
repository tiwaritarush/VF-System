# Spec: episode log (`vf.episode/1`)

What the Brain learns from (PLAN §4.5). Written from Phase 1 on, by `vf-exec`, one record per test run. Implemented in `vf-brain`.

## Rules

- **Outcomes come from the verifier only.** Every outcome carries `ledger_ref`, the hash of the ledger entry where the gates (or the preflight check) decided it. An episode without one isn't evidence of anything.
- **Context features are computed by the engine** from the signed scope and the test: never by a model, never from embeddings.
- **The propensity is logged.** It's the probability the chosen option had under the policy that chose it, so a different policy can later be evaluated on past runs without re-running them (off-policy evaluation).
- **No floats.** Probabilities are integers in parts per million (`propensity_ppm`, 0–1,000,000), so the log is exact.
- No model output is ever written here.

## Record

JSON Lines, one episode per line, append-only, `seq` contiguous from 0.

| Field | Content |
|---|---|
| `format` | `"vf.episode/1"` |
| `seq`, `ts` | Position in the log; RFC 3339 UTC time |
| `scope_id` | The signed scope the run happened under |
| `decision` | What was decided. Phase 1: `run_test` |
| `policy` | Who chose: `operator` (a person ran `vf run`), `suite_order` (`vf suite`, file order), later `brain:<version>` |
| `context` | Feature map: `environment`, `doors`, `door_kinds`, `roles`, `tenants`, `principals`, `oracle_class`, `vuln_type`, `attacker_kind`, `object_level`, `has_control`, `steps`, `write_steps` |
| `options` | Test IDs the policy chose among (for `suite_order`: the remaining cases) |
| `chosen` | The test ID that ran |
| `propensity_ppm` | 1,000,000 for both Phase 1 policies: they're deterministic |
| `outcome` | `{ kind, verified, claim_type, cvss4_vector, caveats, ledger_ref }`; `verified` is true only for a finding |
| `cost` | `{ requests, writes, duration_ms }`: what the run spent |

## Tools

- `vf run` and `vf suite` append to `--episodes` (default `.vf/episodes.jsonl`).
- `vf episodes <file>` validates a log and summarizes outcomes and requests.

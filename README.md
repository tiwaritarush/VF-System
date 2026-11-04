# vf

A model-building verifier for **authorized** security testing. vf learns what an app is supposed to allow, measures what it actually allows, and proves the difference. Every finding has to pass deterministic gates and ships as a re-runnable proof. Models only suggest where to look.

- Plan: [docs/PLAN.md](docs/PLAN.md) · Flowcharts: [docs/ENGINE_FLOW.md](docs/ENGINE_FLOW.md)
- Phase 0 specs: [docs/specs/](docs/specs/README.md) · Decisions: [docs/adr/](docs/adr/)
- Lab: [lab/README.md](lab/README.md)

## Status: Phase 0

| Phase 0 item | State |
|---|---|
| Four specs: scope file, EvidenceSet + gates, test DSL, PCF + ledger | Written; every example is parsed and checked in `cargo test` |
| One-command lab with twins that differ only by the fix | `./lab/lab.sh up`; 12 scenarios (3 hand-built twins, 6 field-pattern twins, 3 traps) |
| Review `ldbb` and reuse what fits | **Open**: `ldbb` isn't in this repository |

Already built toward Phase 1: the gate pipeline and pure severity function (`vf-verify`), the policy kernel and scope signing (`vf-policy`), canaries and HTTP oracles (`vf-oracle`), the hash-chained ledger (`vf-ledger`) and the `vf` CLI. Not built yet: the HTTP client (`vf-http`), the Traffic Bus (`vf-bus`) and the DSL executor that connects them.

## Layout

```
crates/
  vf-core     spec types + validation (scope, DSL, EvidenceSet, PCF manifest)
  vf-verify   gates G1–G11, Finding (no public constructor), severity()
  vf-policy   kernel: arming, scope, classes, budgets, approvals, ArmedRequest; Ed25519 scope signing
  vf-oracle   canaries, canary/value/exact-value oracles (no status-code oracle)
  vf-ledger   append-only hash-chained JSONL ledger
  vf-cli      the `vf` binary
  vf-http     Phase 1 (placeholder)
  vf-bus      Phase 1 (placeholder)
lab/
  twinlab     twin app: --variant vulnerable | fixed
  lab.sh      one-command lab
docs/         plan, flowcharts, specs, ADRs
```

## Try it

```bash
cargo test --workspace
```

```bash
./lab/lab.sh up --native
```

```bash
cargo run -q -p vf-cli -- gates docs/specs/examples/evidence.bola-observed.json --scope docs/specs/examples/scope.lab.toml
```

The last command runs the gates on the example evidence for twin H1 and prints a finding with vector `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`. Run it on `evidence.magic-link-race.json` and the same gates void the claim by precondition dominance.

## Rules that don't bend

- Test only targets you're authorized to test, under a signed scope. A `lab` scope can name only local hosts.
- Any write needs a per-action human approval. vf never submits anything itself.
- Safety lives in the kernel, outside anything that learns.

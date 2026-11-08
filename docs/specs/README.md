# Phase 0 specs

These are the contracts Phase 1 builds on. Each one is short enough to read in one sitting, names exactly what is fixed and what is left open, and has an example under [`examples/`](examples/) that the Rust code parses and validates in `cargo test`. If an example stops validating, CI fails, so the spec and the code can't drift apart.

| Spec | What it fixes | Why Phase 1 needs it first | Implemented by |
|---|---|---|---|
| [Scope file](scope-file.md) | The signed file that authorizes a campaign: in/out of scope, program policy, limits, principals with **credential lineage**, accounts with **feature/plan state**, doors | The kernel can't arm a single request without it. Phase 1 has no R1 gate yet, so lineage and feature state come from here by hand | `vf-core::scope`, `vf-policy` |
| [EvidenceSet + gate contract](evidence-and-gates.md) | What a candidate carries, the gates G1–G11 as pure functions, the outcome types, and `severity(&EvidenceSet)` metric by metric | It's the center of the proof layer. `gates::run()` and the `Finding` typestate are typed against it, and they're the hardest thing to change later | `vf-core::evidence`, `vf-verify` |
| [Test DSL](test-dsl.md) | The declarative format for tests, sub-tests and Technique Library templates: steps, roles, oracles, canaries, captures, parameters | Hand-written Phase 1 tests, Skeptic sub-tests and model-drafted tests all use it. Models emit it, so it has to be data with a schema, not code | `vf-core::dsl` |
| [Proof-Carrying Finding (PCF)](pcf.md) | The signed bundle layout, the manifest, the hash-chained ledger and what `vf replay` checks | Phase 1 writes the ledger from day one, and Phase 2's replay must be able to read it | `vf-core::pcf`, `vf-ledger` |

Added in Phase 1: [episode log](episode-log.md) (`vf.episode/1`), what the Brain learns from. Added in Phase 2: [caveat-first report](report.md) (`vf report`, with the vf-authored VRT mapping) the [Campaign Infrastructure Kit](infrastructure.md) (vf's own listener: callbacks, webhook receivers, DNS, mail) and the [Session Keeper](session-keeper.md) (declared logins, re-login, second factors from a person). Added in Phase 2b: the [knowledge base](knowledge-base.md) (snapshots, classification, WSTG coverage, version-based exposure). Added in Phase 3: [discovery](discovery.md) (usage files, the Access Lattice, the Flow Graph, generated tests). Added in Phase 3b: the [Tool Fabric](tool-fabric.md) (`vf.tool/1` manifests, the no-network sandbox and scoped egress proxy, leads and scorecards). Added in Phase 3c: [campaigns](campaign.md) (recon, ranking, the coverage ledger, R1/R2, the Supervisor, memory, search). Added in Phase 4: [Intent Mining](intent.md) (UI-implied policy, declared statements). Added in Phase 4b: [Brain v1](brain.md) (bandits, scorecard, Technique Library and distillation, champion/challenger, workers, no-model mode). Added in Phase 4c: [the Method Engine](method.md) (receding-horizon plans, generated lab apps, the L3 gate). Added in Phase 5: [Policy Learning](policy-learning.md) (learned authorization rules, active experiment selection, contradictions between doors). Added in Phase 6: [Workflow Model Learning](workflow-learning.md) (L#, multi-user alphabets, declared invariants, violations as gated tests).

Decisions taken while writing these are recorded in [`docs/adr/`](../adr/).

## Versioning

Every file format carries `format = "vf.<name>/<major>"`. A reader rejects a major version it doesn't know. Minor, backward-compatible additions don't change the string; unknown fields are rejected anyway (`deny_unknown_fields`), so additions need a code change on purpose.

## Status

| Spec | Status |
|---|---|
| Scope file | v1 draft, implemented and tested |
| EvidenceSet + gates | v1 draft, implemented and tested; `vf-exec` assembles EvidenceSets from live runs |
| Test DSL | v1 draft, parser, static checks and executor (`vf-exec`) implemented; the twin-lab suite runs through it |
| PCF | v1 draft; manifest, ledger, bundle writer, bundle signing and `vf replay` implemented and tested (redacted `artifacts/` excerpts not yet) |
| Report | v1 draft, implemented (`vf-report`) and tested on every twin-lab finding |

Still open: reconciling the ledger format with `ldbb` (Phase 0 roadmap item). `ldbb` isn't in this repository, so the ledger here is a clean design that should be compared with it before Phase 1 freezes the format.

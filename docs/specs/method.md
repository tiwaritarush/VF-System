# The Method Engine (Phase 4c)

A **Campaign Plan** is an ordered list of plays, each **one boundary** (one protected asset, one principal pair). It's ordered by the Brain's learned value per unit of cost, with a reserve for exploration (PLAN §0b ⑤). Implemented in `vf-method`.

- **Plays** with no model: a Technique Library template bound to the app from its Asset Graph (`vf_coverage::techniques`). Today that's the cross-tenant read through a weaker door; R2 and the coverage ledger (Phase 3c) apply to every play.
- **Value**: EV from the Brain's ranker (P × impact ÷ cost), learned from verified and refuted outcomes only, shared weights plus a per-endpoint offset keyed by app.
- **Plan**: plays by EV, the last slot of each horizon given to a Thompson draw (exploration).
- **Receding horizon**: after every play its outcome goes into the ranker and the rest is re-planned (plan far, commit near, re-plan often).
- **Baseline**: the same plays in the order recon found them (`execute_fixed`).

Every play goes through the same executor and gates. Planning changes the order, never what counts as proof.

## Generated lab apps (`lab/genlab`)

PLAN §4.6 asks for generated lab apps: small CRUD apps with planted, labeled flaws and fixed twins. `genlab::App::generate(seed)` is deterministic per seed:

- six resources from a pool, each with a weaker v1 and a stricter v2 door;
- an OpenAPI document that documents v2, plus v1 for some resources;
- a client script that calls everything.

Some v1 reads skip the tenant check. As in real apps, an undocumented legacy endpoint is broken more often (≈ 70%) than a documented one (≈ 15%). Nothing in vf knows that rule; the Brain has to learn it. Each app has a fixed twin.

## Exit check (maturity L2 → L3)

`crates/vf-method/tests/l3.rs`:

| Check | Result |
|---|---|
| **Training**: every play on 8 generated apps (seeds 1–8), outcomes from the verifier only | every planted flaw found; the learned weight on `undocumented` rose from its 0.3 prior to > 0.8 |
| **L2**: an app never seen (seed 201), full budget, no hand-written test | every planted flaw found; 0 on its fixed twin |
| **L3**: plans beat a fixed-order baseline on held-out apps (seeds 101–110), budget = half the plays | **plan: 14 verified in 120 requests (0.117/request); fixed order: 5 in 120 (0.042/request); the plan wins on 8 apps and loses on none** |

What this does and doesn't show: the planner beats fixed order because the Brain learned a real-world-shaped correlation from training apps and applied it to apps it hadn't seen, with the same plays, gates and budget. The generated apps are simple, and the correlation is planted in the generator. A harder held-out set (third-party apps, more technique kinds) is the next step for this gate.

Not yet: multi-technique plans (more Technique Library entries, lattice and workflow plays as play kinds), cost and risk simulation with approvals and write risk, human sign-off on a plan before C2 plays, WSTG/ASVS coverage-gap analysis as a plan input, and model-proposed methodologies.

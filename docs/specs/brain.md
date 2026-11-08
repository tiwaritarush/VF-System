# Brain v1 (Phase 4b)

The app is the brain; models are interchangeable workers (PLAN §4). The Brain learns only from the verifier, promotes a change only when it's confidently better and never fires on a fixed twin, and runs end to end with no model. Implemented in `vf-brain` (pure learning logic, no engine dependencies) and `vf-coverage::techniques` (binding templates to an app).

| Part | What | Module |
|---|---|---|
| Experiment selection | Contextual Thompson-sampling bandit: a Beta per (app-feature bucket, arm), decayed, choices logged with their **propensity** | `bandit` |
| App features | Framework, auth style, door and role counts, id style, API style: computed by the engine, never model embeddings | `bandit::AppFeatures` |
| Model scorecard | Per source (a model, the engine, the library) and job: proposed, rejected, verified, requests; budget shares by a Thompson draw on verified per proposal, 2% floor | `scorecard` |
| Technique Library | DSL templates owned by the app; candidate → **promoted after verifying on ≥ 2 distinct apps with 0 fixed-twin fires**; a twin fire retires at once; 3 misses in a row retire a promoted one (drift) | `technique` |
| Distillation | A verified test's principals, doors, resource, collection path, creation body and canaried field become slots; comments, title and capture names are generalized | `technique::distill`, `bind` |
| Binding (no model) | From an app's Asset Graph: a resource with create, read-by-id and delete through one door and a read through a stricter (newer) door; the canary field from what the app documents or sends; the principal pair from the scope | `vf_coverage::techniques` |
| Champion/challenger | Zero findings on fixed twins (hard constraint), held-out score at least the champion's, and an off-policy estimate (clipped inverse propensity on the logged episodes) whose **95% lower bound exceeds the champion's estimate**; versions kept, rollback to any promoted one | `promote` |
| Workers | The typed job list (`propose_hypotheses`, `choose_alphabet`, `draft_test`, `skeptic`, `summarize`), each with its no-model fallback. Task packets carry a token budget of at most a quarter of the model's window. A `draft_test` output must parse as `vf.test/1`, pass static checks and fit the scope; anything else is **rejected, not repaired** | `worker` |

## Exit checks

`crates/vf-coverage/tests/brain_v1.rs`, against four live apps (the twin lab and the notes lab, a second, distinct lab app, each with its fixed twin):

| Check | Result |
|---|---|
| **No-model mode finds the lab bugs** | H1's verified test is distilled into a template; on each app, recon maps the surface, the template is bound from the Asset Graph, and it runs with no model anywhere. It verifies on both vulnerable apps and fires on neither fixed twin, so it's **promoted**. (The no-model engines also find the twin's bugs through discovery: Phase 3.) |
| **A deliberately bad model can't lower the promoted Brain's score** | Its drafts (prose, an undeclared door, the right shape aimed at the app's strict door) are rejected or fail the gates: 0 verified of 6, at least 2 rejected outright. Its budget share drops below 10% after six tries (to the 2% floor with more data). Its drafts stay library candidates, never promoted. A challenger policy that follows it is **rejected** by champion/challenger. The champion's score (apps where its promoted techniques verify) stays at 2 |

Also: the notes lab's first run kept the finding as a lead. The `shared_with_attacker` sub-test needs the attacker's app identity, and the scope hadn't declared one. Declaring it fixed it: vf wouldn't call it a finding without that check.

Not yet: model workers wired to real models (the interface, schema checks and scorecard are there; no model is called anywhere in vf's tests), rule priors for Policy Learning (Phase 5) and alphabet choice for workflow learning (Phase 6), deep RL.

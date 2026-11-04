# Spec: EvidenceSet and the gate contract (`vf.evidence/1`)

This is the center of the proof layer. A **candidate** plus its **EvidenceSet** goes into `gates::run()`. Exactly one **Outcome** comes out. `Finding` has no public constructor, so the only way to get one is through every gate in order. The severity rating is a **pure function** of the EvidenceSet. No model output, text or number, is an input to any gate or to severity.

Examples: [`examples/evidence.bola-observed.json`](examples/evidence.bola-observed.json) and [`examples/evidence.magic-link-race.json`](examples/evidence.magic-link-race.json). Reference implementation: `vf-core::evidence` (types) and `vf-verify` (gates, severity).

## 1. Shape

```
EvidenceSet
├─ format            "vf.evidence/1"
├─ scope_id, environment          copied from the signed scope ("lab" | "authorized")
├─ subtest_library   version of the standard sub-test library used, e.g. "v0"
├─ candidate         what is being claimed
│   ├─ id, claim (one sentence), oracle_class, vuln_type
│   ├─ attacker      { kind, principal }
│   ├─ victim        principal name (optional)
│   ├─ asset         { resource, owner }            the protected thing
│   ├─ control       feature name (optional)         the control claimed to be bypassed
│   ├─ preconditions [Capability]                    what the attacker starts with beyond its kind
│   └─ claimed       Authority                       what the attacker gains
├─ scope_check       { all_requests_in_scope, classes_allowed }
├─ lineage           [CredentialUse]                 every credential the attacker used
├─ oracles           { baseline, crossing, negative_control }   each an OracleResult
├─ impact            { level, confidentiality, integrity, availability, subsequent, exercised? }
├─ replay            { clean_session_runs, attempts, successes, timing_window_required }
├─ intent            [IntentSignal]
├─ subtests          [SubTestRecord]
├─ open_questions    [OpenQuestion]
├─ cleanup           { verified, credentials_obtained, credentials_rotated }
└─ ledger_refs       [hash]                          ledger entries this evidence points at
```

### Types

| Type | Values |
|---|---|
| `AttackerKind` | `anonymous`, `other_tenant`, `low_privilege_member`, `victim_assisted` |
| `Capability` | `internet`, `own_account`, `victim_performs_one_action`, `granted_read`, `granted_write` (the attacker was explicitly given that access to the asset), and **victim secrets**: `victim_session`, `victim_password`, `victim_magic_link`, `victim_inbox`, `victim_mfa` |
| `Authority` | `none`, `read:<resource>@<owner>`, `write:<resource>@<owner>`, `account:<principal>`. Order: `none < read:r@o < write:r@o < account:o` (for the same owner `o`) |
| `CredentialUse` | `{ principal, principal_role, created_by, creator_role }` copied from the scope file's lineage. Roles are compared with the scope's `[roles] order` |
| `OracleResult` | `{ kind, fired: bool, ledger_ref }` with `kind` ∈ `canary_present`, `value_present`, `exact_value`, `oob_callback`, `browser_beacon`. `fired` always means "the protected data or action was observed"; the step's role decides whether that's expected ([DSL §6](test-dsl.md)). **There is no status-code oracle.** |
| `ImpactLevel` | `observed`, `inferred`, `boundary_only` |
| `impact.exercised` | Optional `OracleResult` of the step that exercised the consequence on a subsequent system (a DSL `impact` step, e.g. a forged delivery accepted at the victim's endpoint). Validation rejects `observed` with non-`none` `subsequent` unless it fired |
| `cleanup.credentials_obtained` / `credentials_rotated` | Computed by the executor: obtained if a `crossing` or `impact` oracle fired on a `credential` canary; rotated if a cleanup step with `rotates` for each such canary succeeded in every session ([DSL §8](test-dsl.md)) |
| `Effect` | `none`, `low`, `high`. `high` needs the test to have demonstrated breadth (all objects of the type, or account-level control) |
| `IntentSignal` | `strictest_door { door, denied }`, `ui_policy { offered }`, `declared { intended }`, `lab_ground_truth { intended }` |
| `SubTestRecord` | `{ id, origin, kind, limitation, status }` (§3) |
| `OpenQuestion` | `{ id, text, blocks: GateId, resolution: optional { answer, source } }` |

## 2. Gates

Each gate is a pure function `(EvidenceSet, GateContext) → Pass | Fail(Outcome) | Reframe(...)`. `GateContext` is built from the signed scope: environment, merged excluded types, role order. If the EvidenceSet's `scope_id` or `environment` doesn't match the scope, the outcome is `Dropped`. They run in this order. The first failure ends the run.

Before each gate, the runner checks for **blocking questions**: any unresolved `OpenQuestion` whose `blocks` is this gate, plus any library sub-test that feeds this gate and didn't run (§3). If there is one, the outcome is `Lead { blocked_by }`.

| Gate | Passes when | On failure |
|---|---|---|
| **G1 Scope** | `scope_check.all_requests_in_scope` and `scope_check.classes_allowed` | `Dropped` (out of scope) |
| **G2 Attacker model** | See §2.1 | `Void` (rule named), or reframes and continues |
| **G3 Baseline** | `oracles.baseline.fired` (the owner sees normal behavior) | `Lead` (baseline broken: can't interpret the crossing) |
| **G4 Boundary crossed** | `oracles.crossing.fired` | `Refuted` (logged as coverage: this cell is proven secure) |
| **G5 Negative control** | `oracles.negative_control` shows denial (it did **not** fire) | `Lead` (if the unrelated principal also gets it, it may be public: re-run as an anonymous candidate) |
| **G6 Impact level** | `impact.level` is `observed` or `inferred` | `Lead` (`boundary_only` is never a finding) |
| **G7 Replay** | `replay.clean_session_runs >= 2` and `replay.successes >= 1` and `replay.attempts >= 1` | `Lead` (not reproduced) |
| **G8 Intent** | See §2.2 | `DesignQuestion` or `Lead` (blocked) |
| **G9 Program exclusions** | `candidate.vuln_type` not in the scope's merged `excluded_types` | `Note` (excluded type) |
| **G10 Cleanup** | `cleanup.verified` and (`!credentials_obtained` or `credentials_rotated`) | `Lead` (cleanup pending) |
| **G11 Severity** | Always passes. Computes the rating (§4) | — |

G1 covers scope and testing restrictions. G9 covers excluded vulnerability **types**. They're split so "out of scope" (drop) and "in scope but excluded type" (keep as a note) stay different outcomes.

### 2.1 G2: attacker model and preconditions

Evaluated in this order:

1. **Precondition dominance.** If the authority the attacker already starts with is **≥** `candidate.claimed` → `Void("precondition dominance")`. Starting authority: any victim secret → `account:<victim>`; `granted_write` → `write:<asset>`; `granted_read` → `read:<asset>`; otherwise `none`. This is the magic-link case: holding the link already means holding the account, so a "second session" adds nothing.
2. **No victim secrets.** If `candidate.preconditions` still contains any victim secret (e.g. the claim is about something other than the victim's own account) → `Void("victim secret")`.
3. **Same-organization check.** If the attacker kind is `other_tenant` and the `same_organization` sub-test **confirmed** that attacker and owner share a tenant → `Void("attacker model misdeclared")`.
4. **Credential lineage.** If any `CredentialUse` has a `creator_role` that ranks higher than its `principal_role` → **reframe** as `delegated_authority { creator }`, and PR becomes `H` (§4). Continue.
5. **Object-ID reachability.** For object-level oracle classes, if the `id_source_unknown` limitation is confirmed or not ruled out (§3) → **reframe**: AC becomes `H`, caveat added. Continue.
6. **Feature and plan state.** If `candidate.control` is set and the `feature_not_enabled` limitation is confirmed or not ruled out → **reframe** the claim type from `control_bypass` to `validation_issue` (silent acceptance), caveat in the first sentence. Continue.

### 2.2 G8: intent

Evaluated in this order:

1. A library sub-test that feeds G8 (`public_by_design`, `documented_behavior`, `shared_with_attacker`) **didn't run** → `Lead` blocked by an Open Question.
2. One of them **confirmed** its limitation → `DesignQuestion`.
3. Any **app-derived** signal says intended (`ui_policy { offered: true }`), or `lab_ground_truth { intended: true }` in a `lab` scope → `DesignQuestion`. Conflicting signals resolve to a design question. (`strictest_door { denied: false }` isn't a signal either way: every door agreeing says nothing about intent.)
4. At least one app-derived signal says unintended (`strictest_door { denied: true }` or `ui_policy { offered: false }`) → **pass**.
5. `lab_ground_truth { intended: false }` and `environment = "lab"` → **pass**, with the caveat "lab ground truth stand-in" ([ADR 0001](../adr/0001-phase1-intent-stand-in.md)). Under `authorized`, `lab_ground_truth` is ignored and logged.
6. Otherwise (only `declared` signals, or none) → `DesignQuestion`.

## 3. Sub-tests (the Skeptic's only output)

A sub-test turns one benign or limiting explanation into something the engine runs or looks up. Its **limitation** fixes what it feeds. A sub-test doesn't declare that itself: the mapping is engine code, so it can't be mislabeled.

| Limitation | Feeds | If confirmed |
|---|---|---|
| `same_organization` | G2 | Void (attacker model misdeclared) |
| `id_source_unknown` | severity AC | AC = H |
| `feature_not_enabled` | claim type | `validation_issue` |
| `active_interaction_required` | severity UI | UI = A |
| `public_by_design` | G8 | Design question |
| `documented_behavior` | G8 | Design question |
| `shared_with_attacker` | G8 | Design question |

`SubTestRecord.status` is one of:
- `executed { result: confirmed | ruled_out, ledger_ref }`
- `not_run { reason }`
- `rejected { reason }` (model-proposed only: failed the schema or the scope/budget/principal pre-check)

`origin` is `library { name, version }` or `model { name, version }`.

**The one rule for sub-tests that didn't run:**

| Origin | Status | Effect |
|---|---|---|
| library | `not_run`, feeds a **gate** | That gate is blocked: `Lead` with an Open Question |
| library | `not_run`, feeds **severity or claim type** | Takes the **most limiting value** (the "if confirmed" column), and the limitation becomes a caveat. Doesn't block |
| library | **missing** (required but no record) | Same as `not_run` |
| model | `not_run` or `rejected` | **No effect** on any gate or rating. Logged against the model's scorecard |
| any | `executed` | Its result applies, as in the table above |

**Required library sub-tests** depend on the candidate and the library version:

| Library version | Required when | Sub-tests |
|---|---|---|
| `v0` (Phase 1) | object-level oracle class | `id_source_unknown` |
| `v0` | `attacker.kind = other_tenant` | `same_organization` |
| `v0` | `candidate.control` set | `feature_not_enabled` |
| `v1` (Phase 2) | everything in v0, plus: object-level class | `public_by_design`, `shared_with_attacker` |
| `v1` | always | `documented_behavior` |
| `v1` | `attacker.kind = victim_assisted` | `active_interaction_required` |

**Library v1 as implemented** (`vf-exec`, [ADR 0005](../adr/0005-library-v1-subtests.md)), each reading only the run's own evidence and the signed scope:

| Sub-test | Confirmed when | Doesn't run when |
|---|---|---|
| `std.public-by-design` | the owner's view of the object (session 0's baseline) flags it public (`public: true`, `visibility: "public"`, …) | the owner's view isn't JSON |
| `std.shared-with-attacker` | a **read** claim, and the object names the attacker's app identity (`attributes`), and no stricter door denied the attacker this data | the attacker has no `attributes` |
| `std.documented-behavior` | a `[documentation]` statement allows the attacker's role the claimed authority | the scope has no `[documentation]` |
| `std.active-interaction` | — | always in v1 (needs a browser, Phase 3): UI = A, a caveat |

Oracle classes in v1. Object-level (an object reached by its ID, so an ID source matters): `canary_cross_principal`, `value_cross_principal`, `state_cross_principal`. Singleton (a tenant-wide object such as account settings, no ID involved): `setting_cross_principal`.

**Preflight.** G2 rules 1 and 2 need only the candidate. The executor runs them (`vf_verify::preflight`) before sending any traffic, so a claim that's void by its own preconditions costs zero requests.

## 4. Severity: `severity(&EvidenceSet, &GateContext) -> Rating`

`GateContext` contributes only the signed scope's role order (for lineage) and environment (for the lab caveat). Both come from the signed scope; nothing comes from a model.

The output is a **CVSS 4.0 base vector** plus, for each metric, the value and the evidence that decided it. Each metric takes the most limiting value the evidence can't rule out.

| Metric | Rule | Limiting default |
|---|---|---|
| **AV** | `N` (web targets over the network). v1 has no other case | — |
| **AC** | `H` if `id_source_unknown` is confirmed, not run, or missing for an object-level class; else `L` | `H` |
| **AT** | `N` only if `successes / attempts >= 0.95` **and** `!timing_window_required`; else `P` | `P` |
| **PR** | `anonymous`/`victim_assisted` → `N`; `other_tenant`/`low_privilege_member` → `L`; delegated-authority reframe → `H` | — |
| **UI** | `victim_assisted` → `A` unless `active_interaction_required` was executed and ruled out (then `P`); otherwise `N` | `A` |
| **VC / VI / VA** | `impact.confidentiality / integrity / availability` as observed. `inferred` caps each at `L`. `validation_issue` caps each at `L` | — |
| **SC / SI / SA** | `impact.subsequent.*` as observed, **only if `impact.exercised` fired** (an `impact` step showed the consequence on that system). Otherwise, or if `inferred` or `validation_issue` → `N` | `N` |

`Rating` also carries the **caveats**, strongest first, for the caveat-first report:

1. claim type is `validation_issue` (feature state not confirmed)
2. delegated authority (name the creator)
3. impact is `inferred`
4. object-ID source not demonstrated
5. lab ground truth used for intent
6. active user interaction required
7. attack requirements present (measured success rate, timing)

The numeric CVSS 4.0 score comes from the vector via the RustSec `cvss` crate, rounded half up on the exact value, and is stored as integer tenths (no floats in the ledger). It's cross-checked in tests against an independent port of FIRST's reference calculator on all 104,976 base vectors: they agree exactly. FIRST's JavaScript calculator rounds the binary float, so on 522 vectors whose exact score is a tie (x.x5) it shows 0.1 less; vf reports the exact rounding. Qualitative rating: None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.

## 5. Outcomes

| Outcome | Meaning | Where it goes |
|---|---|---|
| `Finding` | Passed G1–G11 | Report + PCF. Only `gates::run()` can build one |
| `Lead { reason, blocked_by }` | Inconclusive, still a lead | Lead queue |
| `Refuted` | Boundary held | Coverage (proven-secure cell) |
| `Void { rule }` | Unrealistic attacker | Log |
| `Dropped { reason }` | Out of scope | Log |
| `DesignQuestion` | Intent not established, or intended | Report's design-question section |
| `Note { excluded_type }` | Excluded type | Report's notes |

## 6. Invariants the test suite enforces

- A `boundary_only` impact never produces a `Finding`.
- Any victim secret in preconditions produces `Void`.
- A model sub-test that didn't run never changes the outcome or the vector (checked by adding and removing it).
- A library sub-test that didn't run never makes the vector **less** limiting.
- `lab_ground_truth` never passes G8 under `authorized`.
- `severity()` is deterministic: the same EvidenceSet always gives the same vector.

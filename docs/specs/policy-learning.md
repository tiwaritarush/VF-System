# Policy Learning (Phase 5)

Engine 3 of PLAN §1: vf **learns the app's authorization rule** for a resource, instead of replaying every request as every other user. The code is in `vf-learn::policy`.

## Model

- **Facts.** Each principal has a tenant and a role rank, taken from the scope file. Each object has an owner, a tenant and a public flag, taken from setup: vf created the objects, so it knows who owns what.
- **Observations.** Each observation is `allowed(principal, object)` or `denied(…)` through one door. It is decided by the canary oracle: does the response carry the object's canary? The status code doesn't decide it.
- **Hypotheses.** Rules are Datalog-style DNF: `can(P,O) :- t1 ; t2.`
  - Each term is a conjunction of at most two atoms: `owns(P,O)`, `same_tenant(P,O)`, `public(O)`, `admin(P)`, `signed_in(P)`.
  - `nobody` is also in the space.
  - The whole space is enumerable, in the low thousands.
- **Version space.** vf keeps every hypothesis that is consistent with every observation so far.
- **Active learning.** The next request is the unobserved cell that splits the version space most evenly. Learning stops when every remaining hypothesis predicts the same answer for every cell.
- **The learned policy.** It is the smallest consistent hypothesis, printed both as Datalog and in plain words: "A principal can read an invoice when the object is in its tenant."
  - If **no** hypothesis fits, `policy()` returns `None`. That is a finding about the door in itself: it has no coherent rule in the space.
- **Contradictions.** These are cells that the policy learned on a weaker door allows and the policy learned on the stricter door denies. Each one is a *candidate*. It goes through the same gates and canary proofs as any other candidate, and never becomes a finding by itself.

Every request goes through the kernel: scope, class and budget checks, plus a per-action approval.

## Exit check

`crates/vf-learn/tests/policy_twin.rs`, live against the twin lab.

**Setup.** vf plants 4 canaried invoices, one per owner, across tenants A, B and C. There are 7 principals that hold bearer tokens.

| Check | Result |
|---|---|
| **Readable policy, stricter door (v2)** | "A principal can read an invoice when the object is in its tenant." |
| **Readable policy, weaker door (v1)** | "A principal can read an invoice when it's signed in." (the planted cross-tenant read) |
| **Same recall as the exhaustive matrix** | The contradictions match exactly the cells that v1 allows and v2 denies in the full 7 × 4 matrix on both doors: 17 of 17. |
| **Fewer requests** | Active learning on both doors uses 7 requests; the exhaustive matrix uses 56. The test requires active learning to use at most half the matrix's requests. |
| **Fixed twin** | v1 learns v2's policy, and there are no contradictions. |

## Not yet

- Wiring contradictions into the campaign loop as plays. Today, the Access Lattice and the Technique Library cover the same boundary from the other direction.
- Relations from the Flow Graph (`shared_with`, `member_of`) as atoms.
- Write and delete actions. Each of these needs its own cleanup per probe.
- Brain priors over which rules are common in which app types (PLAN §6).

# ADR 0002: What a sub-test that didn't run does

- Status: accepted
- Date: 2026-11-04

## Context

The plan had two rules that disagreed:

- §2 (Skeptic): a sub-test that can't run becomes an Open Question, which **blocks** the gate.
- Severity Court and G11: an unexecuted sub-test counts as **limiting**, which lets the finding through with a capped rating.

It also left open a denial-of-service path: if a model proposes sub-tests that can't run, and each one blocks, a bad model can stop every finding.

## Decision

1. A sub-test's **limitation** decides what it feeds (a gate, a severity metric, or the claim type). That mapping is fixed engine code; a sub-test can't declare it differently.
2. **Library sub-test, didn't run (or required and missing):**
   - feeds a gate → the gate is blocked, and the candidate stays a `Lead` with an Open Question;
   - feeds severity or claim type → takes its most limiting value, and the limitation becomes a report caveat. It doesn't block.
3. **Model-proposed sub-test, didn't run or rejected** → no effect on any gate or rating. It's logged against the model's scorecard.
4. **Executed sub-test, either origin** → its result applies.

## Consequences

- One rule, stated in the evidence spec §3 and enforced by `vf-verify` tests.
- A bad model can waste budget but can't block or cap findings.
- A genuine doubt raised only by a model, which can't be tested, doesn't block the finding. That's accepted: if the doubt matters, it should become a library sub-test through the normal promotion path.
- Severity can only get **more** limited by missing evidence, never less (tested as an invariant).

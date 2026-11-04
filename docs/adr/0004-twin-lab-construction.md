# ADR 0004: How twin lab apps guarantee "differ only by the fix"

- Status: accepted
- Date: 2026-11-04

## Context

Phase 0's exit gate is "twins differ only by the fix". Two separately written apps drift. Two source trees with a patch between them are hard to keep honest as scenarios are added.

## Decision

The hand-built twins, the field-pattern twins and the traps live in **one app**, `lab/twinlab`, started as `--variant vulnerable` or `--variant fixed`.

- Every behavioral difference goes through one call, `variant.fixed(Scenario::X)`, at exactly **one** place per scenario.
- A test scans the source and fails if any scenario has zero or more than one fix point, or if the variant is consulted any other way.
- A **differential test** sends the same benign request corpus to both variants and requires byte-identical responses. Only the planted requests may differ.
- Per-scenario tests show the vulnerable variant exhibits the bug and the fixed variant doesn't.
- `lab/twinlab/ground_truth.toml` records, per scenario, the expected gate outcome on each variant. It is the Phase 1 exit-gate checklist and the source of `lab_ground_truth` intent ([ADR 0001](0001-phase1-intent-stand-in.md)).

The plan's "3 hand-built twin apps" are scenarios H1–H3 in this app, not three separate apps.

## Consequences

- One codebase, one seed, deterministic IDs: both variants give identical output for identical benign request sequences.
- Traps have no fix point; they behave the same in both variants by design.
- Third-party lab apps (crAPI, VAmPI, Juice Shop) don't have fixed twins. They're for recall, not for the twin precision check.

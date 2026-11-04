# ADR 0005: Standard sub-test library v1 reads what the run already has

- Status: accepted
- Date: 2026-11-04

## Context

Library v1 (Phase 2) requires three more G8 sub-tests: `public_by_design` and `shared_with_attacker` for object-level candidates, and `documented_behavior` for every candidate (evidence spec §3). A library sub-test that doesn't run blocks the gate it feeds (ADR 0002), so each one must be runnable on ordinary targets, deterministic, and impossible for a model to steer. Each one also turns a would-be finding into a design question, so a sloppy check loses real bugs.

## Decision

All three read evidence the run already produced, plus the signed scope. None sends traffic.

1. **`std.public-by-design`**: the owner's own view of the object (session 0's first baseline response) is parsed as JSON, and the object holding the baseline oracle's token is located (the deepest object that contains it). It's **confirmed** if that object flags itself public: a boolean `public`, `is_public`, `publicly_visible`, `public_access`, `publicly_accessible` or `anyone_can_view` that is `true`, or `visibility`, `access`, `access_level`, `privacy`, `sharing` or `audience` set to `public`, `anyone`, `everyone`, `anyone_with_link`, `open`, `internet` or `unlisted`. Otherwise it's **ruled out**. If the owner's view isn't JSON, it **doesn't run**, and G8 is blocked.
2. **`std.shared-with-attacker`**: the same object, searched for the attacker's app identity (the principal's `attributes` values, exact and case-insensitive).
   - Only a **read** claim can be explained by sharing. For a write or account claim it's ruled out: sharing grants access to an object, not the right to change or delete it.
   - If the object names the attacker, but a stricter door the test ran (`intent_door`) **denied** the attacker this data, it's ruled out: the app itself shows the sharing doesn't cover it. For example, a project member reading notes the project page hides from members.
   - A principal with no `attributes` can't be looked for, so the sub-test **doesn't run**. Scopes must give principals their app identities.
3. **`std.documented-behavior`**: a lookup in the scope's `[documentation]`: the sources the operator reviewed, and the behaviors they allow, each quoted. It's confirmed if a statement's `allows` covers the attacker's role and the claimed authority (`read:settings@*`, …). `"*"` means any **signed-in** principal, never anonymous. Otherwise it's ruled out. With **no `[documentation]` at all, it doesn't run**: "nobody read the docs" is not "the docs don't allow it".
4. **`std.active-interaction`** (victim-assisted candidates): needs a browser (Phase 3), so it doesn't run in v1. It feeds severity (UI), so it takes the limiting value `UI:A` and becomes a caveat. It doesn't block.

## Consequences

- A campaign must declare its documentation as reviewed, even if the docs allow nothing (`[documentation] reviewed = [...]` with no statements). That's the R2 "contract pre-read", made checkable.
- Statements are matched on role and claim **resource**, so they must be specific. In the twin, "public projects are readable" is **not** a statement: it would also cover F1's read of a private project's notes. T3 is decided by the object's own public flag instead.
- These checks only ever turn findings into design questions, never the reverse, and they read nothing a model wrote.
- Phase 4 intent mining will populate `[documentation]` statements from the docs, with quotes, for a person to accept.

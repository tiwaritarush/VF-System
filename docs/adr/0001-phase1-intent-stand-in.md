# ADR 0001: Intent stand-in for G8 until Intent Mining exists

- Status: accepted
- Date: 2026-11-04

## Context

G8 requires at least one **app-derived** intent signal (UI policy or strictest door) before a candidate can become a finding. Docs-only intent becomes a design question. Intent Mining, which produces those signals automatically, arrives in Phase 4.

Phase 1's exit gate asks for "known lab BOLAs verified". Under the G8 rule as written, every Phase 1 candidate would come out as a design question, so the exit gate couldn't pass. Some lab targets (crAPI, VAmPI) have bugs that are reachable through one door only, so a strictest-door comparison isn't always available either.

## Decision

Until Phase 4, G8 accepts two stand-ins, in this order of preference:

1. **A hand-written strictest-door pair.** The test includes an `intent_door` step: the same object requested through a second door that denies. This is still an app-derived signal, only selected by a person instead of mined. It stays valid after Phase 4.
2. **`lab_ground_truth`**, read from the lab's ground-truth file, accepted **only** when the signed scope has `environment = "lab"`.

Guard rails on (2):

- A `lab` scope may only name lab hosts (loopback, RFC 1918, `.localhost`, `.test`, `.lab.internal`). Validation fails otherwise.
- Under `authorized`, G8 ignores `lab_ground_truth` and logs that it did.
- A finding that used it carries the caveat "lab ground truth stand-in", and its PCF is marked `environment = "lab"`, which can't be exported for submission.

## Consequences

- The Phase 1 exit gate can pass on lab apps without weakening G8 for real targets.
- Tests that use stand-in (1) keep working unchanged after Phase 4; Intent Mining just adds signals.
- Phase 4's exit gate should re-run the Phase 1 lab suite with `lab_ground_truth` disabled and show the same findings come from mined signals alone, wherever the lab app has a second door or a UI.

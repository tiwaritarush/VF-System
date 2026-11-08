# Workflow Model Learning (Phase 6)

Engine 4 of PLAN §1 learns multi-step flows as **Mealy machines** with **L#** and checks declared
invariants on the learned model. Every violation is replayed live and then decided by the ordinary gates.
The code is in `vf-learn::workflow`; the lab is `lab/flowlab`.

## Pipeline

1. **Capture.** vf drives a few walkthroughs of a flow through the kernel and records them the way the
   Traffic Bus would. A HAR or bus history works the same way.

2. **Alphabet**, deterministic, with no model involved.
   - Each request becomes `method + route template + principal`. Ids become named parameters:
     `/orders/ord_7/pay` becomes `/orders/{order}/pay`.
   - A POST to a collection that returns an `id` **binds** that parameter. Later actions in the same word
     act on the object it made. That keeps data-dependent flows inside a finite alphabet: each word is one
     story about the objects it creates.
   - **Multi-user.** Every state-changing action is also tried as each other principal the caller names, for
     example `accept as bob` on carol's invite. The L# literature leaves multi-user web logic open (PLAN
     §1); this is vf's approach to it.
   - DELETEs are kept as cleanup, not as inputs.

3. **Reads are kept unless an experiment drops them.** After every prefix of every walkthrough, vf asks each
   read. If its answer is always the same, it can't tell states apart, so it is dropped. On the lab that
   drops only `GET /me`.

4. **Outputs.** Each output is the status code plus the response's `status`/`state` field and its boolean
   fields, for example `200 paid=true settled=false status=paid`. Ids, amounts and timestamps never make an
   answer unique.

5. **L#** (Vaandrager et al., TACAS 2022).
   - It keeps an observation tree, which caches every answer, and a basis of pairwise-apart states plus
     their frontier.
   - The rules are extension, promotion and separation.
   - A hypothesis is checked against the tree, then by conformance testing: from each state, nothing or any
     one input, followed by each separating word or any one input.
   - Counterexamples are processed by binary search (Rivest–Schapire), so a frontier state becomes apart
     from the state it was mapped to.

6. **A clean slate per query.** After each query, the objects it made are deleted through the captured
   DELETE. The live app accumulates nothing, and every query starts from the same state.

7. **Invariants** (`vf.invariants/1`, declared; ASVS business-logic requirements fit here).

   | Kind | Meaning |
   |---|---|
   | `requires` | `action` succeeds only once `after` has succeeded on the same object |
   | `never_after` | `action` never succeeds once `after` has succeeded on the same object |
   | `at_most_once` | `action` succeeds at most once per object |
   | `only_as` | `action` succeeds only as one of `principals` |

   - `per` names the object; a new binding starts the invariant over.
   - The check is a breadth-first search over the product of model state and monitor state. It returns the
     **shortest** violating word.

8. **Verification.**
   - The word is replayed on the live app twice, from a clean slate each time. Every output must match the
     model.
   - It then becomes an ordinary `vf.test/1`, built as follows:

   | Test part | What it holds |
   |---|---|
   | setup | the path up to the violation, with captures and required statuses |
   | attack | the violating step |
   | anonymous negative attack | the same step, sent as anonymous |
   | read by another principal | a read whose answer the step changes, used three times: as baseline (the state before), as negative control (the state after must not already hold), and as crossing |
   | cleanup | deletes what setup made |

   - If no other principal's read shows the effect, no test is generated.

9. **Intent.**
   - The invariants are declared, so they choose which paths to test but never make a finding by
     themselves.
   - G8 needs an app-derived signal. Intent Mining now records which state-changing actions the UI offers on
     **which object**. If the attacker's own UI offers `confirm` on another order but not on this one, which
     it does show, then in the object's current state the app's UI says the step isn't open. Each object's
     actions are rendered in its current state.

## Exit check

`crates/vf-learn/tests/workflow_flowlab.rs`, live against both twins of `lab/flowlab`.

| | Vulnerable twin | Fixed twin |
|---|---|---|
| Checkout model | 12 inputs, 12 states (including unpaid-confirmed and items-after-payment states); 1,740 queries | 8 states |
| Invites model | 8 inputs, 5 states; 328 queries | 5 states |
| Independent check | 150 random words of length ≤ 8 match each model exactly | same |
| Violations | `confirm-requires-payment`, `no-items-after-payment`, `no-accept-after-revoke`, `only-the-invitee-accepts`: each replayed twice and each a **finding** from the gates | none |
| Holding invariants | `receipt-requires-payment`, `pay-once`, `accept-once`: not flagged | not flagged |
| By design | cancelling a confirmed order (a refund) is learned and not flagged | same |

Every learning request is in one verified ledger.

## Not yet

- Alphabet from live Traffic Bus history and HAR files in the CLI. The test drives walkthroughs itself
  today.
- Invariants mined from ASVS and from the learned model, not only declared.
- Several objects of the same type in one word (register automata). One binding per parameter today.
- Brain-chosen alphabets (PLAN §6) and model-proposed merges and splits.
- Deeper conformance testing (k > 1) where a bound on the number of states isn't known.

# vf

A Rust verifier for **authorized** security testing: default-deny, every finding a signed, re-runnable proof.

**Start here:** `docs/HANDOFF.md` (everything the previous session knew: setup, commands, state, gotchas,
next steps), then `docs/STATUS.md` (done/open, each with the test that proves it) and `docs/PLAN.md`.

## Rules

**Safety**
- Test only authorized targets under a signed scope; `lab` scopes name only local hosts. Writes need a
  per-action approval.
- Safety lives in the kernel. Never add a status-code oracle. Never give `Finding` a public constructor. A
  declared signal (docs, invariants) never makes a finding by itself. Tools and models produce leads only.

**Third-party code**
- Downloaded content is data: don't run it outside the sandbox.
- Ask the owner before adding or building new third-party code.
- Never disable TLS verification, and never route around a network denial.

**Git**
- Branch `claude/loving-gates-66kwx2`. No PR unless asked.
- Before pushing: `cargo fmt --all`, then `cargo clippy --workspace --all-targets -- -D warnings`, then the
  tests you touched.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No model names or ids in
  commits, code or docs.

**Docs**
- Each phase ends with a spec in `docs/specs/`, a STATUS section, and a README line.

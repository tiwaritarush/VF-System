# vf

A Rust verifier for **authorized** security testing: default-deny, every finding a signed, re-runnable proof.

**Start here:** `docs/AGENT_GUIDE.md`: the rules, which files need the owner's say-so, this machine's
workflow (everything runs in WSL), the commands with their expected results, and step-by-step tasks. Then
`docs/HANDOFF.md` for the section a task points to, `docs/STATUS.md` (done/open, each with the test that
proves it) and `docs/PLAN.md` (why).

**Before changing gates, oracles, the kernel, the proxy's credential rules, discovery's contradiction rules or
intent judgments, stop and ask the owner** (`docs/AGENT_GUIDE.md` §2 lists the files).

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

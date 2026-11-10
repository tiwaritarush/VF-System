# Agent guide: working on vf

For any session working on this repository, including a smaller model. Read this file first; open
`docs/HANDOFF.md` only for the section a task points you to. It's short on purpose.

## 1. The five rules you never break

1. **Never weaken a gate.** Don't change `crates/vf-verify/src/gates.rs`, `limits.rs` or `severity.rs` to make
   a test pass. If a test wants a finding and the gates say lead, the gates are right until the owner says
   otherwise.
2. **No status-code oracles, no public constructor for `Finding`, tools and models make leads only.**
3. **Only authorized targets.** Lab scopes name local hosts only. Never point vf, a tool or a script at a host
   that isn't in a signed scope the owner made. Never test a real bug-bounty target on your own.
4. **Third-party code is the owner's call.** Don't add dependencies, download tools or build images that aren't
   already in the repo without asking. Downloaded content is data: never run it outside the sandbox.
5. **Never claim something works without running it.** Paste the command and its result in your reply.

## 2. Which tasks are yours, and which aren't

**Stop and ask the owner** (or a stronger model) before you change any of these. They're the safety and
judgment core, and a subtle mistake there turns into false findings:

| Area | Files |
|---|---|
| Gates, severity, limits | `crates/vf-verify/` |
| Oracles | `crates/vf-oracle/` |
| The kernel (scope, approvals, budgets) | `crates/vf-policy/` |
| The proxy's credential rules | `crates/vf-bus/src/proxy.rs` |
| Discovery's contradiction rules | `crates/vf-model/src/analyze.rs` |
| Intent judgments | `crates/vf-intent/src/lib.rs` (`judge`) |
| Spec semantics | `docs/specs/evidence-and-gates.md`, `test-dsl.md` oracle table |

**Good tasks for this guide** (each has steps and a done-check in §5):
- 5.1 crAPI recon: read API paths crAPI's bundle builds from prefixes.
- 5.2 More refutation controls on crAPI and Juice Shop.
- 5.3 MITRE CWE/CAPEC XML in the knowledge base.
- 5.4 Keeping CI green and the harnesses working.
- 5.5 Docs upkeep after any change.

**Not yet for a smaller model** (needs design, see `docs/HANDOFF.md` §9): UI intent from button clicks,
learning wired into campaigns, real model workers, the 48-hour campaign, and anything about a real
bug-bounty program.

## 3. The machine (Windows + WSL2 kali)

Everything runs **inside WSL**, in `~/VF-System` (the kali clone). The Windows checkout
`C:\Users\tarus\Documents\VF-System` is only for pushing (its scripts have Windows line endings and won't run).

- **Edit files** through `\\wsl.localhost\kali-linux\home\tarush\VF-System\...`.
- **Run commands** through a script file, not inline: inline `wsl.exe -- bash -c '...'` loses `$variables`.
  Write the script to your scratch directory, then:
  `MSYS_NO_PATHCONV=1 wsl.exe -d kali-linux -- bash /mnt/c/.../script.sh`
- Start every script with `. ~/.cargo/env` and `cd ~/VF-System`.
- **WSL shuts the VM down when idle, and every container with it.** Before long work, start a background
  `wsl.exe -d kali-linux -- sleep 86400`. If crAPI or Juice Shop stops answering, rerun its `up`.
- Docker is kali's own daemon. Leave Docker Desktop off.
- Chromium for the browser channel: `~/.cache/ms-playwright/chromium_headless_shell-*/...`; the Juice Shop
  script finds it, other commands need `VF_CHROME` set to it.

## 4. Commands

| What | Command (in `~/VF-System`) |
|---|---|
| Build the CLI | `cargo build --release -p vf-cli` |
| Format, lint | `cargo fmt --all` then `cargo clippy --workspace --all-targets -- -D warnings` |
| Tests for one crate | `cargo test -p <crate>` |
| All tests (~15 min) | `cargo test --workspace` (213 pass as of 2026-11-09) |
| crAPI | `bash lab/thirdparty/crapi/crapi.sh up`, `exit-gate`, `discover`, `down` |
| Juice Shop | `bash lab/thirdparty/juiceshop/juiceshop.sh up`, `exit-gate`, `discover`, `down` |
| VAmPI | `bash lab/thirdparty/vampi/vampi.sh up`, `exit-gate`, `down` |
| Real tools in the sandbox (~12 min) | `VF_FABRIC_REAL=1 cargo test -p vf-fabric --test real_tools -- --nocapture` |

Expected right now (if one changes, find out why before you change the expectation):

| Check | Expected |
|---|---|
| crAPI exit gate | C1, C2, C4, C14 findings; C7 lead (G3); R1, R2 refuted; `PASS` |
| crAPI discovery | `6 contradictions, … 3 findings`; `PASS` |
| Juice Shop exit gate | J1, J2, J3 findings; J4 lead (G10); R1 refuted; `PASS` |
| Juice Shop discovery | `0 contradictions, 10 leads, … 0 findings`; `PASS` |

**Commit and push** (CLAUDE.md has the rules):
1. In WSL: `git add <files>` and `git commit` with the trailer
   `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Shell scripts need
   `git update-index --chmod=+x <file>`.
2. In the Windows checkout:
   `git -c safe.directory='*' fetch //wsl.localhost/kali-linux/home/tarush/VF-System claude/loving-gates-66kwx2`,
   then `git merge --ff-only FETCH_HEAD`, then
   `git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin claude/loving-gates-66kwx2`.
3. Check CI: `gh run list --branch claude/loving-gates-66kwx2 --limit 1`, then `gh run watch <id>`.

## 5. Tasks

### 5.1 crAPI recon: paths built from prefixes

**Problem.** `vf recon` on crAPI finds no API endpoints. The bundle (`/static/js/main.*.js`) defines service
prefixes as minified variables, `og="identity/",ig="workshop/",lg="community/"`, and relative paths in objects,
`{GET_USER:"api/v2/user/dashboard", …}`. The JS reader (`crates/vf-recon/src/extract.rs`, `fn js`) reads only
paths starting with `/` or `http`.

**Do.** In `extract.rs`, collect string literals that are a service prefix (`[a-z]+/`, short) and string
literals that look like a relative API path (`api/…`, letters, digits, `/`, `-`, `_`, `.`). Emit
`/<prefix><path>` for every pair as `How::JsString` candidates. Recon checks each against the scope and its
budget, so wrong pairs cost one GET each and become nothing. Keep it to bundles where both kinds appear.

**Test.** Add a unit test in `extract.rs` using the minified shapes above (copy two prefixes and three paths).
Then run recon on crAPI with `crapi.sh up` running:
```
./target/release/vf recon --scope lab/.data/crapi-harness/scope.toml --trusted lab/.data/trusted \
  --vault lab/.data/crapi-harness/vault.toml --approve deny --db /tmp/crapi-recon.sqlite --max-requests 3000
./target/release/vf rank --db /tmp/crapi-recon.sqlite --top 40
```
(Sign the scope first: `crapi.sh exit-gate` does, or copy what its `signed_scope` function does.)

**Done when:** recon lists `/identity/api/v2/vehicle/vehicles` and `/workshop/api/shop/orders/all` among its
assets; `cargo test -p vf-recon` passes (including `recon_twin`: still 127/127). Update the crAPI README's
Recon section and the STATUS row for the JS reader with the new asset count.

### 5.2 More refutation controls

Third-party apps have no fixed twin, so controls are the only false-positive check. Add one control per app
for something it gets right. Model them on `lab/thirdparty/crapi/vf-tests/r1-video-read-refused.vft.toml`.

- Juice Shop: another customer reads a saved card, `GET /api/Cards/{id}` (it refuses).
- crAPI: another user reads `GET /identity/api/v2/user/dashboard`. It only ever returns the caller's own, so
  the test checks the response doesn't contain the owner's email.

For each: a test file, a `[[case]]` in `vf-tests/suite.toml`, an `R` scenario with `vulnerable = { outcome =
"refuted" }` in `ground_truth.toml`, and a line in the README's results. Seed whatever it reads in the
harness's `seed` function, through the app's own API. **Done when** the exit gate passes with the new control
`refuted`. If it comes out `finding`, stop: that's either a real bug in the app or a false positive in vf, and
the owner should see it.

### 5.3 MITRE CWE/CAPEC in the knowledge base

Open in STATUS ("MITRE CWE/CAPEC XML"). The cloud couldn't reach `cwe.mitre.org`; this machine can. Read
`docs/specs/knowledge-base.md` and the existing importers in `crates/vf-kb/` first, and follow the way an
existing source (e.g. KEV) is synced, stored in `lab/kb`, built and tested in `tests/lab_bundle.rs`. Commit
a small excerpt to `lab/kb`, not the whole XML. **Ask the owner before adding a new crate dependency** (an XML
parser counts).

### 5.4 Keeping it green

When CI fails: `gh run view <id> --log-failed`. Fix the cause, not the expectation. Known traps are in
`docs/HANDOFF.md` §8 (crAPI, Juice Shop, WSL). Never pipe `vf` into `head` in scripts: it panics on the broken
pipe. Capture the output and take the first line in bash.

### 5.5 Docs

Every change that alters behavior updates: the relevant `docs/specs/*.md`, its `docs/STATUS.md` row (with the
test that proves it), the app README under `lab/thirdparty/` if results changed, and `docs/HANDOFF.md` §9 if a
next step finished. Docs are plain and specific: what it does, the evidence, what's still open.

## 6. When you're unsure

Stop and write what you found (the command, its output, your guess) in your reply, and ask. A short honest
"this doesn't work yet, here's why" is worth more than a change that makes a check pass.

# vf: handoff to a local session

Everything the cloud session that built Phases 0–6 knows, for the session that continues on the owner's own
computer. Read this first, then `docs/STATUS.md` (what's done, item by item) and `docs/PLAN.md` (why).

Written 2026-11-08 at commit `1e24211` on branch `claude/loving-gates-66kwx2` (repo `tiwaritarush/VF-System`).

---

## 1. What vf is, in one paragraph

vf is a verifier for **authorized** security testing, written in Rust. It's default-deny: nothing becomes a
*finding* unless it passes the gate pipeline (G1–G11) on evidence vf gathered itself, through its own kernel,
with canary oracles, two clean-session replays, verified cleanup and an app-derived intent signal. Every
finding is a signed, re-runnable proof (a PCF bundle). Tools and models only ever produce *leads*. The plan
(`docs/PLAN.md`) is the source of truth; the owner wants it built to a very high bar ("world class",
"XBOW level") and has said to keep going phase by phase until everything is done.

## 2. Where things stand

The whole build roadmap (PLAN §8, Phases 0–6) is done. Every phase's exit gate passes in CI. What's left is
real-world proof (apps vf didn't write), wiring, and going public (Phase 7).

| Phase | What | Exit evidence |
|---|---|---|
| 0 | Specs (scope, EvidenceSet + gates, DSL, PCF), twin lab, ADRs | machine-checked examples in `docs/specs/examples` |
| 1 | Kernel, gates, HTTP client, executor, ledger, Traffic Bus, CLI, episode log | lab exit gate: suite 12/0, discovery 5/0; VAmPI 3/0 |
| 2 / 2b | PCF + replay, CVSS 4.0 Severity Court, reports, Infrastructure Kit, Session Keeper, knowledge base | second-party replay 11/11; every lab finding auto-tagged |
| 3 | Access Lattice + Canary Flow Graph (discovery without hand-written tests), browser channel | finds the lab bugs, 0 on fixed twins |
| 3b | Tool Fabric: manifests, sandbox, scoped egress proxy, leads, scorecards | sandbox proven; real tools now built (see §7) |
| 3c | Recon, ranking, memory, search, coverage ledger, supervisor, readiness R1/R2 | 127/127 planted assets; bug assets in top 10%; 48h (virtual-clock) campaign completes |
| 4 | Intent Mining (UI per principal, strictest door, docs) | traps are design questions with no lab ground truth |
| 4b | Brain v1 (bandits, scorecard, Technique Library, champion/challenger, workers) | no-model mode finds lab bugs; a bad model can't lower the score |
| 4c | Method Engine (EV-ordered receding-horizon plans), generated apps (genlab) | 14 vs 5 verified bugs vs fixed order on held-out apps |
| 5 | Policy Learning (`vf-learn::policy`) | 7 requests vs 56 for the full matrix, same 17 contradictions, readable rules |
| 6 | Workflow Learning, L# (`vf-learn::workflow`), flowlab | exactly the 4 planted invariant violations as gated findings; 0 on fixed twin |
| after 6 | Live feeds (NVD, EPSS, OSV.dev) in vf-kb; all 14 catalog tools built; 5 run in the sandbox | `lab_bundle.rs`, `real_tools.rs` |

Last full local run: **194 tests passed, 0 failed**. CI on the branch: green through run 35+.

## 3. Set up on your computer

Prerequisites:

- **Rust** via rustup. `rust-toolchain.toml` pins **1.97.0** with rustfmt and clippy; rustup installs it on first use.
- **Docker** (Docker Desktop is fine). Run `docker login` once: logged-in pulls have far higher Docker Hub limits.
  The cloud session was repeatedly blocked by anonymous-pull rate limits (HTTP 429).
- **Python 3.11** (or `uv`) for VAmPI.
- **Chromium headless shell** for browser-channel tests (optional; set `VF_CHROME` to its path):
  `npx -y playwright@1.63.0 install chromium-headless-shell`.
- **Disk:** ≥ 30 GB free. `target/debug` grows past 20 GB with repeated test builds; `rm -rf target/debug` is
  always safe (regenerable).

```bash
git clone -b claude/loving-gates-66kwx2 https://github.com/tiwaritarush/VF-System.git
```

```bash
cd VF-System && cargo build --release -p vf-cli
```

The binary is `target/release/vf`. Then check everything works:

```bash
cargo test --workspace
```

## 4. Commands you'll use

| Task | Command |
|---|---|
| Format, lint (CI enforces both) | `cargo fmt --all` then `cargo clippy --workspace --all-targets -- -D warnings` |
| All tests | `cargo test --workspace` |
| One test file | `cargo test -p vf-learn --test workflow_flowlab -- --nocapture` |
| Twin lab in Docker / natively | `./lab/lab.sh up` / `./lab/lab.sh up --native` |
| Twins + Juice Shop + VAmPI + crAPI | `./lab/lab.sh up --all` (Juice Shop :3000, VAmPI :5000, crAPI :8888, mail :8025) |
| Phase 1 exit gate against running twins | `./lab/lab.sh exit-gate` |
| Lab signing key, signed scopes, vault | `./lab/lab.sh prepare` (writes `lab/.data/`, gitignored) |
| Stop everything | `./lab/lab.sh down` |
| VAmPI twin pair | `./lab/thirdparty/vampi/vampi.sh up`, `exit-gate`, `down` |
| Gates on example evidence | `vf gates docs/specs/examples/evidence.bola-observed.json --scope docs/specs/examples/scope.lab.toml` |
| Build a catalog tool | `vf fabric build lab/fabric/catalog/<tool>.tool.toml --yes` |
| Sandbox images vf needs | `docker build -t vf/fabric-relay:dev crates/vf-fabric-relay` and `docker build -t vf/probe:dev lab/fabric/vf-probe` |
| Sandbox test (probe) | `VF_FABRIC_DOCKER=1 cargo test -p vf-fabric --test sandbox` |
| Real tools in the sandbox | `VF_FABRIC_REAL=1 cargo test -p vf-fabric --test real_tools -- --nocapture` (needs httpx, katana, ffuf, gitleaks, grype images; ~5 min) |
| Knowledge base from live sources | `vf kb sync --to kbsrc --cve CVE-2021-41773 --osv GHSA-gxr4-xjj5-5px2` then `vf kb build --from kbsrc --out kb.sqlite` |
| Everything else | `vf --help`, `vf <command> --help` |

Environment variables: `VF_CHROME` (Chromium path), `VF_FABRIC_DOCKER=1` (sandbox test must run, not skip),
`VF_FABRIC_REAL=1` (real-tool test must run), `VAMPI_PYTHON` (python for VAmPI).

**Local differences from the cloud:**
- `--ca-bundle` and `--proxy` on `vf fabric build` were only needed because the cloud's network inspects TLS
  and its build containers had no DNS. At home, plain `vf fabric build … --yes` should work.
- In the cloud, `dockerd` had to be started by hand. Locally, Docker Desktop runs it.

## 5. The repository

```
crates/            29 crates; README.md "Layout" describes each in one line
  vf-core          spec types + validation: scope, DSL, EvidenceSet, PCF manifest
  vf-verify        gates G1–G11; Finding has NO public constructor (only the gates make one)
  vf-policy        the kernel: arming, scope, classes C0–C4, budgets, per-action approvals, scope signing
  vf-http          the only HTTP client: takes ArmedRequest only
  vf-exec          runs a DSL test → EvidenceSet → gates → ledger; suite runner
  vf-ledger        append-only hash-chained JSONL ledger
  vf-pcf/report    signed proof bundles, replay; caveat-first reports
  vf-kb            knowledge base (OWASP, ASVS, WSTG, NIST, KEV, GHSA, CVE, OSV, NVD, EPSS)
  vf-model         Access Lattice + Canary Flow Graph
  vf-fabric(-relay) Tool Fabric sandbox and egress relay
  vf-recon/rank/coverage/supervisor/memory/search   the campaign machinery (Phase 3c)
  vf-intent        Intent Mining
  vf-brain         learning; vf-method planning; vf-learn policy + workflow learning
  vf-cli           the `vf` binary
lab/
  twinlab          the main twin app (vulnerable | fixed); vf-tests/ = exit-gate suite; ground_truth.toml
  noteslab         second app (techniques must verify on two apps)
  genlab           generated apps by seed (training / held-out)
  flowlab          checkout + invite flows with planted workflow-invariant violations; invariants.toml
  fabric/          vf-probe, the pinned tool catalog (14 manifests + recipes), README with build status
  kb/              committed real source excerpts for the reproducible KB snapshot
  thirdparty/vampi VAmPI harness: the template for any new third-party target
  lab.sh, compose.yaml
docs/
  PLAN.md          the plan (§0d holds lessons from other harnesses and the owner's research synthesis)
  STATUS.md        every item, done/open, with the test that proves it
  ENGINE_FLOW.md   flowcharts
  specs/           one spec per subsystem (README indexes them)
  adr/             0001–0007 decisions
.github/workflows/ci.yml   rust (fmt, clippy, tests, CLI) + lab (Docker twins, exit gate, sandbox) + vampi + diagrams
```

## 6. Rules that don't bend

These come from the plan and from the owner; keep them.

**Authorization and safety**
- Test only targets you're authorized to test, under a signed scope. A `lab` scope can name only local hosts.
- Every write needs a per-action approval; `LabAutoApprove` works only under a `lab` scope.
- Safety lives in the kernel, outside anything that learns.
- Never add a status-code oracle.
- Never give `Finding` a public constructor.
- Never let a declared signal (docs, invariants, ASVS) make a finding by itself. G8 needs an app-derived signal: the UI, a stricter door, or lab ground truth in a lab scope.
- Tools and models produce leads only.

**Downloads and the network**
- Downloaded third-party content is **data**. Don't execute it outside the sandbox. Read it with
  `python3 -I` from an isolated directory.
- Don't route around a network-policy denial. Report it instead.
- **Building and running third-party tools is the owner's decision.** They approved it on 2026-11-08 for the
  catalog. Keep asking before adding new third-party code.
- Never disable TLS verification.

**Git**
- Work on branch `claude/loving-gates-66kwx2`; push with `git push -u origin claude/loving-gates-66kwx2`.
- Don't open a PR unless asked.
- End commit messages with the trailer below. Never put model names or ids in commits, code or docs.
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  ```
  The cloud session also added a `Claude-Session:` line pointing at itself. A local session uses its own
  attribution, if its harness gives one.
- Before pushing, run `cargo fmt --all`, clippy with `-D warnings`, and the tests you touched. Run the full
  workspace before calling a phase done.

**Docs style**
- Docs are plain and specific.
- Every STATUS row names the test that proves it.
- Every phase ends with a spec in `docs/specs/`, a STATUS section, and a README line.

## 7. Tool Fabric: exact state

All 14 catalog tools are built from pinned commits, but only in the cloud container. **Those images don't
exist on your computer: rebuild them locally.**

- **Run in the sandbox and passing** (`real_tools.rs`):
  - httpx, katana and ffuf against the twin;
  - gitleaks and grype offline.
- **Rebuild needed:** trivy, osv-scanner and nuclei. Their recipes now copy the baked-in DB and templates
  readable (`COPY --chmod=0555`). The cloud rebuild hit Docker Hub's 429.
- **Not run yet:**
  - testssl: needs an HTTPS target and DNS egress, which vf doesn't offer yet.
  - subfinder and gau: C1, passive sources; they need those sources listed in the scope's `[passive]`.
  - trufflehog, trivy, osv-scanner, nuclei, feroxbuster, x8: built but not exercised.

Fixes already made, so you don't relearn them:
- **Wordlist images:** wordlists are staged in a scratch stage and copied with `--chmod=0555`. `ADD --chmod=0444`
  made the directory untraversable.
- **Writable home:** ffuf, feroxbuster and x8 need `HOME=/tmp` (ffuf writes `~/.config/ffuf` on start).
- **x8's Rust version:** x8's Cargo.lock needs Rust < 1.80, so its manifest sets `RUST_IMAGE=rust:1.79.0-bookworm`.
- **Rate in lab tests:** the catalog `limits.rate` is 5 req/s, meant for real targets. The egress proxy enforces
  it regardless of the tool's own flag. Lab tests raise it on a copy of the manifest.
- **Refused tunnels:** httpx tries HTTPS first; the refused tunnel no longer drops the plain-HTTP leads
  (`vf-fabric/src/lib.rs`, `about_refused`).

## 8. Gotchas learned the hard way

**The twin lab and its tests**
- **Login principals:** some twin principals log in with a password (`login = "password"` in the scope, e.g.
  `B_member`). A test that only fills bearer tokens can't use them: use `vf_session::ensure` or pick bearer
  principals (`B_owner`).
- **Name shadowing:** naming a helper `lab()` and a local `lab` shadows the function (E0618).
- **Twin scope:** the scope has a `*.twin.localhost` wildcard and `/lab/` out-rules. `*.localhost` resolves to
  loopback inside vf-http.
- **Lab ground truth:** `lab_ground_truth` intent counts only in a `lab` scope. Since Phase 4 the UI provides
  intent for H2, H3, F3 and F5; F4 and F6 stay design questions without lab ground truth (by design).

**VAmPI**
- Its `/createdb` sometimes returns 500. Its cleanup step uses `retry = 2` (cleanup steps only, max 3).

**Workflow learning**
- Outputs are abstracted to status + `status`/`state` + booleans. Never include counters or ids, or the
  machine becomes infinite.
- The DSL names principals only through params (`as = "{actor_x}"`), never literal names except `anonymous`.
- Braces in DSL strings are placeholders; escape literal ones as `{{ }}`.
- G8 for workflow violations comes from `Offered.on` in vf-intent: the attacker's own UI offers the action on
  another object but not on this one. An app whose UI doesn't render per-object actions gives no such signal.
  Its violations become design questions, not findings. That's intended.

**Knowledge base**
- **NVD pacing:** NVD's keyless limit is 5 requests per 30 s; `sync` paces at 6.5 s.
- **EPSS sort order:** EPSS values are decimal strings; exposures sort KEV first, then EPSS.
- **Regex:** vf-search tokens: the `regex` crate has no look-ahead, so tokens are checked by hand.

**Disk**
- `target/debug` fills disks fast. Delete it when needed.

## 9. What to do next, in order

1. **Rebuild the tool images locally.** First the sandbox images (§4), then:

   ```bash
   for t in httpx katana ffuf gitleaks grype trivy osv-scanner nuclei feroxbuster x8 subfinder gau trufflehog testssl; do ./target/release/vf fabric build lab/fabric/catalog/$t.tool.toml --yes || echo "FAILED $t"; done
   ```

   Then run `VF_FABRIC_REAL=1 cargo test -p vf-fabric --test real_tools -- --nocapture`. Extend it to trivy,
   osv-scanner (C0, offline: point them at a lockfile or image tarball), nuclei and feroxbuster (C2, at the
   twin), and update `lab/fabric/README.md` and `docs/STATUS.md`.

2. **crAPI and Juice Shop: the most important gap.** Every lab vf passes except VAmPI was written by the
   same session that wrote vf.
   - **Start them:** `./lab/lab.sh up --all` starts both (crAPI's compose is fetched at tag `v1.1.6`; set
     `CRAPI_VERSION` to a pinned image tag).
   - **Build a harness for each,** modelled on `lab/thirdparty/vampi/`:
     - `scope.toml`: local URL, principals with logins (Session Keeper recipes), doors, `unsafe_get` for GETs
       that write;
     - `ground_truth.toml`: their documented challenges, with a vf test id, outcome and claim type for each;
     - `vf-tests/` and a `suite.toml`;
     - a `*.sh` with up/exit-gate/down.
   - **Measure honestly,** discovery first: `vf recon`, `vf discover` and a campaign with no hand-written
     tests. Then the suite. Report recall vs the documented bug list, false positives, and what vf misses and
     why. Fix what breaks without loosening gates.
   - **Fixed twins:** these apps don't have them. Precision comes from refutation and from the gates;
     document that limit.
   - **Add a CI job** like `vampi` if they run in CI time.

3. **Wire learning into campaigns.**
   - Policy-learning contradictions become plays.
   - Workflow learning reads the alphabet from Traffic Bus history and HAR files (`vf bus import-har`), via a
     new `vf learn workflow` CLI.
   - Both run inside `vf campaign`.

4. **Real model workers** (vf-brain worker jobs exist with no-model fallbacks). Keep the bad-model check as a
   gate, and keep models stateless.

5. **A wall-clock 48-hour unattended campaign** on one fixed target. Measure the funnel (leads → candidates →
   findings → accepted) and the cost per verified finding.

6. **Phase 7, going public:**
   - TwinBench (public benchmark of twin pairs) and the PCF spec;
   - a write-up;
   - then **one** authorized bug-bounty program, with the owner reviewing every report before submission.

7. **Still open** (from STATUS):
   - MITRE CWE/CAPEC XML (host not allowed in the cloud; probably fine locally);
   - a test IdP (Keycloak-class container) for SSO flows;
   - a WebSocket relay;
   - DNS egress for sandboxed tools (testssl, dnsx);
   - comparing the ledger format with `ldbb` (not in this repo; the owner has it);
   - SBOM, scanning and signature checks for tool images;
   - response-field-level UI intent;
   - register automata (several objects of one type in a flow).

## 10. Context about the owner

- Owner: Tarush. Wants momentum and a top-tier result. Gave a standing instruction to keep going until
  everything is done, and approves things quickly when asked plainly.
- Prefers concise answers, plain words, and concrete next steps.
- Shared research (Cloudflare security-audit-skill, the zsec.uk harness posts, the Helton/Basden harness book,
  Cloudflare Zero Wire, OpenAI "a thousand fewer paths to root", and others) and a synthesis. It's folded into
  PLAN §0d:
  - the harness, not the model, is the capability;
  - validation is the product;
  - state, coverage and dedup are architecture;
  - sandbox the agent;
  - human judgment at the boundary;
  - measure the funnel.
- Environment decisions so far (cloud): allowed NVD, CVE Services, EPSS, OSV.dev, grype.anchore.io and
  deb.debian.org; approved building and running the catalog tools.

## 11. A first prompt for the local session

```
Read docs/HANDOFF.md, then docs/STATUS.md. Rebuild the tool images locally (§9.1) and run the real-tool
sandbox test. Then do §9.2: harnesses for crAPI and Juice Shop modelled on lab/thirdparty/vampi, discovery
first, then a suite; report recall and false positives honestly and fix what breaks without loosening the
gates. Commit and push to claude/loving-gates-66kwx2 as you go.
```

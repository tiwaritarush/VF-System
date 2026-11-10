# vf: handoff to a local session

Everything the cloud session that built Phases 0–6 knows, for the session that continues on the owner's own
computer. Read this first, then `docs/STATUS.md` (what's done, item by item) and `docs/PLAN.md` (why).

Written 2026-11-08 at commit `1e24211` on branch `claude/loving-gates-66kwx2` (repo `tiwaritarush/VF-System`).
Updated 2026-11-09 by the first local session: §9.1 and §9.2 are done (crAPI and Juice Shop harnesses, the
real-tool sandbox test with 11 tools); see §2, §3a, §7, §8 and §9.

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
| after 6 | Live feeds (NVD, EPSS, OSV.dev) in vf-kb; all 14 catalog tools built; 11 run in the sandbox | `lab_bundle.rs`, `real_tools.rs` |
| local, 2026-11-09 | crAPI and Juice Shop harnesses (no fixed twins); recon reads Angular bundles; 8 discovery/oracle fixes from real targets | crAPI 4/5 in-class findings, Juice Shop 3/8, 0 false positives; CI `crapi`, `juiceshop` jobs |

Last full local run (2026-11-09, WSL2 kali): every workspace test passed. CI on the branch: green.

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

### 3a. The owner's machine, as the first local session set it up (2026-11-09)

Windows 11 with WSL2. Everything runs **inside the `kali-linux` WSL distro**, from a clone in its own filesystem
(`~/VF-System`), not from the Windows checkout (`C:\Users\tarus\Documents\VF-System`):

- The Windows checkout has `core.autocrlf=true`, so its shell scripts have CRLF line endings and won't run in
  Linux. Clone from it (or from GitHub) into WSL instead; commit there.
- kali has its own Docker daemon (`docker.io`), not Docker Desktop's. It had no Compose v2 plugin: the
  session installed Docker's release binary (v2.40.3, checksum-checked) into `~/.docker/cli-plugins/`. kali's
  apt is held up by an unrelated ARM toolchain package; don't `apt install` blindly.
- Rust came from rustup (`~/.cargo/env`); `lab.sh prepare` needs `cargo` on `PATH`, so use a login shell or
  source that file.
- Pushing: the WSL clone has no GitHub credentials (the repo is private). The session committed in WSL, then
  in the Windows checkout ran `git fetch //wsl.localhost/kali-linux/home/tarush/VF-System <branch>`,
  `git merge --ff-only FETCH_HEAD` and `git push` (Windows has `gh` logged in).
- Google-hosted downloads (gcr.io, proxy.golang.org) time out now and then from this network; a tool build
  that fails on a timeout usually works on the next try.
- **WSL stops the kali VM when no Windows-side session is attached**, and every container stops with it
  (crAPI's show `Exited (255)`). Keep a session open while you work (`wsl.exe -d kali-linux -- sleep 86400`
  in the background) and rerun `crapi.sh up` / `juiceshop.sh up` after a gap. Docker Desktop isn't needed
  (kali has its own daemon); leave it off.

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
| crAPI (no fixed twin) | `./lab/thirdparty/crapi/crapi.sh up`, `exit-gate`, `discover`, `down [--wipe]` |
| Juice Shop (no fixed twin) | `./lab/thirdparty/juiceshop/juiceshop.sh up`, `exit-gate` (fresh database), `discover`, `down` |
| Gates on example evidence | `vf gates docs/specs/examples/evidence.bola-observed.json --scope docs/specs/examples/scope.lab.toml` |
| Build a catalog tool | `vf fabric build lab/fabric/catalog/<tool>.tool.toml --yes` |
| Sandbox images vf needs | `docker build -t vf/fabric-relay:dev crates/vf-fabric-relay` and `docker build -t vf/probe:dev lab/fabric/vf-probe` |
| Sandbox test (probe) | `VF_FABRIC_DOCKER=1 cargo test -p vf-fabric --test sandbox` |
| Real tools in the sandbox | `VF_FABRIC_REAL=1 cargo test -p vf-fabric --test real_tools -- --nocapture` (needs the 11 tool images it names; ~12 min) |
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

All 14 catalog tools are built from pinned commits on the owner's machine (WSL2 kali's Docker, 2026-11-09).

- **Run in the sandbox and passing** (`real_tools.rs`, 3 tests, ~12 min):
  - httpx, katana, ffuf, feroxbuster, nuclei and x8 against the twin;
  - gitleaks, trufflehog, grype, trivy and osv-scanner offline.
- **Not run yet:**
  - testssl: needs an HTTPS target and DNS egress, which vf doesn't offer yet.
  - subfinder and gau: C1, passive sources; they query public data about a real domain, which a lab on
    127.0.0.1 doesn't have, and need those sources in the scope's `[passive]`.

Fixes already made, so you don't relearn them:
- **nuclei's protocol types:** `-exclude-type` takes `tcp`, not `network`, in 3.11 (the old value made every
  run exit 2 before sending anything).
- **Rust tool images:** feroxbuster and x8 need `libgcc_s`; `rust.Dockerfile` uses `distroless/cc`.
- **osv-scanner's databases:** downloaded only for ecosystems a scan finds, and an npm lockfile needs
  `resolved`/`integrity` or the package is skipped. The recipe scans real manifests and checks an offline
  scan names lodash's advisory.
- **trufflehog's AWS detector** wants a 40-character secret next to the key id; a 39-character test value
  finds nothing.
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
- **Browser timeout:** the browser channel allows the page 3 s of virtual time plus 45 s for Chromium to
  start. `discover_twins` takes ~22 s locally and crossed the old 23 s cap when CI ran workspace tests in
  parallel; the symptom was `browser: the browser didn't finish within 23s`, not a wrong result.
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

**crAPI**
- Its workshop can't reach itself on `localhost:8000`; "contact mechanic" must name the gateway:
  `mechanic_api = "http://crapi-web/workshop/api/mechanic/receive_report"`.
- Vehicles come by mail: `crapi.sh` reads the VIN and PIN from the mail catcher's API (`:8025`).
- No API deletes a post, a service request or an order. A test that creates one can't clean up (G10 holds
  it). The suite's tests only read state `crapi.sh` seeded, which is why they pass the gates.
- C7 deletes the owner's video; `crapi.sh exit-gate` uploads a new one first. Run the suite in its order.
- crAPI's login answers `{"token": null}` for a wrong password, not an error.

**Juice Shop**
- Basket and user ids are assigned at start; `juiceshop.sh` writes them into the scope's `attributes` before
  signing. Re-run `up` (fresh database) rather than reusing an old scope.
- A basket refuses a second item for the same product (500), so discovery records a gap for basket-item
  deletes. An interrupted discovery leaves its basket item behind: `juiceshop.sh up` starts clean.
- `POST /api/Feedbacks` and the data export need a CAPTCHA; vf never answers one.
- `/openapi.json` and other unknown paths answer with the SPA's `index.html` (200).

**Running commands in WSL from Windows tools**
- `wsl.exe -- bash -c '…'` loses `$variables` and loops on the way in. Put anything non-trivial in a script
  file and run `wsl.exe -d kali-linux -- bash /mnt/c/…/script.sh`; from Git Bash, set `MSYS_NO_PATHCONV=1`.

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

**Done 2026-11-09:** the old items 1 (rebuild the tools; real-tool test, now 11 tools) and 2 (crAPI and Juice
Shop harnesses, measured; `lab/thirdparty/*/README.md`). What those runs showed is item 1 now.

1. **Close the gaps real apps exposed** (each is in the apps' READMEs with the evidence):
   - ~~Id-level contradictions~~ **done** (record-level contradictions, discovery spec §3): crAPI's C1,
     C4 and C14 now come out of discovery with no hand-written test. Juice Shop's View Basket shows as a lead
     (no stricter door in the app). Keep the short-id rule: crAPI's order 6 and vehicle 6 collided once.
   - ~~JS-rendered UI intent~~ **done** with the owner's go-ahead (option A, 2026-11-09): principals marked
     `browser_session` in the signed scope get their session in vf's throwaway browser profile (seeded by the
     proxy's bootstrap page), and what a rendered page loads is what its UI offers. View Basket now stands on
     Juice Shop's own UI. Next step there: **UI intent from interactions** (clicking a page's buttons in
     read-only mode and recording what they would send), for Product Tampering and Forged Review.
   - **Cleanup paths.** crAPI's C7 (admin video delete) and Juice Shop's Admin Registration are observed but
     held because vf can't undo them: the DSL can't send a multipart body (re-upload a video), and Juice Shop
     can't delete a user. Treating a harness-level reset as verified cleanup would change G10: the owner's
     call, not a fix.
   - ~~Recon on crAPI~~ **done** (2026-11-11): the JS reader pairs short service prefixes with relative
     `api/…` paths, so crAPI recon went from 28 assets and no API to 129 assets in 270 requests, with
     `/identity/api/v2/vehicle/vehicles` and `/workshop/api/shop/orders/all` ranked. Wrong-service pairs stay
     as `AuthRequired` candidates because the gateway answers `401` before it can `404` (crAPI README, Recon).
   - **SSRF (crAPI C11):** needs vf's listener reachable from crAPI's Docker network (`[infrastructure]`
     bound on the bridge).
   - **A campaign with no hand-written tests** isn't a CLI yet: `vf campaign` runs queued tests; recon,
     ranking and discovery's generated tests are separate commands (ties into item 2).

2. **Wire learning into campaigns.**
   - Policy-learning contradictions become plays.
   - Workflow learning reads the alphabet from Traffic Bus history and HAR files (`vf bus import-har`), via a
     new `vf learn workflow` CLI.
   - Both run inside `vf campaign`.

3. **Real model workers** (vf-brain worker jobs exist with no-model fallbacks). Keep the bad-model check as a
   gate, and keep models stateless.

4. **A wall-clock 48-hour unattended campaign** on one fixed target. Measure the funnel (leads → candidates →
   findings → accepted) and the cost per verified finding.

5. **Phase 7, going public:**
   - TwinBench (public benchmark of twin pairs) and the PCF spec;
   - a write-up;
   - then **one** authorized bug-bounty program, with the owner reviewing every report before submission.

6. **Still open** (from STATUS):
   - ~~MITRE CWE/CAPEC XML~~ **done** (2026-11-11): imported from the publishers' XML; the lab carries
     excerpts and `vf kb sync` fetches the full catalogs (CWE's zip unpacked). Parent links now come from
     the XML instead of `classify::parent_of`;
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

## 11. A prompt for the next session

The first local session's prompt (rebuild the tools; crAPI and Juice Shop harnesses) is done. A next one:

```
Read docs/HANDOFF.md (§3a for this machine), then docs/STATUS.md. Continue §9.1 with UI intent from
interactions (crAPI's recon gap is closed). Prove each on the twin lab (no
change to its results) and on crAPI and Juice Shop (lab/thirdparty/*); report what it finds and misses.
Fix what breaks without loosening the gates. Commit and push to claude/loving-gates-66kwx2.
```

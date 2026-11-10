# Build status

The working checklist against [PLAN.md §8](PLAN.md). Every item is either **done** (with how it's verified), **next**, or **open** (with what blocks it). Updated with every commit that changes it.

## Phase 0: specs and lab

| Item | State | Verified by |
|---|---|---|
| Four specs + examples (scope, EvidenceSet + gates, DSL, PCF + ledger) | done | `cargo test -p vf-core` parses every example |
| One-command twin lab, 12 scenarios, twins differ only by the fix | done | `cargo test -p twinlab` (fix-point lint, scenarios, differential corpus) |
| Third-party lab apps (crAPI, VAmPI, Juice Shop) pinned | done | `lab/compose.yaml`; crAPI's images by digest in `crapi.sh`; all three run locally and in CI |
| Review `ldbb` | open | `ldbb` isn't in the repository |

## Phase 1: kernel, gates, executor, Traffic Bus

| Item | State | Verified by |
|---|---|---|
| Kernel: signed scope, arming, scope/class/budget checks, approvals bound to the whole request | done | `cargo test -p vf-policy` |
| Gates G1–G11, Finding typestate, pure severity, preflight | done | `cargo test -p vf-verify` |
| HTTP client (vault credentials only, checked DNS, no redirects, rate limit, halt) | done | `cargo test -p vf-http` |
| DSL executor → EvidenceSet → gates, ledger | done | `crates/vf-exec/tests/*` |
| `record_present` with captured numeric ids (a wanted string matches a JSON number with exactly that text, nothing else converted) | done | `vf-oracle` test; Juice Shop's J1/J2/J3 |
| Exit gate on the twin lab (vulnerable: 12 findings as expected: 10 in Phase 1, F6F from Phase 2, B1 from Phase 3; fixed: 0) | done | `lab_suite.rs`; `./lab/lab.sh exit-gate`; CI `lab` job |
| Episode log | done | `cargo test -p vf-brain`; suite asserts one episode per case |
| Traffic Bus: history, HAR import with attribution, replay/strip_auth/mutate | done | `crates/vf-bus/tests/bus_end_to_end.rs` |
| Recording proxy (HTTP) | done | `crates/vf-bus/tests/proxy_end_to_end.rs` |
| Recording proxy (HTTPS interception, in-scope origins only) | done | `crates/vf-bus/tests/https_interception.rs` |
| Durable job queue with checkpoints (interrupted jobs wait for an explicit resume) | done | `crates/vf-campaign/tests/crash_and_resume.rs` |
| OS keychain vault (`--vault keychain`; macOS Keychain, Windows Credential Manager, Linux kernel keyring) | done | live: exit gate passes reading every credential from the keychain; `vf vault rm` makes the run stop with no request sent |
| Known bugs on VAmPI (third-party twin pair: vulnerable=1/0): BOLA, mass assignment, password of another user | done | `./lab/thirdparty/vampi/vampi.sh exit-gate`: vulnerable 3 findings as expected, fixed 0; CI `vampi` job |
| Known bugs on crAPI (no fixed twin): its documented cross-principal access-control challenges | done: 4 of 5 | `./lab/thirdparty/crapi/crapi.sh exit-gate`; CI `crapi` job. C1, C2, C4, C14 findings (C1, C4, C14 with intent from the app alone); C7 observed but held at G3 (vf can't recreate the deleted video); refutation controls R1, R2, R3 refuted. Every other documented challenge, and why vf doesn't claim it, in [its README](../lab/thirdparty/crapi/README.md) |
| Known bugs on Juice Shop (no fixed twin): its documented access-control challenges | done: 3 of 8 | `./lab/thirdparty/juiceshop/juiceshop.sh exit-gate`; CI `juiceshop` job. View Basket, Product Tampering, Forged Review findings (View Basket on intent from Juice Shop's own rendered UI; the other two on lab ground truth: their UI actions are behind buttons); Admin Registration reproduces but is held at G10 (Juice Shop can't delete a user); control R1 (address) and R2 (saved card) refuted; 4 out of reach (a duplicate JSON key, CAPTCHAs, an undoable delete). All 116 challenges accounted for in [its README](../lab/thirdparty/juiceshop/README.md) |

## Phase 2: proof, severity, report, infrastructure

| Item | State | Verified by |
|---|---|---|
| PCF bundles (deterministic signed tar) + `vf pcf verify/show` + `vf replay` with the re-runner's own principals (role, tenant relation, lineage and feature state carried in the bundle) | done | `crates/vf-pcf/tests/replay_every_finding.rs`: a triager with a different scope, names, vault and ledger reproduces every finding on the vulnerable twin (12/12 with B1) and none on the fixed twin; tampering and untrusted signers rejected. Live: the same through the CLI |
| Principal app identity (`attributes`, `{attacker.username}`) | done | needed so replays work with other people's principal names |
| Numeric CVSS 4.0 score + rating (RustSec `cvss`; exact half-up rounding) | done | cross-checked against an independent port of FIRST's reference calculator on all 104,976 base vectors: identical; FIRST's JavaScript shows 0.1 less on 522 exact ties (binary float rounding), pinned in the test |
| Caveat-first report + vf-authored VRT mapping (`vf report`, [spec](specs/report.md)) | done | `crates/vf-report/tests/report_from_suite.rs`: every twin finding opens with claim, exact principal, caveat, decision in that order, the lab banner first, the computed score, no credential material; decisions follow the claim type and caveats (F4C downgrade, F5 framing, F6 more proof); findings sorted by score. Live: `./lab/lab.sh exit-gate` now writes the bundles and `report-<ts>.md` |
| Infrastructure Kit (`vf-infra`, [spec](specs/infrastructure.md)): HTTP callback listener, webhook receivers that verify signatures like the victim's endpoint, DNS listener, catch-all SMTP sink; per-run tokens; `[infrastructure]` in the signed scope, `infrastructure` doors that never get credentials or need write approval | done | `crates/vf-infra/tests/listeners.rs`: each listener driven by an independent client (reqwest, hickory-proto, lettre); credential headers redacted; never a relay; DNS refuses names outside the zone |
| `oob_callback` oracle, `impact` / `impact_baseline` / `cleanup_check` roles, signed steps, credential canaries with verified rotation | done | F6F (`f6f-forged-delivery`): a genuine delivery verifies, the member forges one with the leaked secret and the owner's endpoint accepts it → **observed, SI:L**; cleanup rotates and checks the leaked secret is dead. `crates/vf-exec/tests/infra_impact.rs`: wrong key → inferred and SI:N; receiver that can't verify genuine deliveries → inferred; failed rotation → held by G10; no credential ever reaches the listener. Exit gate: 11 findings vulnerable, 0 fixed (in-process, CLI, and containerized twins); the triager reproduces 11/11 with their own listener |
| Session Keeper (`vf-session`, [spec](specs/session-keeper.md)): login recipes in the signed scope, pre-authorized by the kernel; vault username + password filled only at send time; fresh login per clean session; one re-login on 401; second factors from a person; a dead session pauses only that principal's campaign jobs | done | `crates/vf-exec/tests/session_keeper.rs`: a session revoked mid-run is re-established and the request resent; B_owner's second factor is read by a "person" from the lab mailbox; without one the run stops and names B_owner; no password, code or session token in the ledger. `crates/vf-campaign/tests/session_pause.rs`: B_owner's jobs pause, H2 still runs, resume re-queues. The exit gate's B_member logs in with a password every clean session (14 logins in the live CLI run). VAmPI's three accounts log in through VAmPI's own login (5-minute JWTs): 3 findings vulnerable, 0 fixed, passwords restored |
| Standard sub-test library v1 ([ADR 0005](adr/0005-library-v1-subtests.md)): `public_by_design` (the object's own public flag), `shared_with_attacker` (read claims; overridden by a stricter door's denial), `documented_behavior` (the scope's reviewed `[documentation]`), `active_interaction` (not run: UI:A) | done | the executor runs v1 on every candidate; T1 is a design question from the documented statement and T3 from `public: true` (ground truth now checks which sub-test decided); F1, whose attacker is a project member, stays a finding because the project page hides the notes from members |
| Program Policy gate: excluded types never reported | done | trap T4 (cross-tenant user enumeration, excluded by the lab program) passes every other gate and is filed as a note on both twins |
| Test identity provider (SSO/OIDC/SAML) | open | needs a Keycloak-class container; not runnable in this sandbox |

## Phase 2b: knowledge base

| Item | State | Verified by |
|---|---|---|
| `vf-kb` ([spec](specs/knowledge-base.md), [ADR 0006](adr/0006-knowledge-base.md)): importers for OWASP Top 10 2021, API Top 10 2023, ASVS 4.0.3, WSTG, Cheat Sheets, NIST SP 800-53 Rev. 5 (OSCAL), CISA KEV, GitHub advisories (OSV), CVE JSON 5, MITRE CWE XML, MITRE CAPEC XML; content-hashed snapshots; SQLite + FTS5; `vf kb sync/build/info/show/search/classify` | done | `crates/vf-kb/tests/lab_bundle.rs` on the committed `lab/kb` sources: reproducible snapshot, one changed byte changes it, a malformed source fails the build. The complete sources (1,196 NIST controls, 1,767 KEV entries) build in 1.4 s |
| Every lab finding auto-tagged CWE / OWASP / ASVS / NIST (plus API Top 10, WSTG, Cheat Sheets), signed into its PCF with the snapshot | done | `crates/vf-report/tests/report_from_suite.rs` checks every one of the 11 findings; tags say which are official crosswalks, which vf-authored, and which came through a parent CWE |
| WSTG coverage report | done | `vf suite --kb --coverage`; the exit gate's report includes it (8 of 115 WSTG tests exercised) |
| Version exposures listed separately, never counted as findings | done | the twin's `/static/app.js` (lodash 4.17.15 banner, `Server: Apache/2.4.49`): 3 GitHub advisories and 2 KEV-listed CVEs, in their own "unverified" section; the report still counts 11 findings |
| FIRST EPSS, OSV.dev, NVD CPE match ranges | done | `vf kb sync --cve/--osv`; real records in `lab/kb`; `lab_bundle.rs`: exposures carry EPSS and are ordered KEV first, then EPSS; jQuery 3.4.1's advisories come from OSV.dev; NVD's CPE ranges place Apache 2.4.49/2.4.50 without the CVE List records |
| MITRE CWE/CAPEC XML | done | `lab_bundle.rs`: the committed excerpts (CWE 5.0, 14 weaknesses; CAPEC 3.9, 6 patterns) are in the snapshot; `cwe_parent(639) = 863` drives classification's parent fallback (the transcription is gone); `CAPEC-1` is searchable. `vf kb sync` unpacks CWE's zip and fetches CAPEC's XML |

## Phase 3: Access Lattice and Flow Graph

| Item | State | Verified by |
|---|---|---|
| `vf-model` ([spec](specs/discovery.md)): `vf.usage/1` benign usage, canary-planting seed, read and collection cells, delete cells on sacrificial copies, flow edges, contradictions (door, list, field; delete), generated `vf.test/1` tests with ID-source sub-tests from the flow graph; `vf discover` | done | `crates/vf-model/tests/discover_twins.rs`, and the exit gate through the CLI |
| Finds the Phase-1 bugs with no hand-written tests | done for the four that are door contradictions | vulnerable twin: H1, H2, F1, F2 found by generated tests with app-derived intent only (no lab ground truth), each with the hand-written test's CVSS vector, F2 with AC:H; H3 and F3–F6 aren't door contradictions (policy learning, UI intent and property-level experiments, later phases) |
| 0 on fixed twins | done | fixed twin: 0 contradictions, 0 generated tests, 0 findings |
| `canary_absent` oracle, `via` on intent doors | done | DSL static checks; used by generated delete tests |
| Browser channel: headless Chromium through vf's proxy in automated, read-only, credential-free mode; DOM and SSE canaries (`vf-browser`, `vf discover --browser`) | done | `crates/vf-model/tests/discover_twins.rs`: on the vulnerable twin, tenant A's invoice canary in B_member's rendered DOM and event stream, and B1 found from the stream the page opened (5 findings); on the fixed twin, no cross-tenant sightings and 0 findings. The exit gate runs it through the CLI; the browser's own ledger verifies and holds no credential |
| WebSocket frames | open | the proxy relays buffered HTTP; WebSocket upgrades (and long-lived streams) need a streaming relay |
| Discovery on third-party apps (no hand-written tests) | done: crAPI 3 documented bugs as findings, Juice Shop's View Basket as a lead; 0 false positives | crAPI: 6 contradictions, 3 findings (C1, C4, C14, each with its hand-written test's severity), bob's order read held at G5 (the anonymous test is the real one), the unauthenticated service-request reads by VIN held at G10 (crAPI can't delete the report the test files). Juice Shop: 0 contradictions, 10 leads (baskets, basket items, complaints readable by other customers, with no stricter door of the app's own). Both pinned in `crapi.sh discover` / `juiceshop.sh discover` and CI |
| Discovery fixes from those runs | done | `vf-model` unit tests: an anonymous attacker's negative control is itself through the stricter door (it was itself on the allowing door, so G5 always fired); claims name an anonymous attacker in words; generated ids fit the DSL; a sacrificial copy the app refuses is a recorded gap, not an aborted run; a short or numeric id is "visible" only as an id-named JSON field. `vf-exec`: `shared_with_attacker` is ruled out for an anonymous attacker (it blocked G8). `discover_twins.rs` unchanged |
| Record-level contradictions: objects with no writable field (vehicles, orders, baskets), from `existing` objects with read-only tests ([spec](specs/discovery.md) §3) | done | `vf-model` unit tests: an echoed id agrees on nothing; timestamps never count; a lone boolean isn't enough; another user's id isn't the owner's; short ids (crAPI's order 6 vs vehicle 6) count only with a field shared with the object's own record. `discover_twins.rs` unchanged (the twin's objects all carry canaries). Live: crAPI C1, C4, C14 found with no hand-written test; a vehicle-6-as-order-6 false positive caught and fixed before it shipped |

## Phase 3b: Tool Fabric

| Item | State | Verified by |
|---|---|---|
| `vf-fabric` ([spec](specs/tool-fabric.md), [ADR 0007](adr/0007-tool-fabric-sandbox.md)): `vf.tool/1` manifests with typed arguments (url and domain checked against the signed scope, text that can't smuggle a flag, a read-only input directory for C0), pinned source, license, class, limits and a build recipe; `vf fabric validate/run/build/kill/scores/verdict` | done | `crates/vf-fabric/src/manifest.rs` tests; every catalog manifest in `tests/catalog.rs` and in CI |
| Sandbox: no network but a loopback relay into vf's egress proxy over a Unix socket; read-only, unprivileged, capability-free, resource-limited containers; hard timeout; kill switch; C0 tools with no network at all | done | `tests/sandbox.rs` (Docker, CI `lab` job): a tool that ignores the proxy can't reach the internet, the host's Docker bridge or a server on `0.0.0.0`; a hung tool is killed and nothing is left running; a C0 tool can't write its input or reach anything |
| Scoped egress proxy: kernel-armed `GET`/`HEAD` as `anonymous` with the tool's credentials stripped, `CONNECT` after the resolved-address check, per-run budget and pacing, every request and refusal in the ledger; C1 tools reach only the scope's declared `[passive]` sources | done | `tests/egress.rs` (no Docker): writes, out-of-scope hosts, the scope's exclusions, out-of-scope tunnels and origin-form requests refused; a `Bearer` token the tool sends never reaches the twin; the budget holds; the ledger verifies |
| **Exit check: a tool given an out-of-scope target is blocked by the egress proxy; every tool's output becomes leads only; per-template scoring live** | done | `tests/sandbox.rs`: the out-of-scope URLs a wandering tool requests are refused, the outside server gets 0 connections, and no lead is made from a refusal; parsers produce `Lead`, which has no path to `Finding`; scorecards rank templates by confirmed vs refuted (`score.rs`), and the CLI run updates them live against the running twin |
| Parsers: httpx, ffuf, feroxbuster, katana, nuclei, x8, testssl.sh, subfinder, URL lists (gau), gitleaks, trufflehog, SARIF (trivy, grype, osv-scanner) | done | `parse.rs` fixtures in each tool's documented output format; target text sanitized and provenance-tagged; secrets kept by location only |
| C3/C4: a named person's approval for every run; C4 also needs the scope's `allow_high_risk` | done | `tests/sandbox.rs` |
| Catalog: 14 third-party tools pinned (release tag commit, license from that commit, recipes; SecLists and nuclei-templates pinned, wordlists by SHA-256) | done | `catalog.rs` |
| Catalog tools built (operator approved; `--ca-bundle`, `--proxy` for proxied networks) | 14 / 14 | rebuilt on the owner's machine 2026-11-09 (`vf fabric build … --yes`) |
| Real tools in the sandbox | 11 / 14: httpx, katana, ffuf, feroxbuster, nuclei, x8 at the twin; gitleaks, trufflehog, grype, trivy, osv-scanner offline | `real_tools.rs` (`VF_FABRIC_REAL=1`, 3 tests): every request through the kernel, an HTTPS tunnel the scope doesn't allow refused, a crawler's out-of-scope link refused, leads only, ffuf's 4,751 and feroxbuster's 4,800 requests all through the kernel with the scope's `/lab/` out-rule refused, nuclei's "Apache Detection" from the twin's `Server` header, secrets never leave the parser (gitleaks, trufflehog); grype, trivy and osv-scanner, offline with baked-in databases, name lodash 4.17.15's CVE-2021-23337. It found a lead-filter bug (plain-HTTP leads dropped after a refused HTTPS tunnel) and four catalog defects: nuclei's `-exclude-type network` (not a 3.11 type), feroxbuster's and x8's missing `libgcc_s` (now `distroless/cc`), osv-scanner's empty database (its recipe now checks the offline scan). testssl (TLS + DNS egress) and subfinder/gau (public sources about a real domain) not run |
| DNS egress, SOCKS, per-run principal tokens, SBOM/scan/signature checks and golden-test quarantine for tool images | open | spec "Not yet" |

## Phase 3c: recon, ranking, coverage, Supervisor, memory, search ([spec](specs/campaign.md))

| Item | State | Verified by |
|---|---|---|
| `vf-recon`: Asset Graph from the scope, a kernel-governed crawler (HTML, JS bundles, robots, sitemaps, OpenAPI, CSP, redirects, well-known probes), wildcards as targets, alias and mirror detection, a per-principal read-only pass, checkpoint/resume, snapshots and diffs, Bus and Fabric imports; `vf recon` | done | `recon_twin.rs`: **127/127 planted assets** on the twin (now with a realistic site: pages, help center, blog, locales, OpenAPI, robots, sitemap, 4 subdomains; `lab/twinlab/assets.toml`, checked to exist on both twins) |
| JS reader for framework bundles: template literals, HTTP-client method calls (`this.http.get(...)`), a service's `this.host` from the nearest assignment, a leading `${hostServer}` as the origin, and a short service prefix paired with a relative `api/…` path | done | `extract.rs` tests with Juice Shop's and crAPI's own shapes; live: Juice Shop recon went from 15 assets and no API to 429, with View Basket's `GET /rest/basket/{t}` among the ranked APIs; crAPI recon went from 28 assets and no API to 129 assets in 270 requests, with `/identity/api/v2/vehicle/vehicles` and `/workshop/api/shop/orders/all` ranked (the crAPI README's Recon section records the wrong-service 401/404 noise) |
| `vf-rank`: EV = P × impact ÷ cost from documented OWASP API Top 10 signals; live learning (shared weights plus a per-surface offset); Thompson exploration; `vf rank` | done | `rank_twin.rs`: **all 8 planted-bug assets in the top 10%** (13 of 123; H1 at the cutoff, so narrow); content always below APIs; outcomes move rankings; held out on VAmPI (see the spec) |
| `policy.unsafe_get` in the scope: GETs that write are writes to the kernel | done | `vf-policy` test; VAmPI's `/createdb` is now refused to recon |
| `vf-coverage`: coverage ledger (entries per rule and per discovered host, tiers, minimum budgets, deprioritized with reasons), one-boundary plays with R2 (contract pre-read, principal pair, feature state, infrastructure) and readiness requests, R1, Tier 1 basic checks and hygiene, lead investigation with siblings, coverage critic, terminal state `complete` / `incomplete: reason`, funnel | done | `l1_campaign.rs` |
| `vf-supervisor`: loops, repeated tests, stalls, neglect, target health, planning-to-evidence ratio, status lines | done | unit tests; no interventions in the L1 campaign once false stalls and alias minimums were fixed |
| **Exit: a 48-hour lab campaign runs unattended without stalling; every scope item reaches its minimum tier** | done (virtual clock, real target and requests) | `l1_campaign.rs`: killed at hour 20 and resumed; 8 change-watch passes, 5 re-arms, every entry at its minimum, terminal state `complete`. A wall-clock 48-hour run is an operator exercise (`realtime`) |
| `vf-memory`: verdicts under stable fingerprints with carry-forward rules (suppress, re-verify, revalidate, open), negative evidence into ranking, notes only when linked or reviewed, the Target Dossier | done | unit test |
| `vf-search`: local first, SearXNG with a confidentiality filter, sanitized and provenance-tagged results | done | **exit: private-program queries never leave the machine**, `private_queries.rs` |
| Tool Fabric reads tool reports without following links | done | `vf-fabric` test (a lesson from PLAN §0d) |
| Wall-clock 48-hour run; executing Tier 2 plays (L2) | open | L2 needs the engines to take plays from the scheduler (Phases 4 and 4c) |

## Phase 4: Intent Mining ([spec](specs/intent.md))

| Item | State | Verified by |
|---|---|---|
| `vf-intent`: UI pages read as each principal through the kernel; actions, fields and objects each UI offers; judgments (object, action, field, offered); declared statements mined from docs; `vf intent ui` / `vf intent docs` | done | unit tests; live against the running twin |
| The executor turns the UI's judgment of the attacker's own requests into `UiPolicy` intent, re-reading the UI as the attacker and the victim after setup; "offered" only for reads | done | `lab_suite.rs` |
| The twin's role-aware console, identical on both twins | done | `tests/differential.rs` |
| **Exit: the twin's intended traps are design questions, from mined intent** | done | `intent_mined_from_the_app_classifies_the_traps_without_lab_ground_truth`: with no lab ground truth, T1 and T3 are design questions, 8 bugs stay findings, F4 and F6 are asked about rather than guessed |
| H2, H3, F3, F5 no longer need `lab_ground_truth` | done | ground truth updated; the exit gate passes (12 / 0) |
| JS-rendered UI intent: a suite's `ui_spa_pages` rendered as each principal with `browser_session` (scope opt-in; the session only in a throwaway profile, seeded by the proxy's bootstrap; only the principal's own credential passes the proxy; writes refused); what each UI loads is what it offers ([spec](specs/intent.md)) | done | unit tests: `vf-bus` (no value breaks out of the bootstrap script; only the principal's own session passes; only `browser_session` principals start at the bootstrap), `vf-core` (scope rules), `vf-session` (values from the login response), `vf-intent` (offered from loaded requests; the judge says "not offered" for another customer's basket). Live: Juice Shop's View Basket stands without lab ground truth ("the UI shows 6 to alice, never to bob"); the address control stays refuted. Found and fixed: the executor's after-setup UI re-read *replaced* each principal's offers (wiping a rendered UI); it now adds to them |
| UI intent from interactions (buttons, not page loads), response-field-level UI intent, model-parsed docs | open | a rendered page shows what a UI loads, not what its buttons send: Juice Shop's Product Tampering and Forged Review still rest on lab ground truth |

## Phase 4b: Brain v1 ([spec](specs/brain.md))

| Item | State | Verified by |
|---|---|---|
| Contextual Thompson bandit with logged propensities and decay; deterministic app features | done | `vf-brain` unit tests |
| Model scorecard and budget shares | done | unit test; `brain_v1.rs` |
| Technique Library: promotion on ≥ 2 apps with 0 twin fires, retirement on a twin fire or drift; distillation and binding from the Asset Graph | done | unit test; `brain_v1.rs` |
| Champion/challenger: twin FP hard constraint, held-out score, off-policy lower bound; versions and rollback | done | unit test; `brain_v1.rs` |
| Typed worker jobs with no-model fallbacks, token budgets (≤ a quarter of the window) and checked, never repaired, outputs | done | unit test |
| A second, distinct lab app: `lab/noteslab` (a planted cross-tenant read and its fixed twin) | done | `brain_v1.rs` |
| **Exit: no-model mode finds the lab bugs** | done | the distilled H1 technique verifies on the twin lab and the notes lab with no model, fires on neither fixed twin, and is promoted |
| **Exit: a deliberately bad model can't lower the promoted Brain's score** | done | its drafts are rejected or fail the gates, its share drops below 10%, and a challenger following it is rejected; the champion's score stays 2 |
| Real model workers, Policy Learning priors, workflow alphabet choice | open | spec "Not yet" |

## Phase 4c: Method Engine ([spec](specs/method.md))

| Item | State | Verified by |
|---|---|---|
| `vf-method`: plays from Technique Library bindings, plans by learned EV with an exploration slot, receding-horizon execution, the fixed-order baseline | done | `l3.rs` |
| `lab/genlab`: generated lab apps (deterministic per seed, planted flaws correlated with a realistic signal, fixed twins) | done | unit test; `l3.rs` |
| Per-endpoint ranking memory keyed by app | done | `l3.rs`, the rank tests |
| **Exit (L2): finds an unseen app's planted flaws with no hand-written test; 0 on its fixed twin** | done | `l3.rs` |
| **Exit (L3): plans beat a fixed-order baseline on held-out apps** | done | 10 held-out apps at half budget: 14 verified vs 5 in the same 120 requests; 8 wins, 0 losses |
| Multi-technique plans, cost and risk simulation, plan sign-off, coverage-gap input, model methodologies | open | spec "Not yet" |

## Phase 5: Policy Learning ([spec](specs/policy-learning.md))

| Item | State | Verified by |
|---|---|---|
| `vf-learn::policy`: Datalog-style DNF hypotheses over owns / same_tenant / public / admin / signed_in, a version space, active selection of the most splitting request, the simplest consistent rule in plain words, contradictions between doors | done | unit test |
| **Exit: fewer requests than the exhaustive matrix for the same recall** | done | `policy_twin.rs`: 7 requests vs 56 on the twin's invoices; the 17 contradictions are exactly the matrix's |
| **Exit: a readable learned policy** | done | v2 "A principal can read an invoice when the object is in its tenant."; v1 "… when it's signed in."; on the fixed twin the doors agree |
| Contradictions as campaign plays, Flow Graph relations as atoms, write/delete actions, Brain rule priors | open | spec "Not yet" |

## Phase 6: Workflow Model Learning ([spec](specs/workflow-learning.md))

| Item | State | Verified by |
|---|---|---|
| `vf-learn::workflow`: alphabet from captured traffic (route templates, binding parameters, other-principal variants), reads dropped only by experiment, abstract outputs, a clean slate per query | done | unit tests; `workflow_flowlab.rs` |
| L# (observation tree, basis and frontier, promotion / extension / separation, conformance testing, binary-search counterexample processing) | done | unit test on a toy checkout; independent random-walk check on both lab flows |
| Declared invariants (`requires`, `never_after`, `at_most_once`, `only_as`) checked by search on the model; shortest violation replayed twice and turned into a vf test | done | `workflow_flowlab.rs` |
| UI intent per object and state (`Offered.on`): "the UI offers this step on other objects, not on this one" | done | `vf-intent` unit test; the twin-lab gates unchanged |
| `lab/flowlab`: checkout and team invites, four planted violations, a by-design refund path, fixed twin | done | `workflow_flowlab.rs` |
| **Exit: learns the lab's checkout and invite flows** | done | 12 / 5 states on the vulnerable twin, 8 / 5 on the fixed twin; 150 random words agree with each model |
| **Exit: flags planted invariant violations only** | done | exactly the four planted violations, each a gated finding; three holding invariants and the refund path not flagged; nothing on the fixed twin |
| Alphabet from bus/HAR in the CLI, mined invariants, register automata, Brain-chosen alphabets | open | spec "Not yet" |

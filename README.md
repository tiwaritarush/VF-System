# vf

A model-building verifier for **authorized** security testing. vf learns what an app is supposed to allow, measures what it actually allows, and proves the difference. Every finding has to pass deterministic gates and ships as a re-runnable proof. Models only suggest where to look.

- Plan: [docs/PLAN.md](docs/PLAN.md) · Flowcharts: [docs/ENGINE_FLOW.md](docs/ENGINE_FLOW.md)
- Phase 0 specs: [docs/specs/](docs/specs/README.md) · Decisions: [docs/adr/](docs/adr/)
- Lab: [lab/README.md](lab/README.md)

## Status: Phase 0

| Phase 0 item | State |
|---|---|
| Four specs: scope file, EvidenceSet + gates, test DSL, PCF + ledger | Written; every example is parsed and checked in `cargo test` |
| One-command lab with twins that differ only by the fix | `./lab/lab.sh up`; 12 scenarios (3 hand-built twins, 6 field-pattern twins, 3 traps) |
| Review `ldbb` and reuse what fits | **Open**: `ldbb` isn't in this repository |

## Status: Phases 1 and 2

The verifier runs end to end: a DSL test goes through the kernel and the HTTP client, the oracles judge the responses, everything lands in the ledger, and the gates decide. **The twin-lab exit checks pass** (`./lab/lab.sh exit-gate`; CI runs it too):

| Twin | Result |
|---|---|
| Vulnerable | 12 findings, each with the expected claim type, caveats and metrics: AC:H for the unlisted event ID, delegated authority with PR:H, inferred impact for the readable secret and observed SI:L once a delivery forged with it is accepted, control bypass for ignored scopes, and the same bug as a validation issue on a plan without the feature |
| Fixed | **0 findings**, including H1, which answers 200 with an error body |
| Traps | Account transparency is a design question because the reviewed docs say members can see settings; the public project, because the object says `public: true`; the magic-link race is void by preflight, with zero requests sent; a cross-tenant user enumeration, a type the program excludes, is filed as a note and never reported |

Every run also writes an **episode** (`vf.episode/1`: context features, options, choice, propensity, outcome tied to its ledger entry, cost): what the Brain will learn from.

The **Traffic Bus core** is in: an HTTP history indexed by principal, door, resource, template and parameter; HAR import that attributes each request to a principal by matching its credential against the vault and then drops the credential; and `replay` / `strip_auth` / `mutate` through the kernel. A replay comparison is a lead, never a finding. A **recording proxy** (`vf bus proxy`) takes a browser you drive by hand, over HTTP or HTTPS: in-scope requests from test accounts go through the kernel and into history; out-of-scope requests and credentials that match no test principal are blocked. HTTPS is intercepted only for in-scope origins, with a local CA you trust in that one browser profile; vf still verifies the target's real certificate on its own connection.

Campaigns are **durable** (`vf campaign add-suite | add | run | status`): jobs live in SQLite, a finished job is never re-run, and a job interrupted by a crash is held until you `--resume` it, because its cleanup never ran.

Credentials can live in the **OS keychain** (`vf vault put | import | check | rm`, then `--vault keychain`): macOS Keychain, Windows Credential Manager, or the Linux kernel keyring. Secrets are read from stdin, never from arguments, and `check` never prints them.

**Every finding is a re-runnable proof.** With `--pcf-dir`, each finding is written as a signed Proof-Carrying Finding: a deterministic bundle with the claim, the test as a template, its sub-tests, the evidence and the exact ledger segment. `vf replay finding.pcf` checks the signature, every hash and the ledger chain, then re-runs it with **your own** principals from **your own** signed scope, matched by role, tenant relationship, credential lineage and feature state. Tested with two independent parties: the triager reproduces 12/12 twin findings on the vulnerable twin and 0/12 on the fixed twin.

**Reports lead with the weakness, not the pitch.** `vf report` turns bundles into Markdown where every finding opens with four lines: the claim, the exact principal (with where its credential came from), the strongest caveat, and the decision needed (submit, get more proof, downgrade, decide the framing). Then the CVSS 4.0 score, a VRT category (vf's own mapping, labeled so), the evidence, the steps and the replay command. Lab findings are marked not for submission, and still say what the decision would be on a real target. The exit gate writes one: `lab/.data/report-<ts>.md`.

**"Could forge" and "forged" are different claims.** The Infrastructure Kit (`vf-infra`) is vf's own listener, declared in the signed scope: HTTP callbacks, webhook receivers that verify signatures the way the victim's endpoint would, a DNS listener and a catch-all mail sink, all tied to the run by an unguessable token. A test's `impact` step exercises the consequence: on the twin, the member signs a webhook delivery with the secret it read and the owner's endpoint accepts it, after a genuine delivery from the app verified first. Only then is the impact observed and SI:L allowed; a wrong key or an unverifiable receiver leaves it inferred. Cleanup rotates the leaked secret and checks the app no longer signs with it, or the finding is held. vf never sends a target credential to its own listener.

**Sessions are kept, never improvised.** The Session Keeper logs principals in with a recipe declared in the signed scope, filling the password from the vault only as the request leaves: the kernel and the ledger see a placeholder. Each clean session logs in afresh; a session the app revokes is re-established once; a second factor is handed to a person and never answered by vf; and a principal that can't get a session pauses only its own campaign jobs. In the exit gate, B_member logs in with a password every clean session.

**Findings come classified, and nothing else is passed off as one.** A knowledge base built from the publishers' own data (OWASP Top 10, API Top 10, ASVS, WSTG and Cheat Sheets, NIST SP 800-53, CISA KEV, GitHub advisories, CVE records) tags every finding with CWE, OWASP, ASVS, WSTG and NIST, each tag labeled as an official crosswalk or vf's own mapping, and signs that into the PCF with the snapshot hash. Reports add WSTG coverage and a separate, explicitly unverified section of version-based exposure (on the twin: an old lodash and an Apache 2.4.49 that CISA lists as known exploited), never counted as findings.

**It finds bugs nobody wrote a test for.** `vf discover` replays a file of benign usage (each principal doing ordinary things with its own data) with canaries planted in its fields, then tests every principal against every door to every object (the Access Lattice), traces where each canary resurfaces (the Flow Graph), and writes a test for every place the app contradicts itself: one door allows what another denies. On the twin lab it finds four of the planted bugs this way (a cross-tenant invoice read, internal notes through the export, an event read by id, a project delete through v1), with the stricter door as app-derived intent and no lab ground truth; on the fixed twin, nothing. With `--browser` it also renders pages in headless Chromium as every principal (the browser holds no credential; every request goes through vf's proxy and kernel) and finds a fifth: another tenant's invoice in the activity page's DOM, carried by its event stream.

**Tools are sensors, not authorities.** The Tool Fabric runs a reviewed tool (`vf.tool/1`: pinned commit, license, capability class, typed arguments, limits) in a container with no network at all except a loopback relay into vf's egress proxy, where the kernel arms every request: in scope, read-only, anonymous, budgeted, ledgered. A tool that ignores its proxy settings reaches nothing, not even the host. Its output becomes leads, never findings, scored per tool and per template by what tests with oracles later concluded ([spec](docs/specs/tool-fabric.md)). Fourteen tools (httpx, katana, ffuf, feroxbuster, nuclei, x8, testssl.sh, subfinder, gau, gitleaks, trufflehog, trivy, grype, osv-scanner) are pinned in the catalog. The sandbox is proven end to end with a probe built from this repository; the catalog tools haven't been built or run here yet.

**It runs a campaign by itself.** `vf recon` maps everything in scope through the kernel: the scope's rules and wildcards, HTML, JS bundles, robots, sitemaps, OpenAPI, CSP, subdomains, and a read-only pass as each principal. `vf rank` orders the surface by expected value and learns from every outcome. The coverage ledger gives every scope item its minimum before ranking spends the rest; plays are one boundary each and wait for readiness. A deterministic Supervisor stops loops and stalls, and the run ends `complete` or `incomplete` with a reason. On the twin lab, recon finds all 127 planted assets, all 8 planted-bug assets rank in the top 10%, and a 48-hour campaign (on a virtual clock, against the real target) survives a crash and resumes without a person ([spec](docs/specs/campaign.md)).

**Intent comes from the app, not from a guess.** vf reads the app's UI as each principal. The actions, fields and objects it offers each one become an intent signal: the member's profile form has no `role` field, and only owners get a delete button. With no lab ground truth at all, the twin's intended traps come out as design questions and its real bugs as findings ([spec](docs/specs/intent.md)).

**The Brain learns only from the verifier, and works with no model.** A verified test is distilled into a Technique Library template and bound to other apps from their Asset Graph. It's promoted only after verifying on two distinct apps with zero fixed-twin fires. A deliberately bad model's drafts are rejected or fail the gates, its budget collapses, and a challenger that follows it is rejected by champion/challenger ([spec](docs/specs/brain.md)).

**It plans, and the plans are measured.** The Method Engine orders one-boundary plays by what the Brain learned, re-planning after every result. On ten generated apps it never trained on, at half budget, it found 14 verified bugs against fixed order's 5 for the same requests ([spec](docs/specs/method.md)).

**It learns the app's rules.** Policy Learning picks the requests that best split the candidate authorization rules and prints the one that fits: "A principal can read an invoice when the object is in its tenant." On the twin lab it found every cross-tenant read the full principal × object matrix shows, using 7 requests instead of 56 ([spec](docs/specs/policy-learning.md)).

**It learns the app's flows.** Workflow learning turns captured walkthroughs into an alphabet and tries each step as other users too. It learns the flow as a state machine with L# and searches the machine for paths that break declared invariants: confirm without paying, accept a revoked invite, accept someone else's invite. Each path is replayed live and decided by the same gates as everything else. On the flow lab it flags the four planted violations and nothing else ([spec](docs/specs/workflow-learning.md)).

**On a third-party app too:** [VAmPI](lab/thirdparty/vampi/README.md), a vulnerable API someone else wrote, has a `vulnerable=1/0` switch, so it's a twin pair vf didn't design. Its vulnerable instance gives exactly its three documented bugs as findings (BOLA at AC:L, admin registration at PR:N, another user's password at VC:H/VI:H); its fixed instance gives 0.

**Phase 2's exit checks hold on the twin lab:** a second party reproduces every finding with their own accounts (11/11, 0/11 on the fixed twin); an excluded type is never reported (T4); severity never exceeds evidence (impact must be exercised to count, sub-tests that didn't run only ever lower it); every report opens with claim, principal, caveat and decision.

**And on two with no fixed twin:** [crAPI](lab/thirdparty/crapi/README.md) and [Juice Shop](lab/thirdparty/juiceshop/README.md), measured against their own documented bug lists. crAPI: 4 findings of its 5 cross-principal access-control challenges (the fifth, an admin-API delete, is observed but held: vf can't put the video back). Juice Shop: 3 findings of its 8 in-class challenges out of 116, a fourth reproduced but held (it can't delete the admin it registered). No false positives, and the refutation controls (things each app gets right) are refuted. Discovery with no hand-written tests finds three of crAPI's documented bugs (another user's vehicle location, authors' emails beside their vehicle ids, unauthenticated orders) with the same severities as the hand-written tests, from record-level contradictions: the owner's own record served to someone else through a door, while another door of the app hides the object from them. On Juice Shop it surfaces View Basket as a lead, since no door of Juice Shop's own refuses it. Every result, miss and reason is in those READMEs.

Phases 1 and 2 are built except for what needs outside inputs: the `ldbb` comparison (not in this repository) and a test identity provider for SSO flows (a Keycloak-class container). See [docs/STATUS.md](docs/STATUS.md).

## Layout

```
crates/
  vf-core     spec types + validation (scope, DSL, EvidenceSet, PCF manifest)
  vf-verify   gates G1–G11, Finding (no public constructor), severity()
  vf-policy   kernel: arming, scope, classes, budgets, approvals, ArmedRequest; Ed25519 scope signing
  vf-oracle   canaries, canary/value/exact-value oracles (no status-code oracle)
  vf-ledger   append-only hash-chained JSONL ledger
  vf-http     the only HTTP client: ArmedRequest only, vault credentials, checked DNS, no redirects
  vf-exec     runs a DSL test: sessions, canaries, oracles, sub-tests, EvidenceSet, gates, ledger
  vf-cli      the `vf` binary: validate, gates, run, suite, discover, bus, campaign, vault, pcf, replay, report, kb, exposure, fabric, episodes, scope, ledger
  vf-bus      Traffic Bus: history (SQLite), HAR import with attribution, replay/strip_auth/mutate
  vf-brain    the Brain: episode log, bandits, model scorecard, Technique Library, champion/challenger, workers
  vf-campaign durable job queue: campaigns survive restarts
  vf-pcf      Proof-Carrying Findings: signed bundles, open/verify, bind, replay
  vf-report   caveat-first Markdown reports from bundles, vf-authored VRT mapping
  vf-infra    Infrastructure Kit: callback listener, webhook receivers, DNS, mail sink
  vf-session  Session Keeper: declared logins, re-login, second factors from a person
  vf-kb       knowledge base: snapshots, classification, WSTG coverage, version exposure
  vf-model    Access Lattice + Canary Flow Graph: discovery from benign usage, generated tests
  vf-browser  headless Chromium through vf's proxy, for the browser channel
  vf-fabric   Tool Fabric: manifests, typed args, no-network sandbox, scoped egress proxy, leads, scorecards
  vf-fabric-relay  the sandbox's only listener: loopback → Unix socket → vf's egress proxy
  vf-recon    Recon Engine: the Asset Graph, a kernel-governed crawler, change watch
  vf-rank     expected value per asset, learned from outcomes, Thompson exploration
  vf-coverage coverage ledger, one-boundary plays, readiness R1/R2, Tier 1, the campaign loop
  vf-supervisor deterministic watchdog: loops, stalls, neglect, target health, planning ratio
  vf-memory   verdicts across campaigns by fingerprint, negative evidence, the Target Dossier
  vf-search   local-first search; private-program details never leave the machine
  vf-intent   Intent Mining: what the app's own UI offers each principal; declared statements from docs
  vf-method   the Method Engine: plans by learned value, receding-horizon execution, fixed-order baseline
  vf-learn    Policy Learning (authorization rules by active experiments) and Workflow Learning (L# state machines, invariants)
lab/
  twinlab     twin app: --variant vulnerable | fixed; vf-tests/ is the exit-gate suite
  noteslab    a second, distinct lab app with its fixed twin (techniques must verify on two apps)
  genlab      generated lab apps from a seed, with planted flaws and fixed twins (training and held-out)
  flowlab     multi-step flows (checkout, team invites) with planted workflow-invariant violations and a fixed twin
  fabric      vf-probe (a tool built here, to prove the sandbox) and the pinned tool catalog
  lab.sh      one-command lab, prepare (signed scopes + vault), exit-gate
docs/         plan, flowcharts, specs, ADRs
```

## Try it

```bash
cargo test --workspace
```

```bash
./lab/lab.sh up --native
```

```bash
./lab/lab.sh exit-gate
```

```bash
cargo run -q -p vf-cli -- gates docs/specs/examples/evidence.bola-observed.json --scope docs/specs/examples/scope.lab.toml
```

The last command runs the gates on the example evidence for twin H1 and prints a finding with vector `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`. Run it on `evidence.magic-link-race.json` and the same gates void the claim by precondition dominance.

## Rules that don't bend

- Test only targets you're authorized to test, under a signed scope. A `lab` scope can name only local hosts.
- Any write needs a per-action human approval. vf never submits anything itself.
- Safety lives in the kernel, outside anything that learns.

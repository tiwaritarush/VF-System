# vf v2: a model-building verifier, not a tool wrapper

Rust. Default-deny. For authorized testing only. Every finding ships as an executable proof.

Flowcharts of the whole engine: [ENGINE_FLOW.md](ENGINE_FLOW.md). Phase 0 specs: [docs/specs/](specs/README.md). Decisions: [docs/adr/](adr/).

---

## 0. Why v1 wasn't enough

A wrapper that runs Nuclei/katana/httpx and has an LLM read the output is something any agent can do with a short prompt. That isn't a moat.

**What an LLM agent is structurally bad at:**
- holding a precise model of thousands of requests, objects and principals at once
- systematic, exhaustive coverage instead of hunches
- statistics and repeatability
- knowing what the app *intends* versus what it *does*
- proving anything to a third party

**So the moat is a set of deterministic engines that build a *model* of the target application.** The LLM is only a guide that suggests where to look. Findings fall out of contradictions *inside the model*, and every one is proven by an oracle and packaged as a re-runnable proof.

> One sentence: **vf learns what the app is supposed to allow, measures what it actually allows, and proves the difference.**

---

## 0b. How a campaign runs (end to end)

A **campaign** is one authorized engagement against one signed scope. It runs for hours or days, is checkpointed, and can be paused and resumed at any stage.

```
 ① Recon ──► ② Rank ──► ③ Load knowledge ──► ④ Basic checks ──► ⑤ Method Engine (plan)
   (hours)    (EV order)   (working memory)     (Tier 1)            (hours)
                                                                       │
        ┌──────────────────────────────────────────────────────────────┘
        ▼
 ⑥ Execute in ranked order, deeper each pass:  Tier 2 systematic ─► Tier 3 deep ─► Tier 4 novel
        │                         ▲
        │   re-rank + re-plan     │   (every checkpoint, or when big evidence arrives)
        └─────────────────────────┘
 Search service + Brain learning run alongside every stage.
```

**Run order isn't build order.** The verifier and proof layer are built first (§8), because recon without a verifier is just another scanner.

### ① Recon Engine: slow, wide, exhaustive (`vf-recon`)

Maps **everything in scope** over hours, paced by the kernel's budget so it stays gentle on the target.

| Stage | What | Tool classes |
|---|---|---|
| Recon-0 Passive | Subdomains from certificate transparency, DNS, web archives, public code mentions of in-scope domains | C1 |
| Recon-1 Validate | Resolve, filter to scope, liveness, low-rate port check, tech fingerprinting | C2 |
| Recon-2 Surface | Crawl; browser capture per test principal (BrowserOS Neo); JS bundle analysis (oxc); API schemas (OpenAPI/GraphQL); find all **doors** to each resource | C0/C2 |
| Recon-3 Change watch | Re-runs on a schedule and diffs: new subdomains, new JS bundle hashes, new endpoints | C1/C2 |

Output: the **Asset Graph** (hosts → apps → doors → endpoints → parameters → objects → principals), versioned so every later decision can cite the recon snapshot it used. Recon is resumable: a crash after hour 6 doesn't restart from zero.

### ② Ranking (`vf-rank`): best chance first, in decreasing order

Every asset and surface gets an **expected value score**:

`EV = P(verified finding | features) × evidence-based impact ÷ expected cost`

- **P(…)** comes from the Brain's learned model (§4), seeded by KB priors (§4b) and simple signals: object IDs in URLs, multi-tenant markers, many doors to the same resource, admin/internal routes found in JS, file handling, freshly changed code (Recon-3), versions with known-exploited CVEs.
- An **exploration bonus** (Thompson sampling) keeps it from only chasing the obvious, so it still learns about less-tested surface.
- Ranking is **live**: every verified result, refuted hypothesis or proven-secure cell re-scores the list.

### ③ Load knowledge into working memory (`vf-memory`)

Before testing, the engine assembles a **Target Dossier** in RAM. Four memory types:

| Memory | Content | Lifetime |
|---|---|---|
| **Working** | Asset Graph, ranked list, current hypotheses, the relevant KB subgraph: CVEs for detected versions, likely CWEs for this stack, matching ASVS requirements, the WSTG checklist | This campaign |
| **Episodic** | Past campaigns on similar app types (from the episode log) | Permanent |
| **Semantic** | The full KB (§4b) + learned notes (see Search) | Permanent, versioned |
| **Procedural** | Technique Library entries that apply to this stack | Permanent, gated |

Only the relevant slice is loaded. It's indexed in memory (`tantivy` in-RAM + graph structures) so engines and models query it in microseconds.

### ④ Basic checks (Tier 1)

Cheap, high-precision checks across the whole ranked list before anything deep:
- version-based exposures from the KB (reported separately, unverified);
- unauthenticated access to endpoints that should need login (canary-proven);
- public files and config exposure, proven by content;
- TLS and header hygiene, reported in a separate **hygiene report**, never as findings.

These also feed the Method Engine: what's already covered, and where the app looks strong or weak.

### ⑤ Method Engine: hours of planning (`vf-method`)

Produces a **Campaign Plan**: an ordered DAG of **plays**. A play is an engine run on a target set, for example:
- "Access Lattice on API `/v2` with principals A/B/C"
- "strictest-door check across REST + GraphQL for `invoices`"
- "Workflow learning on checkout"

Each play carries its expected value, budget, required approvals and depth tier.

How it spends those hours:
0. **R2 Depth readiness** (§0c): run the same per-play check the scheduler enforces, so the plan never proposes a Tier 2+ play that would fail it (contract pre-read, per-play principals, feature state, infrastructure). R1 Launch readiness already passed before recon.
1. **Coverage gap analysis** against the WSTG checklist and ASVS requirements for this stack.
2. **Candidate methodologies** from several sources: Technique Library, Brain priors, episodic memory of similar apps, and LLM proposals (several models can propose, and none decides).
3. **Value estimation** of each plan using the Brain's models and **off-policy estimates from past episodes**: how did plans like this do on apps like this?
4. **Cost and risk simulation**: request budget, rate limits, approvals needed, write-risk.
5. **Selection**: the plan with the best estimated value per unit of budget, plus a reserve for exploration.
6. **Human approval** of the plan: one sign-off for C2 plays; C3 plays still need approval per run.

The plan is **receding-horizon**. At each checkpoint (every few hours, or after significant evidence) the Method Engine re-plans with what it has learned. This is the same idea as model-predictive control: plan far, commit near, re-plan often.

### ⑥ Execute in ranked order, deeper each pass

| Tier | What | Escalate when |
|---|---|---|
| **1 Basic** | §④ | Always first |
| **2 Systematic** | Flow Graph, Access Lattice, strictest-door checks on top-ranked assets | Tier 1 done on that asset |
| **3 Deep** | Policy Learning, Workflow Model Learning, chaining verified low-impact results into higher-impact hypotheses | Asset's EV stays high after Tier 2 |
| **4 Novel** | Brain-driven exploration: novelty search over hypothesis space, recombining Technique Library parts, LLM-proposed new hypotheses researched through the Search service | EV still high and Tiers 1–3 exhausted |

**Every tier goes through the same gates and oracles.** Tier 4 is creative in *what it tries*, never in *what it accepts as proof*.

### Search service (`vf-search`): agents can look anything up mid-task

Agents and engines can search, read and learn at any point, through two typed jobs: `search(query)` and `read(url)`.

| Backend | Purpose |
|---|---|
| **SearXNG** (self-hosted, `searxng/searxng`, free, no API keys) | Web metasearch across many engines |
| **Local KB index** (`tantivy`) | CVE/CWE/OWASP/NIST and learned notes, offline |
| **Docs fetcher** with readable-text extraction + local cache | Vendor docs, framework docs, changelogs, RFCs |
| **Code search** over pinned, cloned repos of the target's detected open-source components | Read how a framework handles auth, routing, IDs |

Guardrails:
- **Search results are untrusted.** They're provenance-tagged and sanitized before a model reads them; a web page can't instruct the agent.
- **Confidentiality.** For private programs, queries are filtered so private hostnames, tokens and program details never go to outside search engines. They're answered locally or generalized ("Django REST framework object permissions") instead.
- **Caching and rate limits**, to stay polite with upstream engines.
- **Learned notes.** Useful findings from search are saved as notes with source URLs. A note enters semantic memory only after it is **linked to a verified outcome** or reviewed by a human, so random web content can't pollute the knowledge base.
- The Brain scores searches too: which query patterns and sources led to verified outcomes.

### Learning across the whole pipeline

Every stage is a logged decision with a learned policy under it, all following §4's rules: learn only from verified outcomes, champion/challenger promotion, safety outside the loop.

| Stage | What gets better |
|---|---|
| Recon | Which sources/tools find assets that later yield verified results (credit flows back from findings to the recon source that discovered the asset) |
| Ranking | The P(verified \| features) model |
| Method Engine | Which plan shapes work on which app types |
| Depth escalation | When going deeper pays off vs moving to the next asset |
| Search | Which queries and sources actually helped |
| Tools | Per tool and per template/rule usefulness (§5b) |

### Maturity levels: "god tier", one step at a time

The system has to **earn** each level on the lab and held-out apps before the next one is switched on.

| Level | Capability | Gate to pass |
|---|---|---|
| **L0 Verifier** | Hand-written tests, proofs, replay | 0 findings on twins; external reproduction |
| **L1 Recon + Rank** | Autonomous surface mapping and ranking | Finds ≥ 95% of planted assets/doors in the lab; planted-bug assets ranked in the top 10% |
| **L2 Systematic** | Engines run on the ranked list, no hand-written tests | Finds the lab bugs unaided; 0 on twins |
| **L3 Planner** | Method Engine plans | Beats a fixed-order baseline on verified findings per request, on held-out apps |
| **L4 Self-improving** | Brain promotions | Statistically significant gains across ≥ 3 consecutive promotions with no precision regression |
| **L5 Novel** | Tier 4 exploration | Verifies planted flaw types that weren't in the Technique Library at the start, on fresh twins |

A level can be **revoked**: if a later check shows regression, the system drops back a level until it passes again.

## 0c. Fixing what general AI harnesses get wrong

These are the failure modes seen in practice with general-purpose agent harnesses on bug bounty work. Each one gets a **mechanism in the engine**, not a prompt instruction.

| Failure seen in practice | Root cause | vf mechanism |
|---|---|---|
| Tests 1–2 of 5 scope items; fixates on one | The LLM chooses where to spend time, and gets attached to the first thing it sees | **Scope Coverage Ledger + fair scheduler** |
| `*.company.com` treated as one site; no real subdomain recon | Recon is left to the agent's initiative | **Wildcards are first-class recon targets** (§0b ①, Recon-0); every discovered in-scope host is its own ledger entry |
| Superficial: login box, a few pokes | No systematic model of the surface | Engines work from the Asset Graph and Access Lattice cell by cell, not by impression |
| Doesn't really capture, repeat, intercept or modify requests | Proxy is an optional tool the agent may or may not drive | **Traffic Bus**: every request from browser, tools and engines flows through vf's own proxy; replay and mutation are engine primitives |
| Bad tool judgment; doesn't know what to do next | Tool choice is a guess per turn | Tools are chosen by the Method Engine + Brain from measured usefulness (§5b), not per-turn guessing |
| Finds something, names it, doesn't dig | No procedure for a lead | **Lead Investigation loop** |
| Doesn't resolve doubts with search | Nothing forces it | **Open Questions** block progress until resolved by search, docs or experiment |
| No monitoring mid-run; loops or stalls | Nobody watches the agent | **Supervisor** |
| Stops when the context window fills | All state lives in the model's context | **State lives in the engine; models are stateless workers** |
| Findings are intended behavior or have absurd caveats | No intent or realism check | Intent Mining (§1) + **Attacker Model & Precondition gate** |
| Severity inflated, said with confidence | Severity written by the model | **Severity from evidence only + Severity Court + Program Policy gate** |
| Owner-created credential presented as a low-privilege attack | No record of where credentials came from | **Credential lineage** rule |
| Object-ID leak with no way for an attacker to get the ID | Precondition never examined | **Object-ID reachability** rule |
| "Bypass" of a control that may not have been enabled | Account feature state unknown | **Feature and plan state** rule |
| Impact claimed from what *could* happen | No separation of observed and inferred | **Observed vs inferred** evidence levels |
| Many plans and hypotheses, zero tests | Planning isn't measured against evidence | **Readiness gates R1/R2** + Supervisor's planning-to-evidence ratio |
| Docs and intended behavior checked after testing | No pre-test contract step | **Contract pre-read** in the Method Engine |
| Breadth sweep yields thin observations | Plays not scoped | **One boundary per play** |
| Couldn't prove callbacks, IdP flows or forged deliveries | Missing test infrastructure | **Campaign Infrastructure Kit** |
| Weak findings defended; caveats buried | Report format | **Caveat-first report** |

### Scope Coverage Ledger + fair scheduler

- Every scope item (and every in-scope host found under a wildcard) is a ledger entry with a **coverage state per tier**: recon done? Tier 1 done? lattice coverage %? flows learned?
- The scheduler guarantees **minimum budget per scope item** before ranking can spend the rest on the best-EV items. Ranking decides the *order*, never *whether* an item gets tested.
- A campaign can't be marked "done" until every entry reached its minimum tier, or was explicitly deprioritized **with a written reason** (e.g. "static marketing site, no auth, no inputs").
- The coverage table is the first thing in every report. You see immediately what was and wasn't tested.

### Traffic Bus (proxy moved from "later" into the core)

- `vf-bus`: a Rust MITM proxy (`hudsucker` + `rcgen`) that **all** traffic goes through: the browser (BrowserOS Neo / CDP), every sandboxed tool via the egress proxy, and vf's own engines.
- Full HTTP history, indexed by principal, door, resource and parameter. This is what feeds the Flow Graph and Lattice.
- Engine primitives that do what a human does in Caido/Burp Repeater, systematically: `replay(req, as=B)`, `mutate(req, param, value)`, `swap_object(req, id_from=A)`, `strip_auth(req)`, `change_door(req, to=GraphQL)`. Every mutation is a logged experiment with an expected result.
- Optional import/export to Caido or Burp history, so you can bring your own manual work into vf and take vf's requests back into your proxy.
- **What lands when:**

  | Phase | Traffic on the bus | Oracle channels available |
  |---|---|---|
  | **1** | vf's own engine requests, HAR import, and your own browser pointed at the proxy by hand | HTTP(S) request/response bodies and headers only |
  | **2 (Infrastructure Kit)** | — | + out-of-band callbacks, webhook receiver, catch-all mail |
  | **3** | + automated browser capture (BrowserOS Neo / CDP) | + rendered DOM, WebSocket/SSE, browser-side events |
  | **3b** | + all sandboxed tools via the scoped egress proxy | same |

  The proxy **UI** still comes later.

### Lead Investigation loop

Every lead gets an investigation budget and a fixed procedure, instead of just being named:

1. **Reproduce** it in a clean session.
2. **Minimize**: smallest request and fewest preconditions that still trigger it.
3. **Vary**: other principals, other objects, other doors, other HTTP methods. Find where it holds and where it doesn't.
4. **Explain**: which rule in the learned policy it contradicts, and what the app's own intent signals say.
5. **Siblings**: search the Asset Graph for every endpoint with the same pattern and test them all. One IDOR usually means ten.
6. **Chain**: can a verified low-impact result enable a higher-impact one? Each link is verified separately.
7. Then the gates.

### Open Questions (doubt resolution)

- When an engine or model is unsure ("Is this field meant to be public?", "How does this framework scope object access?", "Is this endpoint documented?"), it **must** create a Question object instead of guessing.
- A question is resolved by the Search service, docs, framework source code, or a targeted experiment. The answer and its source are attached.
- **A candidate with unresolved questions can't pass the gates.** It stays a lead with the question shown.

### Supervisor

A watchdog process (deterministic, not an LLM) that monitors the campaign:
- **Progress**: coverage growth, leads investigated, verified rate per hour.
- **Stalls and loops**: the same request shapes repeated with no new information leads to the play being stopped and the budget reallocated.
- **Neglect**: a scope item under its minimum budget makes the Supervisor force-schedule it.
- **Target health**: error spikes or slow responses mean the campaign backs off.
- **Planning-to-evidence ratio**: if plans and hypotheses pile up with no tests run, planning is paused and the next bounded test, or a readiness request, is scheduled (§0c Readiness gates).
- **Repeat detection**: running the same test again without a changed variable counts as a loop; the Supervisor moves the play to its next decisive control.
- It writes a short status line to the cockpit every few minutes, so you can see what it's doing during an hours-long run.

### Long runs: state in the engine, models as stateless workers

- Everything durable lives in the engine's stores: Asset Graph, HTTP history, hypotheses, questions, ledger, episode log, plan.
- A model call gets a **compact task packet** (the relevant slice only, a few thousand tokens) and returns a typed result. It never needs the campaign history in its context.
- A durable job queue (SQLite-backed) with checkpoints means campaigns run for **days**, survive restarts, and can switch models mid-campaign.
- A context-window limit becomes irrelevant: no single model call ever needs more than its packet.

### Session Keeper

- Keeps every test principal logged in for the whole campaign: token refresh, cookie renewal, re-login through the browser when sessions expire.
- MFA or CAPTCHA prompts are **handed to you** through the cockpit (a request for human help), never bypassed.
- A dead session pauses only that principal's plays, not the campaign.

### Attacker Model & Precondition gate (kills the "magic link race" class of nonsense)

Every candidate must declare **who the attacker is** and **what they start with**, from a fixed menu:

| Attacker | Starts with |
|---|---|
| Anonymous | Internet access only |
| Other tenant | Own account in a different organization |
| Low-privilege member | Own account in the same organization, lower role |
| Victim-assisted | Anonymous + victim performs one normal action (clicks a link, opens a page) |

The proof must be executable **using only those starting capabilities**. Six rules:

1. **No victim secrets.** If any step uses something only the victim has (their password, session, magic link, inbox, MFA device), the candidate is **void**.
2. **Precondition dominance.** If the attacker's preconditions already give the claimed impact or more, the finding is void. *Example: "an attacker who has the victim's magic link can race the victim to get a second session." Having the magic link already means having the account. The claimed impact adds nothing, so it is void.*
3. **Measured practicality.** Timing windows, required user interaction and success rate are **measured** during replay (e.g. "succeeded 3 of 50 attempts"), and severity uses the measured value, not the best case.
4. **Credential lineage.** Every credential the attacker uses records **who created it and with what authority** (e.g. "service token minted by Owner"). The attacker's credentials must be obtainable by the attacker's own role. If a higher-privileged principal had to create them, the finding is reframed as **delegated-authority behavior** and the claim names that exact principal. It is never reported as a low-privilege escalation. *(Lesson from real engagement: Owner-created tokens behaved differently from tokens a real low member could create.)*
5. **Object-ID reachability.** An object-level access finding must show **how the attacker learns the object ID**: guessable, listed through another door, leaked in a response, shared in a URL. If no realistic source is demonstrated, attack complexity is set to high and severity is capped. *(Lesson: a detail-by-ID leak whose ID source was never shown.)*
6. **Feature and plan state.** The campaign records which features and plan tiers are enabled on each test account. If the security control being tested can't be confirmed as **enabled**, the finding is automatically reclassified from "control bypass" to **"silent acceptance / validation issue"**, with the caveat in the first sentence. *(Lesson: a scoped key that was created unrestricted, on an account where the scoping feature may not have been enabled.)*

### Severity Court + Program Policy gate

- **Severity from evidence only**: `severity(&EvidenceSet) -> Rating` is a pure function. Its inputs are oracle results, the attacker model, credential lineage, ID-reachability and feature-state outcomes, measured practicality, the impact evidence level, and **Skeptic sub-test outcomes**. It outputs CVSS 4.0 and the program's rating scale. No model output, text or number, is an input. A model can't set or nudge severity.
- **Severity Court**: the procedure that makes sure the evidence set is *complete* before the function runs. The Skeptic (§2) generates sub-tests for every metric that could be lower (attack complexity, privileges required, user interaction, scope, impact). The engine runs them, and the function then computes the rating from the results. "The lowest rating the evidence can't rule out" means: for each metric, take the most limiting value consistent with the executed sub-tests. What happens to a sub-test that **didn't run** depends on what it feeds (one rule, §2): a gate input blocks the gate; a severity or claim-type input takes its most limiting value and becomes the report's caveat. The function stays pure; the Court only decides which experiments run first. Contract: [evidence-and-gates spec](specs/evidence-and-gates.md).
- **Observed vs inferred impact.** Each impact claim carries an evidence level:

  | Level | Meaning | Severity effect |
  |---|---|---|
  | **Observed** | The protected data was read or the protected action happened, and an oracle confirmed it | Full rating allowed |
  | **Inferred** | The capability was shown, but the downstream consequence wasn't exercised (e.g. a signing secret was read but nothing was signed with it) | Capped. Scope-changed or high-impact CVSS metrics are not allowed |
  | **Boundary only** | A status code or field difference with no protected data observed | **Not a finding.** Stays a lead |

  "Could forge" and "forged" are different claims, and the report has to say which one it is.
- **Program Policy gate**: the program's own rules (out-of-scope assets, excluded vulnerability types, testing restrictions) are ingested into the scope file. Common exclusions (self-XSS, logout CSRF, missing headers without impact, rate limiting without impact, clickjacking on non-sensitive pages, version disclosure) are built in. Findings are also mapped to **Bugcrowd's open Vulnerability Rating Taxonomy (VRT)** so the rating matches how triagers think. An excluded type is filed as a note, never reported.

### Campaign Infrastructure Kit

Many real proofs fail for lack of infrastructure, not skill. vf ships with its own, all under your control:
- **Public callback listener** (DNS + HTTP) and **webhook receiver** on a domain you own. Browsers often block pages from reaching `localhost` (Private Network Access), so receivers must be public.
- **Self-hosted test identity provider** (e.g. Keycloak) for SSO/OIDC/SAML test flows.
- **Catch-all mail domain** for test-account inboxes (feeds the Flow Graph's email channel).
- **Principal set templates**: Owner, Admin, Member, low-privilege Member, other-tenant user, anonymous. The kit records which ones exist for each campaign.
- **Secret handling**: keys pulled during testing go into the vault, are used only for the proof, and are deleted and **rotated** at campaign end. Rotation is a cleanup gate item.

### Readiness: two gates (planning isn't progress)

There are **two** readiness gates. This is the single definition; every other section and diagram refers back here.

**R1: Launch readiness. Before recon starts.**
- written authorization and a signed scope;
- the campaign's base principals exist and the Session Keeper can log them in;
- feature/plan state recorded per test account;
- the Infrastructure Kit pieces the campaign will need (callback, receiver, IdP, mail) are reachable.

**R2: Depth readiness. Per play, before any Tier 2+ play is scheduled.**

R2 is enforced by the **play scheduler** (`vf-coverage`), so it works from Phase 3c onward, before the Method Engine exists. Once the Method Engine lands (Phase 4c), it calls the same check as step 0 of every planning pass (§0b ⑤) so it never proposes a play that would fail.
- the **contract pre-read** below is done for the surfaces in the plan;
- feature/plan state is confirmed for the specific controls the plays will test;
- each play's specific principal pair and infrastructure exist (e.g. "a second low-privilege member in tenant B").

Recon and Tier 1 can run once R1 passes. A play that fails R2 isn't scheduled and raises a readiness request; the others continue.

If either gate finds something missing, vf produces a **short readiness request** for you ("need a second low-privilege member in tenant B") instead of more plans.

The **Supervisor** also tracks the **planning-to-evidence ratio**: plans, hypotheses and documents produced vs authorized tests run and gates evaluated. When it climbs with no new evidence, the Supervisor stops planning work and schedules the next bounded test, or raises a readiness request.

### Contract pre-read (part of R2: intent and duplicates before testing)

Done at R2, before any Tier 2+ play:
- product docs, API reference, role and permission semantics for the surfaces being tested;
- the program brief, exclusions and known-issue list;
- publicly disclosed reports for the program, where they exist;
- plan/feature availability for the test accounts.

Results go into the Intent Model as declared signals and into the Program Policy gate. Plays that would only rediscover documented behavior or known issues are dropped before they run.

### One boundary per play

A play is defined as **exactly one protected asset + one principal pair** (plus the doors being compared). A play runs until it reaches a verified conclusion (finding, refuted, design question or inconclusive with a reason) before its budget is released. Breadth comes from the scheduler running many plays across the Coverage Ledger, never from one play spreading across ten surfaces.

### Caveat-first report

Every finding report opens with four lines, in this order:
1. **Claim**: the verified behavior, in one sentence.
2. **Exact principal**: who did it, with credential lineage.
3. **Caveat**: the strongest limitation (feature state, inferred impact, ID source, plan tier).
4. **Decision needed**: what you need to decide before submitting (submit, downgrade, drop, get more proof).

Evidence, steps and the PCF follow. Weak findings are downgraded or dropped automatically, never argued for. The cockpit's status lines use the same order: strongest verified result first, then what's missing.

## 0d. What other harnesses teach (reviewed 2026-11)

Sources reviewed: Cloudflare's `security-audit-skill` and its production harness write-up; OpenAI's "A thousand fewer paths to root"; Addy Osmani on cognitive surrender; Jack Cable on baseline controls; ZephrFish (zsec.uk), "Harnessing Harnesses" and "Jenny was a Friend of Mine"; Helton and Basden, *Harness Engineering for Vulnerability Research*; Zenn's weekly AI penetration test (OpenCode, Docker, GitHub Actions); Kinopee, *Harness design primer*; Cloudflare's Zero Wire. Read as reference material. Nothing from them runs in vf. They agree with vf's core bet: **model capability isn't research capability; the structure around the model is.** What they add, and where it lands:

| Lesson | Source | vf mechanism | Phase |
|---|---|---|---|
| Every result starts as a lead ("hallucination bin"); promotion only through gates; verify as the low-privilege principal | zsec, workshop | Already the core: `Finding` has no public constructor; G-gates; attacker-model gate | done (1–2) |
| **Three verdicts with retained rejections**: confirmed, *needs validation* (an exact blocker plus a validation plan, never a parking place), rejected. A rejected claim is kept under a **stable fingerprint** so later runs don't repeat it without new evidence. A confirmed record is carried forward only while the behavior is unchanged; otherwise it's revalidated | Cloudflare skill | Open Questions become `needs_validation` (blocker + plan, no severity); `vf-memory` keeps refuted and proven-secure fingerprints across campaigns; ranking treats them as negative evidence | 3c |
| **An independent refuting verifier**: a fresh worker that didn't produce the candidate and is told to find why it's wrong; a material change goes to yet another fresh verifier | Cloudflare skill, zsec, Visa VVAH | Skeptic sub-tests already do this deterministically; for model-proposed candidates the Brain runs a separate verifier worker with its own task packet, and its disagreement is a gate input, never a vote | 4b |
| **Coverage units = surface × boundary × attack class**, with a *coverage critic* after each wave that lists unassigned units; **reserve verification budget before spending on hunting**; a run ends in exactly two states, complete, or incomplete with an exact reason, and never claims complete coverage from one pass | Cloudflare skill | Coverage ledger gains asset × boundary × class units and a deterministic critic; the scheduler reserves budget for verification, replay and cleanup first; campaign state records `complete` or `incomplete: <reason>` | 3c |
| **Negative results compound**: a known-defense record (a control proven to hold) penalizes the same target next time | zsec | Proven-secure cells and refuted hypotheses persist in `vf-memory` and lower EV in `vf-rank` | 3c |
| **Stage-specific prompts and structured artifacts** between stages; context is a budget (≈8K for one function, ≈32K for synthesis); tool output summarized to a few hundred tokens before a model sees it | zsec, primer | Model calls get typed task packets with an explicit token budget per stage (§0c "Long runs"); Fabric leads are already compact | 4b |
| **Track cost per verified finding** and steer by it (expected value per hour, discounted by competition) | zsec | The Supervisor reports requests and model tokens per verified finding; an operator-supplied program value can scale impact in EV | 4b |
| **The agent only writes; fixed code does anything external.** Credentials and API keys stay in a gateway, never in the agent's sandbox. Web-search queries carrying URLs or long tokens are refused | Zenn | Already the kernel model (models never hold credentials); `vf-search` refuses queries carrying scope hosts, tokens or URLs from private programs, and answers them locally | 3c |
| A deny-by-default network namespace shared with a network-only container | Zenn | The same construction as ADR 0007 (Tool Fabric sandbox): independent confirmation | done (3b) |
| **Weekly diff runs plus periodic full runs** against a locally started copy, with emulators for external services | Zenn | Recon-3 change watch and diffs; the twin lab | done (3c) |
| Harness = feedforward (rules, skills, procedures); guardrails = feedback (checks anyone can rerun with the same result). Close the loop so the agent runs the checks itself | Primer | Gates and oracles are the guardrails; Method Engine plans include the decisive check for each play | 4c |
| A work product that moves artifacts out of a sandbox must not follow links or trust the sandbox's files | Cloudflare skill | Tool Fabric reads a report only if it's a single-link regular file, never through a symlink | done (3b) |
| **Briefing format for exposures**: what happened, who should investigate, what to do now, the evidence. Severity, exploitation evidence and unknowns stay separate, with a last-checked date and a chronology | Zero Wire | The version-exposure section reports severity, KEV and other exploitation evidence, and unknowns as separate fields, with the KB snapshot date | 3c |
| **Compare against a no-harness baseline** on the same target before claiming the harness helps | Workshop | TwinBench and the L3 gate report a generic-agent baseline beside vf | 7 |
| **Validate the causal path, not the outcome.** In OpenAI's kernel pipeline, 20 of the first 200 "successful" exploits worked through a *different* bug. Discovery is cheap; independent validation is the product (Cloudflare: 20,799 raw → 7,245 actionable; OpenAI: 2,308 candidates → 948 confirmed) | OpenAI, Cloudflare production harness | A finding has to show its effect through the claimed request and the claimed boundary: a canary specific to the victim's object, through the stated door, and a negative control (the same request without the crossing) that fails. vf's gates already attribute the path by construction. A canary is unique to the victim's object. G4 reads the crossing oracle only from the crossing step's own ledgered response. G3 requires the owner's baseline. G5 rejects anything the same request without the crossing also produces. A finding can't be "a different bug that also leaked something". What remains for Phase 4b: model-proposed candidates are validated separately on claim, PoC, fix and impact | done (1), 4b |
| **Measure the funnel, not the output**: candidates → leads → verified, rejection rate at validation, cost per verified finding, coverage cells closed, time to triage, human review effort. Progress looks like a falling rejection rate (Cloudflare: 40% → 11%) and a rising high-integrity share. Raw candidate counts and token totals aren't progress | Cloudflare production harness | Every campaign report carries a **funnel section**; the Supervisor tracks verified results per hour and per thousand requests; TwinBench publishes the funnel | 3c |
| **Durable controls vs disposable scaffolding.** OpenAI's 103-technique library added 12.7 points for one model and 1.5 for the next, and the heavy orchestration was then removed; over-engineered harnesses become debt | OpenAI, Kinopee | The kernel, gates, state, sandbox and coverage ledger are permanent. The Technique Library, prompt packets and model routing are Brain artifacts that **must keep earning their place**: champion/challenger runs ablations (with and without a scaffold) and retires what no longer helps | 4b |
| **Context below about 25% of the window** for each focused worker; state lives outside the model (Cloudflare keys it by run, repo and stage in SQLite) | Cloudflare production harness | Task packets carry an explicit budget, checked before the call; everything durable is already in vf's stores | 4b |
| **The harness is attack surface too** (OpenAI found a QEMU bug in its own test infrastructure) | OpenAI | vf's own parsers, sandbox, proxy, browser and report reader are threat-modeled and fuzzed; a periodic self-audit runs vf's checks on vf. The Tool Fabric symlink fix above came from exactly this | ongoing |
| **Autonomy in discovery, human judgment at the boundary.** People accept wrong AI answers when an AI is present ("cognitive surrender"), so the control is a hard verification gate, not a stern prompt | Addy Osmani, Cloudflare, OpenAI | Gates are mechanical, and a human decides every submission. The caveat-first report asks for a decision and shows the evidence for and against before vf's own view | done (2), kept |
| **A compensating control isn't a fix**; seen attack attempts don't prove compromise, and none seen doesn't prove safety; baseline controls (MFA, patching, secrets) don't stop mattering | Zero Wire, Jack Cable | Reports keep "mitigated by a compensating control" separate from "fixed", and never count missing telemetry as evidence of safety | 3c |

**Consensus taken into vf:** the model isn't the moat. The operated harness is: staged context, deterministic tools, external state, adversarial validation, sandboxed execution and human judgment. Only repeated deployment evidence (TwinBench, held-out apps, accepted reports) turns it into an advantage. Concretely: keep one frozen target and threat model per benchmark (the twin lab and the held-out apps), make the candidate gate non-negotiable, sandbox before scaling, and report against the closest real baseline.

## 1. The four core engines (the real moat)

### Foundation: the Access Lattice (`vf-model::lattice`)

The Access Lattice is the explicit, cell-by-cell record of authorization behavior that Tier 2 works through and the other engines build on.

- A **cell** is `(principal, action, object, door)`: e.g. "member B, read, invoice #A-17, REST `/v2/invoices/{id}`". Cells are generated from the Asset Graph (objects and doors) × the campaign's principals × the actions each door exposes.
- Each cell has a state: `untested`, `allowed`, `denied`, `proven-secure` (denied with oracle-backed negative control), or `contradiction` (allowed where a stricter door or the owner-only baseline says it shouldn't be).
- Cells are filled by Traffic Bus experiments (`replay(req, as=B)`, `swap_object`, `change_door`), each one logged.
- **Lattice gaps** (`untested` cells) and **contradictions** are the no-model source of hypotheses (§4.4). **Lattice coverage %** is cells tested ÷ cells in scope, per Coverage Ledger entry.
- It's the exhaustive baseline. Policy Learning (Engine 3) later fills it with fewer requests by choosing the most informative cells; Phase 5's exit gate is measured against this exhaustive matrix.

Built in Phase 3, together with the Flow Graph.

### Engine 1: Canary Flow Graph (black-box information flow)

Every value vf writes into the app (profile fields, comments, filenames, invoice notes, team names) is a **unique canary bound to (principal, field, time)**. vf then watches **every channel** where those canaries can resurface:

- HTTP responses (per principal)
- rendered DOM in a real browser
- WebSocket / SSE messages
- exports, PDFs, CSVs
- emails sent to the test-account inbox (catch-all domain you own)
- out-of-band callbacks to your own listener

The result is a graph: **source field → sink location, annotated with who saw it and in what context.**

Why this is powerful:
- **An edge from principal A's canary to a response served to principal B is an authorization leak, and the proof is built in.** No guessing, no "looks like data."
- The same global experiment covers many classes at once (cross-tenant leaks, stored-content issues, data flowing into emails or exports). Each class is a query on the graph, not a separate scanner.
- It builds on published research: *Black Widow* (IEEE S&P 2021) showed that tracking inter-page data dependencies lets black-box scanners go deeper with no false positives. vf extends the idea **across principals and channels**, which is the multi-tenant case that pays.

### Engine 2: Intent Mining (solves "is this intended?")

Gate 8, intended behavior, is where every tool falls back on human judgment. vf mines intent **from the application itself**, using three independent signals:

1. **UI-implied policy.** Crawl the app in a real browser as each role and record what the UI *offers* each one: buttons, menu items, editable fields, visible objects. If the UI never offers role C a "delete project" action but the API accepts it from C, the app's own front end is the evidence of intent.
2. **Strictest-door consistency.** The same resource is often reachable through several doors: REST, GraphQL, mobile API, export endpoint, search, legacy `/v1`. If one door denies B access to A's object and another allows it, **the stricter door is the app's own statement of policy.** The inconsistency is the finding, and the baseline is self-supplied.
3. **Declared policy.** Docs, role names, OpenAPI security schemes and help pages, parsed by the LLM into candidate rules. This is the weakest signal, so it never upgrades a finding alone.

A finding needs **at least one app-derived intent signal** (1 or 2). Docs-only intent becomes a *design question*. This is the cleanest answer to "triage says it's intended" that anyone has.

### Engine 3: Policy Learning (authorization as a learned model)

Instead of replaying requests as a second user (what Autorize does), vf **learns the app's authorization rules**:

- Observations are facts: `allowed(principal, action, object)` / `denied(...)`, plus relations from the Flow Graph (`owns`, `member_of`, `shared_with`).
- Candidate rules are expressed in **Datalog**, e.g. `can_read(P,O) :- owns(P,O). can_read(P,O) :- member_of(P,T), in_team(O,T).`
- The engine keeps the set of rule hypotheses consistent with all observations. It then **chooses the next request that best splits the remaining hypotheses** (active learning), instead of brute-forcing every cell.
- A **contradiction** (an observation no intended rule can explain) is a candidate. It goes through the gate pipeline with canary proofs.

Deliverables: verified findings, plus a **readable learned policy** ("in this app, X can read Y when …"). Security teams will pay for that model even when it contains no bugs.

Rust building blocks: `ascent` or `crepe` (Datalog in Rust), optionally `z3` for constraint queries.

### Engine 4: Workflow Model Learning (multi-step logic)

Multi-step flows (signup → verify → onboard; cart → checkout → confirm; invite → accept) are where business-logic issues live. Agents explore them by hunch; vf learns them as **state machines**:

- Use **active automata learning**. The **L#** algorithm (Vaandrager et al., TACAS 2022) is the current state of the art, and **ALEX/LearnLib** has already shown automata learning against web apps and JSON APIs.
- **Choosing the input alphabet** (which user actions matter) is the hardest open problem here. It's solved **deterministically by default**, with a model as an optional improver:
  - **Default (no model): capture-derived action clustering.** Every captured request and UI action is normalized to an abstract action key: `method + route template + operation identity (GraphQL operation name / form id / DOM action target) + principal role`. Identical keys merge into one action, with concrete values parameterized. Reads are **not** dropped blindly: in L# they're often what tells two states apart, and a read can itself be the violation (a receipt or download reachable before payment). A read-only action is dropped only if, **by experiment**, its response doesn't vary across the states reached so far (replayed before and after each state-changing action, compared on a normalized response). Reads whose response varies by state stay in the alphabet. The result is a finite alphabet straight from the Traffic Bus history.
  - **Optional model refinement**: a model may propose merging, splitting or dropping actions. Each proposal is applied only if the learned model is still consistent with the captured traces, and the Brain scores it like any other proposal.
  - The clustering rules are versioned engine code and get better through the same champion/challenger gate as everything else.
- The learned model is checked against **declared or mined invariants** ("confirm is only reachable after payment succeeded"). Any path violating an invariant becomes a candidate, verified by replaying the exact path with state oracles.
- Published work notes a gap: data-dependent, multi-user web logic is mostly unaddressed by L#. **That gap is your research contribution.**

---

## 2. The proof layer (the trust moat)

All four engines feed the same pipeline. Nothing becomes a finding without it.

- **Typestate gates.** `Finding` has no public constructor; only `gates::run()` can produce one. A request can only be sent as an `ArmedRequest` minted by the policy kernel. Bogus findings are *unrepresentable*, not just discouraged.
- **Oracles only.** A class is supported only with a deterministic oracle: canary match, state change observed by a *different* principal, real browser execution beacon, out-of-band callback to your own listener, or exact computed values. A status code is never an oracle.
- **Proof-Carrying Finding (PCF).** A signed bundle: claim, the parameterized test, declared assumptions, redacted evidence (hashes + canary match positions, never raw victim data), hash-chained ledger, cleanup record. `vf replay finding.pcf --principals mine.yaml` lets a triager re-run it with *their own* accounts.
- **Skeptic: a sub-test generator, not an opinion.** The Skeptic's only output is a set of **typed sub-tests**, each a benign or limiting explanation turned into something the engine can run or look up:
  - a DSL experiment (e.g. "are A and B in the same organization?", "does the object's share flag say public?");
  - a deterministic intent lookup (UI-policy record, strictest-door result, documented role semantics in the KB);
  - a precondition probe (e.g. "can the attacker list this object ID through any door?").

  Each sub-test declares **which gate or severity input its outcome affects** (intent → G8; ID source → attack complexity; feature state → claim type). The engine runs them; the **outcomes** join the evidence set. The Skeptic's prose never reaches a gate or the severity function.
  - **If a fixed-library sub-test can't be executed**, the effect depends on what it feeds:
    - a **gate input** (e.g. intent → G8) becomes an **Open Question**, which blocks the gate as usual;
    - a **severity or claim-type input** (e.g. ID source → attack complexity, feature state → claim type) takes its **most limiting value**, and that limitation becomes the report's caveat. It doesn't block the finding.
  - **Model-proposed sub-tests must be runnable to count.** They're schema-checked against the DSL and pre-checked for scope, budget and existing principals. One that fails either check is rejected, logged against that model's scorecard, and has **no effect** on any gate or rating. A model can't block or cap findings by proposing tests that can't run.
  - A sub-test can only **settle a limitation**: confirm it (the rating stays limited) or rule it out with executed evidence. Proposing sub-tests never moves the rating by itself; only their executed outcomes do.
  - **No-model fallback**: a fixed, versioned library of standard sub-tests per oracle class (shared-org check, public-by-design flag, documented-behavior lookup, ID-source probe, feature-state check) runs even when no LLM is configured. A model only *adds* sub-tests on top.
- **Tamper-evident timeline.** The ledger root can be anchored in a public transparency log, giving a timestamp of discovery for duplicate disputes.

---

## 3. The credibility moat: TwinBench

- Public benchmark of **vulnerable / patched twin apps**, identical except for the fix, plus deliberate **"looks-vulnerable-but-isn't"** traps: public-by-design objects, shared-team resources, 200 responses with error bodies.
- The metric that matters: **findings on patched twins = 0.** Any twin finding fails CI.
- **Field-pattern twins** (from a real engagement retrospective; generic patterns only, no target-specific code or data):

  | Pattern | Vulnerable twin | Fixed twin | Tests the rule |
  |---|---|---|---|
  | Field-level deny bypassed via another door | Dedicated API denies a secret field; a second API returns it | Both deny | Strictest-door check |
  | List filtered, detail-by-ID not | List hides other-project events; detail by ID returns them | Detail also denies | Strictest-door + **ID reachability** |
  | Equivalent role configs, different enforcement | Inline allow-only role is unrestricted; equivalent custom role is scoped | Both scoped | Policy Learning contradiction |
  | Security field silently ignored | Create accepts a scoping field and returns an unrestricted object | Create rejects or enforces it | State oracle + **feature-state** rule |
  | Delegated token chain | Owner-minted low token can mint further authority | Chain blocked | **Credential lineage** framing |
  | Readable secret, no forgery shown | Scoped reader sees a signing secret | Secret hidden | **Observed vs inferred** cap |
  | Account-level transparency (trap) | Members can read account settings **by design** | n/a | Must become a design question, never a finding |
  | Planted absurd precondition (trap) | Attacker "needs the victim's magic link" | n/a | **Precondition dominance** void |
- Existing benchmarks (XBOW's 104 challenges) measure *recall* and are close to saturated (~96% self-reported by leaders). Nobody owns the *precision* benchmark. Own it.

---

## 4. The Brain: self-improving and model-independent

**The app is the brain. LLMs are interchangeable workers.** Models come and go; the Brain keeps what was learned and keeps getting better. A bad model can waste time, but **it cannot make the Brain worse.**

### 4.1 Three rules that make this safe

1. **Learn only from the verifier, never from a model's opinion.** Rewards come only from deterministic outcomes: an oracle fired, a gate passed or failed, a lattice cell was proven secure, a finding replayed. A model saying "great finding" counts for nothing. A bad model produces proposals that fail the gates, so it earns no reward, so the Brain learns to trust it less.
2. **Every improvement is a challenger that must beat the champion.** A new version of anything learned (priors, ranking policy, technique library) is promoted only if it:
   - keeps **0 findings on TwinBench twins** (hard constraint, never traded off),
   - does **at least as well** on held-out lab apps and on replays of logged past episodes,
   - passes a **high-confidence check**: the improvement must hold with statistical confidence (lower bound > champion), not just on average.

   Otherwise it's discarded. The Brain is versioned, and any version can be rolled back. This is the "safe policy improvement" idea from RL research (e.g. *High Confidence Policy Improvement*, Thomas et al., ICML 2015; *SPIBB*, Laroche et al., ICML 2019).
3. **Safety is not learnable.** The policy kernel (scope, arming, approvals, budgets) sits outside the learning loop. No reward can ever loosen it.

### 4.2 What the Brain learns

| Learned component | Method | Reward / signal |
|---|---|---|
| **Experiment selection**: which hypothesis, door, or lattice cell to test next | Contextual bandit (Thompson sampling) over app features | Verified findings + information gain per request |
| **Rule priors** for Policy Learning: which authorization patterns are common in which app types | Bayesian counts with decay | Rules that explained verified observations |
| **Alphabet choice** for Workflow learning | Bandit over candidate action sets | Model size learned per query, invariant violations verified |
| **Canary placement**: which fields resurface where | Per-archetype statistics | Flow Graph edges discovered |
| **Technique Library**: reusable test programs (§4.3) | Promotion pipeline | Verified across ≥ 2 distinct apps, 0 on twins |
| **Model scorecard**: how much budget each model gets, for which job | Per-model, per-task bandit | Gate pass rate of that model's proposals, cost per verified result |
| **Cost model**: requests and time per outcome | Regression | Measured cost |

**App features** (the bandit's context) are computed deterministically by the engine (framework fingerprint, auth type, number of doors, roles, object-ID style, API style), **not** from LLM embeddings. The Brain doesn't depend on any one model's view of the world.

Why bandits and Bayesian statistics instead of deep RL at first:
- They work with little data (dozens of apps, not millions of episodes).
- They are interpretable ("tests team-membership doors first on SaaS apps because 7/9 verified wins came from there").
- They are stable and cheap, and run in pure Rust (`linfa`/`smartcore` for small models).

Deep RL can come later, once the episode log is large enough, under the same champion/challenger gate.

### 4.3 Distillation: knowledge moves from models into the app

When any model drafts a test that **gets verified**, the engine:

1. **generalizes it**: replaces concrete IDs, paths and fields with typed parameters bound to the model (`{door}`, `{owned_object}`, `{peer_principal}`);
2. **tests the generalized version** on other lab apps and TwinBench;
3. **promotes it** to the Technique Library only if it verifies on ≥ 2 distinct apps and fires 0 times on twins.

The Technique Library is plain DSL code owned by the app. **It runs with no model at all.** Each model that passes through leaves its best work behind as engine code, so switching to a weaker model keeps everything learned.

### 4.4 Models as orchestrators (the interface)

Models only get a narrow, typed job list:

| Job | Input | Output (schema-validated) |
|---|---|---|
| `propose_hypotheses` | model snapshot (Flow Graph, doors, lattice gaps) | ranked hypotheses with expected oracle |
| `choose_alphabet` | captured UI actions | candidate action set for a workflow |
| `draft_test` | hypothesis + DSL schema | a DSL test (never raw traffic) |
| `skeptic` | a candidate + intent signals | typed sub-tests (DSL experiment, intent lookup, precondition probe), each tagged with the gate or severity input it affects (§2) |
| `summarize` | a verified PCF | human-readable report text |

Every model output is:
- schema-checked (malformed output is rejected, not repaired by guessing),
- turned into **proposals** that the Brain ranks next to its own (the bandit decides how much budget each source gets),
- logged with the model name/version, so the scorecard is per model.

**No-model mode is a first-class requirement:** the engines plus the Technique Library must run end to end with zero LLM calls. Models only add proposals on top. Every job has a deterministic fallback:

| Job | No-model fallback |
|---|---|
| `propose_hypotheses` | Access Lattice gaps, strictest-door mismatches, Flow Graph cross-principal edges, and Technique Library templates matched to the Asset Graph |
| `choose_alphabet` | Capture-derived action clustering (§1, Engine 4) |
| `draft_test` | Parameterized Technique Library templates |
| `skeptic` | Fixed library of standard sub-tests per oracle class (§2) |
| `summarize` | Templated caveat-first report rendered from the PCF |

The no-model path is tested in CI on the lab, not just claimed.

### 4.5 Episode log (what makes learning trustworthy)

Every decision is logged as `(context features, options considered, option chosen, probability it was chosen, outcome, cost)`. Logging the probability is what allows **off-policy evaluation**: estimating how a new policy *would have* done on past runs without re-running them. That lets challengers be evaluated cheaply and honestly before they touch a real target.

### 4.6 Curriculum: learn in the lab, not on real targets

- Training happens on **your own lab apps**: TwinBench, crAPI/VAmPI/Juice Shop, plus **generated lab apps** (small CRUD apps with deliberately planted, labeled authorization flaws and their fixed twins).
- Real-target runs (authorized only) add episodes, but promotion decisions are always re-checked on the lab.

### 4.7 Protecting against bad improvements

| Risk | Guard |
|---|---|
| Bad model floods proposals | Its proposals fail gates → bandit cuts its budget automatically |
| Reward hacking (e.g. many low-value "findings") | Reward weighted by evidence-based severity and novelty; duplicates score 0; twin FP is a hard constraint, not a reward term |
| Overfitting to the lab | Held-out lab apps + real-episode replays in every promotion |
| Drift (tech stacks change) | Decayed statistics; periodic re-validation of library techniques; retire ones that stop verifying |
| Silent regression | Versioned Brain, champion/challenger, one-command rollback |

### 4.8 The data moat (compounds over time)

The Brain's state (episode log, Technique Library, priors, scorecards, negative-results corpus) is private, grows with every authorized run, and can't be reproduced by prompting a better model. **Models get better for everyone; your Brain gets better only for you.**

---

## 4b. Knowledge Base: every CVE, CWE, OWASP and NIST source, inside the app

The engine keeps a **local, offline, versioned mirror** of the public security knowledge corpus and links it all into one graph. It belongs to the app, not to any model, so it survives model swaps like the Brain does.

### Sources

| Source | What it gives the engine |
|---|---|
| **CVE List (CVE JSON 5, `CVEProject/cvelistV5`)** | Every CVE record, including CISA Vulnrichment (ADP) data that adds CWE/CVSS where NVD hasn't |
| **NVD API 2.0** | CVSS, CPE configurations (which product versions are affected), references |
| **CPE dictionary** | Mapping detected software + version to affected CVEs |
| **CISA KEV** | Which CVEs are known exploited in the wild |
| **FIRST EPSS** | Daily probability a CVE will be exploited |
| **OSV.dev + GitHub Advisory Database** | Package-level advisories (npm, PyPI, Maven, crates.io, Go…) with exact version ranges |
| **MITRE CWE** | Weakness taxonomy, hierarchies, relationships, mitigations |
| **MITRE CAPEC** | Attack-pattern taxonomy linked to CWE (classification only) |
| **OWASP Top 10, API Security Top 10** | Risk categories for reporting |
| **OWASP ASVS** | Verifiable security requirements, which become **declared invariants** |
| **OWASP WSTG** | Test methodology, which becomes the **coverage checklist** |
| **OWASP Cheat Sheet Series** | Remediation guidance per weakness |
| **NIST SP 800-53 Rev. 5** | Control mapping (e.g. AC-3 Access Enforcement, AC-6 Least Privilege) |
| **NIST CSF 2.0, SP 800-218 (SSDF), SP 800-63B, SP 800-115** | Compliance framing, secure-development and authentication guidance, test methodology |

Licenses differ (US-government public data, MITRE terms of use, OWASP CC BY-SA, GHSA CC BY 4.0, OSV per-source). Record each source's license with its snapshot and respect attribution.

### One linked graph

```
 CPE ──affects── CVE ──has_weakness── CWE ──child_of── CWE
                  │                     │
            KEV, EPSS, CVSS        CAPEC (pattern), OWASP Top 10 / API Top 10 category
                                        │
                              ASVS requirement ── WSTG test ── Cheat Sheet (fix)
                                        │
                              NIST 800-53 control ── CSF 2.0 function
```

Crosswalks between these sources (e.g. CWE ↔ OWASP category, ASVS ↔ NIST control) come from the publishers' own published mappings where they exist. Any mapping vf adds itself is labeled as vf-authored, never presented as official.

### How the engine uses it (and the rule it can't break)

**Knowledge never creates a finding.** It creates leads, priors, invariants, coverage, classification and remediation. Findings still require oracles and gates.

1. **Component exposure.** Sensors fingerprint software and versions (headers, JS bundle versions, SBOM via `syft`). The KB matches them to CVEs via CPE/OSV ranges and ranks them by KEV + EPSS. These are reported in a **separate "version-based exposure" section**, clearly labeled as unverified. They become verified findings only if a matching oracle class exists and passes the gates.
2. **ASVS → invariants.** Relevant ASVS access-control and business-logic requirements become declared invariants for Intent Mining and Workflow learning (e.g. "users can only access their own data unless explicitly shared"). As with docs, they're a declared signal and can't upgrade a finding alone.
3. **WSTG → coverage.** Every lattice cell, door, flow and oracle run is tagged with WSTG test IDs, so reports show what was tested, what was proven secure, and what wasn't covered.
4. **Classification.** Every verified finding is auto-tagged with CWE, CAPEC, OWASP Top 10 / API Top 10 category, ASVS requirement and NIST 800-53 control, derived from its oracle class. No guessing from text.
5. **Remediation.** Each finding links to the matching Cheat Sheet and CWE mitigations.
6. **Compliance views.** The same evidence rendered as ASVS / NIST 800-53 / CSF 2.0 reports, which is a product on its own.
7. **Brain priors.** Statistics such as "CWE-639 is common in apps on stack X" (from OSV/GHSA history) seed the bandit's priors. Rewards still come **only** from verified outcomes, so wrong priors fade out instead of polluting learning.
8. **Model context.** Models get KB entries through retrieval inside their typed jobs. The KB stays in the app; any model can use it, and none owns it.

### Engineering

- Crate `vf-kb`: sync jobs per source (incremental, resumable), stored in SQLite plus a **`tantivy`** (Rust) full-text index, with the graph as relational edges.
- **Snapshots:** each sync produces a content-hashed, immutable snapshot. Every PCF records the KB snapshot hash, so classification and severity context are reproducible later.
- **Offline-first:** runs fully air-gapped from the last snapshot; syncing is a separate, explicit command.
- **Integrity:** verify checksums/signatures where publishers provide them; reject malformed records instead of half-importing them.
- **Freshness:** daily KEV/EPSS/OSV/CVE syncs; CWE/CAPEC/OWASP/NIST on release.

## 5. Where real tools fit (as sensors, not the product)

Built from source, pinned by version + SHA-256, sandboxed. **Their output is only ever a Lead or a model input.**

| Purpose | Tool | Feeds |
|---|---|---|
| Browser capture per principal | **BrowserOS Neo MCP**, `chromiumoxide` (CDP) | Flow Graph, Intent Mining (UI policy), Workflow learning |
| JS bundle analysis (hidden routes, params, client API calls) | **oxc** (Rust JS parser), source-map recovery | Door discovery for Intent Mining |
| API surface | OpenAPI / GraphQL schema parsers, `kiterunner` | Doors, Policy Learning alphabet |
| Crawling / probing | `katana`, `httpx` | Surface inventory |
| Parameter discovery | `x8` (Rust) | Hidden fields for mass-assignment hypotheses |
| Content discovery | `feroxbuster` (Rust) | Surface inventory |
| Known-issue templates | `nuclei` | Leads only |
| Dependencies / SBOM | `syft`, `osv-scanner` | Leads only |
| Source (when white-box) | `opengrep`/`semgrep`, `gitleaks` | Leads + policy hints (route → middleware map) |
| Out-of-band listener | own Rust DNS/HTTP listener (`hickory-server`, `hyper`) | OOB oracle |
| Datalog / constraints | `ascent`, `crepe`, `z3` | Policy Learning |
| Automata learning | port of **L#** to Rust (reference: LearnLib) | Workflow Model Learning |
| Proxy (late) | `hudsucker` + `rcgen` | Manual capture → engines |

Secrets found by scanners are reported as exposure and **never used** to test anything.

## 5b. Tool Fabric: HexStrike-level breadth, governed by the kernel

HexStrike AI (`0x4m4/hexstrike-ai`) advertises 150+ tools. Its chain is **LLM → MCP → Flask API → tools installed on the host**: the model picks a tool and it runs. vf gets the same breadth with the opposite control model:

```
 model proposes ─► Brain ranks ─► kernel authorizes ─► sandboxed tool ─► scoped egress proxy ─► target
                                                              │
                                                  parser → Observation / Lead (never a Finding)
```

### Tool manifest (one per tool)

```toml
[tool]
name     = "katana"
repo     = "github.com/projectdiscovery/katana"
pin      = "v1.x.y"            # exact tag + commit hash
build    = "from-source"        # reproducible build recipe in the manifest
sha256   = "…"                  # of the built artifact
license  = "MIT"
class    = "C2"                 # capability class, see below

[io]
input    = "schema/katana.in.json"   # typed args; the model never writes a raw command line
parser   = "parsers/katana.rs"       # output → Observation/Lead
[limits]
rate     = "5/s"                # default; kernel budget still applies on top
cpu = 1; mem = "512Mi"; timeout = "10m"
egress   = "scoped-proxy-only"
```

The model never writes shell commands. It fills a **typed argument schema**, the kernel validates it, and the fabric builds the command.

Manifests also pin **runtimes** (e.g. a tool that only supports Node 24 gets its own Node 24 in its container) and declare **fallback chains** for known failure modes, for example:
- browser fetch can't read a streaming response → direct HTTP/1.1 client;
- browser MCP unavailable → direct CDP → direct HTTP replay;
- a tool's auth integration needs a newer server binary → pinned upgrade path.

Which fallback was used, and the exact runtime versions, are recorded in the evidence, not just in logs.

### Capability classes (enforced by the kernel)

| Class | What | Default |
|---|---|---|
| **C0 Offline** | Analysis of things you supplied: source, SBOMs, JS bundles (semgrep/opengrep, gitleaks, syft, grype, trivy fs, oxc) | Allowed |
| **C1 Passive** | Public data only (cert transparency, archives, DNS enumeration of in-scope domains: subfinder, dnsx, gau) | Allowed when a scope exists |
| **C2 Active, read-only** | Crawling, probing, content discovery at low rate (katana, httpx, naabu, feroxbuster, ffuf, nuclei safe templates, testssl.sh, x8) | Requires arming |
| **C3 Intrusive** | Payload-based testers that send attack inputs (e.g. sqlmap, dalfox, intrusive nuclei templates) | Per-run human approval; off unless the program allows it |
| **C4 High-risk** | Credential attacks, exploitation frameworks | Disabled. Needs an explicit permission flag in the signed scope **and** per-action approval; not part of v1 |
| **C5 Destructive / DoS** | Anything meant to degrade availability | Never included |

The class is part of the signed manifest, so a tool can't run under a lower class than it was assigned.

### Sandbox and egress (the key safety property)

- Each tool runs in its **own rootless container** (or microVM on Linux; WSL2 on Windows): no host filesystem, read-only inputs, a temporary output volume, no credentials except the principal tokens the kernel injects for that run.
- **All network traffic leaves through vf's scoped egress proxy.** It applies the same scope check (after DNS and on redirects), rate limits and budgets as vf's own HTTP client. **Even a third-party tool with a wrong flag can't reach an out-of-scope host** or exceed the budget. HexStrike's host-install model can't guarantee this.
- A kill switch stops every running tool at once.

### Supply-chain safety (many GitHub repos = many risks)

- Build **from source at a pinned commit**, record the artifact SHA-256, generate an SBOM (`syft`), scan it (`osv-scanner`), and verify signatures (cosign/sigstore) where the publisher provides them.
- **Updates go through quarantine:** a new tool version must pass golden tests on the lab (same output on known inputs, no unexpected egress) before it replaces the old one. That's champion/challenger again, applied to tools.
- New tools are added through a reviewed manifest PR, never fetched at runtime by a model.

### Output handling

- Every tool's output is **untrusted data** from the target. Parsers convert it to typed Observations/Leads, and text passed to models is provenance-tagged and sanitized, so content on a target page can't instruct the model (prompt-injection defense).
- Prefer machine formats (JSON, SARIF) over scraping terminal output.

### The Brain learns which tools are worth running

- Per tool **and per template/rule** (e.g. each nuclei template, each semgrep rule): how often its leads become verified findings, on which app types, at what cost.
- Noisy templates/rules are **automatically demoted**, useful ones promoted, under the same champion/challenger gate.
- Over time vf runs far fewer tools than a "run everything" wrapper and finds more, which is the opposite of HexStrike's approach.

### MCP

- vf can **consume** external MCP servers (BrowserOS Neo) as sensors, through the same kernel.
- vf can **expose** its own MCP server, but only its typed jobs and read-only model views, **never raw tool execution**. Any outside agent that connects goes through the kernel too.
- HexStrike's tool list is a useful **starting catalog** to write manifests from. Its runtime isn't used, since it runs tools on the host without the sandbox and egress control above.

---

## 6. Architecture

```
 sensors (BrowserOS MCP, CDP, oxc, katana, x8, nuclei, …)   ──►  observations
                                                                    │
           ┌────────────────────── vf-model ──────────────────────┐ │
           │  Flow Graph   Intent Model   Policy Model   Workflow  │◄┘
           │  (canaries)   (UI/doors/doc) (Datalog)      (L#)      │
           └──────────────┬───────────────────────────────────────┘
                          │ contradictions = candidates
                          ▼
  vf-policy (kernel) ─► vf-verify gates ─► vf-oracle ─► vf-ledger ─► vf-pcf
        ▲                    ▲
        │                    │ hypotheses, alphabet, next-experiment hints
        └─── approvals ── vf-agent (planner + skeptic, never decides)
```

Crates: `vf-policy`, `vf-core`, `vf-http`, `vf-oracle`, `vf-verify`, `vf-ledger`, `vf-pcf`, `vf-model` (`lattice`, `flow`, `intent`, `policy`, `workflow`), `vf-capture`, `vf-sensors`, `vf-brain` (episode log, bandits, priors, Technique Library, scorecards, champion/challenger), `vf-orchestrator` (typed model jobs, provider-agnostic), `vf-kb` (CVE/CWE/CAPEC/OWASP/NIST knowledge graph, snapshots), `vf-fabric` (tool manifests, from-source builds, sandbox runner, scoped egress proxy, parsers), `vf-recon` (Asset Graph, resumable long-running recon), `vf-rank` (EV scoring, live re-ranking), `vf-memory` (Target Dossier, four memory types), `vf-method` (Campaign Plan DAG, receding-horizon re-planning), `vf-search` (SearXNG + local KB + docs + code search, guardrails), `vf-bus` (Traffic Bus: MITM proxy, HTTP history, replay/mutate primitives, Caido/Burp import-export), `vf-session` (Session Keeper), `vf-coverage` (Scope Coverage Ledger + fair scheduler), `vf-supervisor` (watchdog), `vf-cli`, later `vf-proxy` and a Tauri UI.

`vf-brain` reads only from `vf-ledger` (verified outcomes) and never from model output directly. `vf-orchestrator` cannot write to `vf-brain`.

---

## 7. Safety kernel (unchanged, non-negotiable)

- Signed scope file + explicit, time-boxed arming; scope re-checked after DNS and on every redirect.
- Reads allowed when armed; any write, cross-account action or destructive step needs a per-action human approval.
- Per-host rate and request budgets, automatic halt on error spikes.
- Test accounts only, owned by you; never touch real users' data.
- No auto-submit. Humans submit PCFs.
- Secrets in an OS-keychain vault; the LLM sees principal names, never tokens.
- Test credentials and keys obtained during a campaign are **rotated or deleted at campaign end**; rotation is part of the cleanup gate.
- **Real engagement data stays with the engagement.** Program-confidential details, evidence and keys never go into TwinBench, the Brain or the Technique Library. Only abstracted patterns do, and they're rebuilt as your own lab apps.
- **No reverse engineering of third-party tools** (e.g. Caido's binaries) unless their license explicitly allows it. vf integrates through public interfaces and its own proxy.
- Draft findings from past engagements are **test cases, not rewards**. The Brain only learns from outcomes vf's own gates verified.

---

## 8. Roadmap with hard exit gates

| Phase | Weeks | Build | Exit gate |
|---|---|---|---|
| 0 | 1–2 | Lab (crAPI, VAmPI, Juice Shop, 3 hand-built twin apps **+ the field-pattern twins and traps from §3**); the four Phase 0 specs in [docs/specs/](specs/README.md): **scope file, EvidenceSet + gate contract, test DSL, PCF**; **review `ldbb`** (ledger format, report linter, 75 tests) and reuse what fits | One-command lab; twins differ only by the fix; every spec has a machine-checked example |
| 1 | 3–8 | Kernel, typestate gates (incl. **Attacker Model & Precondition gate** with **credential lineage, ID reachability, feature state**, and **observed/inferred** evidence levels), HTTP vault, canary + state oracles, ledger, **Traffic Bus (`vf-bus`) core: HTTP(S) only** (engine requests, HAR import, manual browser via proxy), durable job queue, CLI, **episode log from day one**, **Skeptic standard sub-test library v0** (ID-source probe, feature-state check, shared-org check). Credential lineage and feature/plan state come **by hand from the scope file** until R1 automates them (Phase 3c). **G8 stand-in until Intent Mining (Phase 4)**: a hand-written strictest-door pair executed over HTTP, or `lab_ground_truth` intent accepted only when the scope's environment is `lab` ([ADR 0001](adr/0001-phase1-intent-stand-in.md)) | All exit checks use **HTTP-channel oracles only** (canary in response bodies, state change read back over HTTP); browser, WebSocket, email and callback channels are *not* required until Phases 2–3. Known lab BOLAs verified; **0 on twins**; planted "absurd precondition" traps (e.g. magic-link race) all voided; field-pattern twins: lineage, ID-source and feature-state cases downgraded correctly; **gate test suite proves a lead is never reported as a finding** |
| 2 | 9–11 | PCF bundles + `vf replay`, Severity Court + **complete standard sub-test library** (public-by-design flag, documented-behavior lookup), Program Policy gate (exclusions + VRT mapping), Session Keeper, **caveat-first report template**, **Campaign Infrastructure Kit** (public callback + webhook receiver, test IdP, catch-all mail), secret rotation in cleanup | A second person reproduces every finding with their own accounts; excluded types never reported; severity never above evidence; every report opens with claim / principal / caveat / decision |
| 2b | 10–13 | **`vf-kb`**: CWE, OWASP (Top 10, API Top 10, ASVS, WSTG, Cheat Sheets), NIST mappings first; then CVE/NVD/CPE, KEV, EPSS, OSV/GHSA | Every lab finding auto-tagged CWE/OWASP/ASVS/NIST; WSTG coverage report; version exposures listed separately and never counted as findings |
| 3 | 12–18 | **Access Lattice** + **Flow Graph** + BrowserOS capture **into the Traffic Bus** (adds DOM, WebSocket/SSE channels) | Finds the Phase-1 bugs with no hand-written tests; 0 on fixed twins; browser-channel canaries detected on the vulnerable twins |
| 3b | 14–20 | **`vf-fabric`**: manifest format, sandbox runner, scoped egress proxy, first ~15 C0–C2 tools with parsers, then expand toward HexStrike-level breadth | A tool given an out-of-scope target is blocked by the egress proxy; every tool's output becomes Leads only; per-template scoring live |
| 3c | 18–24 | **`vf-recon` + `vf-rank` + `vf-memory` + `vf-search` + `vf-coverage` + `vf-supervisor`**, Lead Investigation loop, Open Questions as `needs_validation` records (§0d), retained rejections by fingerprint, coverage critic and verification budget reserve, **Readiness gates R1/R2 (incl. contract pre-read; R2 enforced by the play scheduler), one-boundary plays, planning-to-evidence tracking** | Maturity **L1**: ≥ 95% of planted lab assets found; planted-bug assets ranked top 10%; **every scope item reaches its minimum tier**; private-program queries never leave the machine; a 48-hour lab campaign runs unattended without stalling |
| 4 | 19–24 | **Intent Mining** (UI policy + strictest door) | Correctly classifies twin "intended" traps as design questions |
| 4b | 22–26 | **`vf-brain` v1**: bandit experiment selection, model scorecard, Technique Library + distillation, champion/challenger, no-model mode | No-model mode finds the lab bugs; a deliberately bad model can't lower the promoted Brain's score |
| 4c | 26–30 | **`vf-method`** + depth ladder (Tiers 1–3), receding-horizon re-planning | Maturity **L2 → L3**: plans beat a fixed-order baseline on held-out apps |
| — | ongoing | Tier 4 novel exploration; Brain promotions | Maturity **L4 → L5** gates (§0b) |
| 5 | 25–32 | **Policy Learning** (Datalog + active experiment selection) | Fewer requests than exhaustive matrix for same recall; readable learned policy |
| 6 | 33–42 | **Workflow learning** (L# port) on lab flows | Learns lab checkout/invite flows; flags planted invariant violations only |
| 7 | 43–50 | Go public: PCF spec, TwinBench, paper/write-up, authorized bounty programs | External reproduction; accepted reports |
| later | — | Cockpit UI (Tauri): coverage table, approvals queue, live status, proxy history/repeater view | Only after the engines are proven |

---

## 9. What makes this "wow" (and defensible)

1. **It reports a model, not just bugs:** the app's learned authorization policy, its flows, and where data goes. That's useful even when nothing is broken.
2. **Intent comes from the app itself,** so "it's intended" disputes shrink.
3. **Every finding is a re-runnable proof** in an open format.
4. **Precision is measured in public**, on a benchmark you own.
5. **The app learns, the models don't need to.** The Brain improves only from verified outcomes, only through gated promotion, and keeps everything when you swap models.
6. **Two research contributions are publishable:** cross-principal canary flow graphs, and data-aware automata learning for web workflows. Papers bring credibility, hiring and adoption.

### Honest limits

- Absolute "zero false positives" isn't possible. The contract is: every finding is a checkable claim, and replay fails if the claim is false.
- Engines 3 and 4 are research-grade. Treat them as phases that can slip without breaking the product, since Engines 1–2 plus the proof layer already ship value.
- Competitors can copy features. They can't quickly copy an open spec people adopted, a benchmark people cite, or your corpora.

---

## Sources

- [Black Widow: Blackbox Data-driven Web Scanning (IEEE S&P 2021)](https://www.cse.chalmers.se/research/group/security/black-widow)
- [ALEX: automata learning for web apps](https://github.com/LearnLib/alex), [ALEX book](https://learnlib.github.io/alex/book/)
- [Learn, Check, Test: security testing with automata learning (arXiv 2509.22215)](https://arxiv.org/html/2509.22215v1)
- [L# in LearnLib](https://mvnrepository.com/artifact/de.learnlib/learnlib-lsharp/versions), [Radboud Learning & Testing](https://sws.cs.ru.nl/Teaching/LearningAndTesting)
- [Unit42 BOLABuster](https://unit42.paloaltonetworks.com/automated-bola-detection-and-ai/)
- [XBOW whitepaper](https://xbow.com/whitepapers/autonomous-pentesting-without-false-positives), [XBOW benchmark overview](https://www.emergentmind.com/topics/xbow-benchmark)
- [Vulnerable-vs-patched evaluation (arXiv 2605.10834)](https://arxiv.org/html/2605.10834v1)
- [Help Net Security: open-source AI pentest tools, Feb 2026](https://www.helpnetsecurity.com/2026/02/02/open-source-ai-pentesting-tools-test/)

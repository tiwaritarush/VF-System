# vf engine flowcharts

Four diagrams, each matching sections of [PLAN.md](PLAN.md). Read them in order: **campaign → lead to finding → traffic and safety → learning**.

These show the **complete** system. Pieces arrive by phase (PLAN §8). For example, the Traffic Bus starts HTTP-only in Phase 1, browser capture joins in Phase 3, and tool egress in Phase 3b.

---

## 1. Campaign flow (PLAN §0b, §0c)

```mermaid
flowchart TD
    subgraph SETUP["0 · Setup"]
        S1["Signed scope file<br/>in-scope, out-of-scope,<br/>excluded vuln types, test rules"] --> S2["Arm campaign<br/>time-boxed"]
        S2 --> S3["Session Keeper<br/>log in principals A, B, C + anon"]
        S3 --> S4["Infrastructure Kit<br/>callback, webhook receiver,<br/>test IdP, catch-all mail"]
        S4 --> RDY{"R1 Launch readiness<br/>authorization, base principals,<br/>feature/plan state, infra?"}
        RDY -- "missing" --> RREQ["Readiness request to you<br/>instead of more planning"]
        RREQ --> RDY
    end

    subgraph RECON["1 · Recon Engine — hours"]
        R0["Recon-0 Passive<br/>cert transparency, DNS, archives<br/>wildcards expanded"] --> R1["Recon-1 Validate<br/>resolve, scope filter,<br/>liveness, fingerprint"]
        R1 --> R2["Recon-2 Surface<br/>crawl + browser capture via Traffic Bus<br/>JS analysis, API schemas, doors"]
        R2 --> AG[("Asset Graph")]
        R3["Recon-3 Change watch<br/>scheduled re-runs"] --> AG
    end

    RDY -- "ready" --> R0
    AG --> COV[("Scope Coverage Ledger<br/>one entry per scope item<br/>and per wildcard host")]
    COV --> RK["2 · Rank by expected value<br/>P verified × impact ÷ cost<br/>+ minimum budget per scope item"]
    RK --> MEM["3 · Load Target Dossier into memory<br/>KB slice, past campaigns,<br/>matching techniques"]
    MEM --> T1["4 · Tier 1 basic checks<br/>all ranked items"]
    T1 --> ME["5 · Method Engine — hours<br/>step 0: contract pre-read + R2 check<br/>coverage gaps vs WSTG/ASVS<br/>plays = 1 protected asset + 1 principal pair<br/>value + cost estimate"]
    ME --> HA{"You approve<br/>the plan?"}
    HA -- "change it" --> ME
    HA -- "yes" --> PQ["Play queue<br/>ranked, per-scope minimums"]
    PQ --> PRE{"R2 Depth readiness<br/>for this play? contract pre-read,<br/>principal pair, feature state, infra"}
    PRE -- "missing" --> RREQ2["Readiness request to you<br/>play skipped, others continue"]
    RREQ2 --> PQ
    PRE -- "ready" --> EX["6 · Execute next play<br/>Tier 2 systematic → Tier 3 deep → Tier 4 novel"]
    EX --> LEAD["Lead"]
    LEAD --> GATESREF[["Lead → Finding pipeline<br/>see diagram 2"]]
    EX --> CK{"Checkpoint?<br/>every few hours<br/>or big evidence"}
    CK -- "yes" --> RR["Re-rank, live EV<br/>new assets from change watch<br/>get Tier 1 first"]
    RR --> ME
    CK -- "no" --> PQ

    SUP["Supervisor<br/>stalls, loops, neglected scope,<br/>target health, planning-to-evidence ratio"] -. "reallocates" .-> PQ
    SUP -. "watches" .-> COV

    PQ --> DONE{"Every scope item at<br/>minimum tier or<br/>deprioritized with reason?"}
    DONE -- "no" --> PQ
    DONE -- "yes, budget spent" --> REP["Campaign report<br/>coverage table first,<br/>then verified PCFs,<br/>design questions, exposures, hygiene"]
```

---

## 2. Lead → Finding (PLAN §0c, §2)

Nothing reaches "Verified finding" without passing every box in order. Any failure sends it to the right-hand outcomes.

```mermaid
flowchart TD
    L["Lead<br/>from engine, tool, or model"] --> INV

    subgraph INVEST["Lead Investigation loop"]
        INV["Reproduce in clean session"] --> MIN["Minimize request<br/>and preconditions"]
        MIN --> VAR["Vary principals, objects,<br/>doors, methods"]
        VAR --> EXP["Explain vs learned policy<br/>+ intent signals"]
        EXP --> QQ{"Open question?"}
        QQ -- "yes" --> SRCH["Search service<br/>docs, KB, framework code,<br/>targeted experiment"]
        SRCH --> EXP
        QQ -- "no" --> SIB["Sibling search<br/>same pattern elsewhere<br/>→ new leads"]
        SIB --> CH["Chain check<br/>does it enable more?"]
    end

    CH --> SK["Skeptic → typed sub-tests<br/>fixed library + model-proposed<br/>engine runs them, outcomes → evidence set<br/>model-proposed and unrunnable = rejected, no effect"]
    SK --> G1
    SK -. "library gate-input<br/>sub-test can't run" .-> QQ

    subgraph GATES["Deterministic gates"]
        G1["G1 Scope + program policy"] --> G2["G2 Attacker model + preconditions<br/>no victim secrets, no precondition dominance,<br/>credential lineage, object-ID reachability,<br/>feature/plan state"]
        G2 --> G3["G3 Baseline<br/>owner behaves normally"]
        G3 --> G4["G4 Boundary crossed<br/>oracle fired"]
        G4 --> G5["G5 Negative control denied"]
        G5 --> G6["G6 Impact level<br/>observed = full rating<br/>inferred = capped<br/>boundary only = not a finding"]
        G6 --> G7["G7 Replay ×2 clean sessions<br/>practicality measured"]
        G7 --> G8["G8 Intent check<br/>UI policy, strictest door,<br/>Skeptic sub-test outcomes"]
        G8 --> G9["G9 Program exclusions + VRT"]
        G9 --> G10["G10 Cleanup verified<br/>incl. key/credential rotation"]
        G10 --> G11["G11 Severity<br/>pure function of evidence set<br/>incl. Skeptic sub-test outcomes;<br/>unexecuted severity input =<br/>most limiting value + caveat"]
    end

    G11 --> PCF["Verified finding<br/>caveat-first report: claim, exact principal,<br/>caveat, decision needed + PCF bundle"]
    G2 -. "lineage / ID source / feature not confirmed" .-> RF["Reframed + capped<br/>delegated authority, AC:H,<br/>or validation issue"]
    RF --> G3
    PCF --> HUM["You review + submit"]

    G1 -. "fail" .-> DROP["Dropped<br/>out of scope or excluded"]
    G2 -. "fail" .-> VOID["Void<br/>unrealistic attacker"]
    G4 -. "fail" .-> REF["Refuted<br/>secure, logged as coverage"]
    G5 -. "fail" .-> INC["Inconclusive<br/>stays a lead"]
    G6 -. "fail" .-> INC
    G7 -. "fail" .-> INC
    QQ -. "unresolved at budget end" .-> INC
    G8 -. "fail" .-> DQ["Design question<br/>not a finding"]
    G9 -. "fail" .-> NOTE["Note only<br/>excluded type"]
```

---

## 3. Traffic and safety path (PLAN §0c Traffic Bus, §5b, §7)

Every byte to the target passes the policy kernel. There is no side door.

```mermaid
flowchart LR
    M["Models<br/>propose only"] --> BR["Brain<br/>ranks proposals"]
    BR --> K{"Policy kernel<br/>scope, arming, budgets,<br/>capability class, approvals"}
    ENG["vf engines"] --> K
    K -- "C3/C4 needs approval" --> YOU["You<br/>approve per run"]
    YOU --> K
    K -- "ArmedRequest" --> BUS["Traffic Bus<br/>MITM proxy + HTTP history"]
    K -- "run tool" --> SB["Sandboxed tool<br/>own container"]
    SB --> EG["Scoped egress proxy<br/>scope re-checked after DNS<br/>and on redirects"]
    BRW["Browser<br/>BrowserOS Neo / CDP"] --> BUS
    EG --> BUS
    BUS --> T["Target<br/>in scope only"]
    T --> BUS
    BUS --> HIST[("HTTP history<br/>by principal, door,<br/>resource, param")]
    HIST --> ENG
    K -. "denied" .-> LOGD[("Denied-action log")]
```

---

## 4. Learning loop (PLAN §4)

Models can come and go. The Brain only learns from what the verifier proved, and only promotes changes that beat the current version.

```mermaid
flowchart TD
    RUN["Campaign decisions<br/>recon, rank, plan, depth,<br/>tools, searches"] --> EP[("Episode log<br/>context, options, choice,<br/>probability, outcome, cost")]
    VER["Verifier outcomes only<br/>verified, refuted, proven-secure"] --> EP
    MOD["Model output"] -. "never a reward" .-> X["ignored as signal"]

    EP --> CHAL["Train challenger<br/>bandits, priors, ranking,<br/>tool + template scores"]
    LIB["Verified model-drafted tests"] --> GEN["Generalize into template"]
    GEN --> LT{"Verifies on ≥2 apps<br/>and 0 on twins?"}
    LT -- "yes" --> TL[("Technique Library<br/>runs with no model")]
    LT -- "no" --> DISC1["Discarded"]

    CHAL --> EVAL{"Promotion gate<br/>0 on twins, held-out lab ≥ champion,<br/>replay of past episodes ≥ champion,<br/>high-confidence bound"}
    EVAL -- "pass" --> CHAMP[("Champion Brain<br/>versioned, rollback")]
    EVAL -- "fail" --> DISC2["Discarded"]
    CHAMP --> RUN
    TL --> RUN

    CHAMP --> LVL{"Maturity level gate<br/>L0 → L5"}
    LVL -- "regression" --> DOWN["Level revoked<br/>until re-passed"]
```

# Campaigns: recon, ranking, coverage, the Supervisor, memory and search (Phase 3c)

How vf runs an engagement for hours or days without a person steering it: map everything in scope, decide where to look first, make sure every scope item gets its share, watch for stalls, remember what earlier campaigns concluded, and look things up without leaking a private program. Lessons from other harnesses that shaped this are in PLAN §0d.

| Crate | What |
|---|---|
| `vf-recon` | The Asset Graph and the crawler |
| `vf-rank` | Expected value per asset, learned live |
| `vf-coverage` | Coverage ledger, one-boundary plays, R1/R2, Tier 1, lead investigation, the campaign loop |
| `vf-supervisor` | The deterministic watchdog |
| `vf-memory` | Verdicts across campaigns, negative evidence, notes, the Target Dossier |
| `vf-search` | Local-first search with a confidentiality filter |

## Recon (`vf recon`)

Seeds are every `in` rule of the signed scope. A wildcard rule (`host = "*.example.com"`) is a target in its own right: every host found under it becomes its own coverage entry.

The crawler fetches only GETs, as `anonymous`, armed by the kernel, budgeted and ledgered. It reads:

| Source | What it yields |
|---|---|
| HTML | links, scripts, forms (method and field names) |
| JS bundles | API calls (wrapper calls, `fetch`, `EventSource`) with their methods and body fields, constant-folded paths, routes and hosts |
| `robots.txt` | `Disallow` prefixes (recorded, not fetched by default), `Allow` paths, sitemaps |
| Sitemaps | page URLs |
| OpenAPI / Swagger | every path and method, query and body fields; the endpoint is marked documented |
| `Content-Security-Policy` | origins the page talks to |
| Redirects | `Location` |

Every new host is also asked for `/robots.txt`, `/sitemap.xml`, `/openapi.json`, `/swagger.json` and `/.well-known/security.txt`; a 404 isn't an asset. Then a **per-principal pass**: each test principal reads the API's parameter-free GET endpoints (its own data) so the graph knows which fields come back (`response_fields`) and what's a stream.

Templates: a path segment that's a value (digits, a UUID, long hex, a prefixed id like `inv_3`, a long token) becomes `{id}`; a word slug stays a page. An endpoint is an API if an OpenAPI document or a JS call describes it, if its path is versioned or under `/api/`, or if it answers JSON. A host whose front page is the same as another's is an **alias** (not crawled further); a page whose body is the same as the same path on another host is a **mirror** (not a new asset).

The crawl is checkpointed in SQLite (frontier, graph, robots rules): a crash resumes where it stopped. Every run ends with a **snapshot** (sha-256 of the graph's canonical JSON); `--rearm` runs the frontier again, and the summary is the diff since the last snapshot (Recon-3 change watch). Traffic Bus history (`--bus`) and Tool Fabric leads (`--leads`) merge in. vf's resolver treats `*.localhost` as loopback (RFC 6761), which is how the lab has subdomains.

**GETs that write.** Recon sends only GETs. An app that changes state on a GET declares it in the signed scope (`policy.unsafe_get`, [scope file](scope-file.md)): the kernel then treats it as a write, which needs a per-action approval, so nothing sends it by itself.

## Ranking (`vf rank`)

`EV = P(verified finding | features) × impact ÷ cost`, per distinct endpoint (an endpoint served on several hosts of one app is ranked once). P is a logistic model over signals recon sees without testing anything. The priors come from where the OWASP API Security Top 10 (2023) puts authorization bugs, on one rule: a signal naming a specific bug pattern gets 1.4–1.8 log-odds; a generic one gets 0.3–1.2; content (pages, static files, documents) gets −2.5.

| Signal | Pattern | Prior |
|---|---|---|
| `older_version` | `/v1/x` while `/v2/x` exists (API9) | 1.6 |
| `secret_fields` | a principal's response carries secret-shaped fields (API3) | 1.8 |
| `bulk` | export, dump, backup, download (API3) | 1.6 |
| `stream` | SSE/WebSocket | 1.6 |
| `parent_scoped` | the collection is filtered by a parent (`/events?project=`) (API1) | 1.6 |
| `self_update` | PATCH/PUT on `/me`, `/account` (API3) | 1.4 |
| `object_in_path`, `privilege_fields`, `credential_resource`, `api`, … | generic | 0.3–1.2 |

Live learning: `observe()` folds a verified or refuted outcome into the shared weights (one step of online logistic regression) and into a **per-surface offset**, so a boundary proven on one endpoint lowers that endpoint, not just everything like it. `rank_explore(seed)` is a Thompson draw: P from a Beta per asset family around the model's estimate.

## Coverage and plays (`vf-coverage`)

The **coverage ledger**: one entry per scope rule, one per host found under a wildcard, each with a minimum tier (`recon` for a wildcard, `basic` otherwise at L1) and a minimum request budget. An entry is satisfied at its minimum, or **deprioritized with a written reason** (an alias host is deprioritized automatically: "alias of …; covered through that host"). The coverage table opens every campaign report.

**Plays**: exactly one protected asset and one principal pair. The boundary comes from the asset's signals: cross-tenant for object reads, secret fields, bulk and streams; privilege for writes, self-updates, privilege fields and deletes. Each play is checked by **R2** before it's ready:

- contract pre-read: the scope's `[documentation]` was reviewed;
- the principal pair exists ("need a member of a tenant other than A…");
- the feature state of the control it tests is known ("confirm whether scoped_keys is enabled for tenant A…");
- the infrastructure it needs exists (webhook or callback plays need `[infrastructure]`).

A play that fails R2 is blocked with those requests and isn't scheduled.

**R1** (launch readiness) runs before recon. It checks for a signed scope and a named written authorization (for an authorized scope, the document's sha-256 too). Every principal must authenticate; the Session Keeper logs in the ones with recipes. Every tenant must have its plan and feature state recorded, and the declared listener must be up. A failed R1 produces readiness requests and the campaign doesn't start.

**Tier 1 basic checks**:

- anonymous reads of API data signed-in principals get (a lead);
- public files proven by content (`.git/HEAD`, `.env`, …), never by status;
- header hygiene, in its own section, never findings.

**Lead investigation** (`investigate`): a fixed procedure (reproduce, minimize, vary, explain, siblings, chain, gates). The sibling step finds every endpoint with the same pattern (`/api/v1/*/{}`) for the same method.

## The campaign loop

Each tick does the following:

1. **Arming.** A lab scope may re-arm itself (`lab_rearm`, the operator's stand-in); anything else pauses until a person re-arms.
2. **Back-off** if the Supervisor says so.
3. **A recon pass** when change watch is due (every 6 h by default).
4. **Rank and plan.** Plays come from the ranking with R2 applied, keeping earlier conclusions.
5. **Tier 1, by the fair scheduler.** Entries under their minimum go first; ranking decides order, never whether.
6. **The Supervisor's checks.** A neglected entry gets its Tier 1 now.
7. **A status line.**

State is checkpointed in SQLite every tick, so a crash resumes. The clock is virtual by default (time advances by what the work costs at the scope's request rate) or real (`realtime`).

Every run ends in one of two states: **complete**, or **incomplete: <exact reason>** (paused for arming, stopped early, coverage gaps). The deterministic **coverage critic** lists what's missing: entries under their minimum, blocked plays. Reports put the coverage table first, then the run state and gaps, then the **funnel** (plays planned, ready, blocked and concluded; leads; verified; refuted, with the rejection rate; requests per verified finding), then readiness requests, the ranking, Tier 1 leads and hygiene.

## The Supervisor (`vf-supervisor`)

The Supervisor is deterministic. It watches for the following and responds to each:

| Condition | Response |
|---|---|
| The same request shape 12 times with nothing new | stop the play |
| The same test with no changed variable | move to the next control |
| Nothing new for 30 minutes | stop the play |
| An entry under its minimum for 2 hours | force-schedule it |
| 20% 5xx or a 3 s median latency over the last 50 requests | back off 10 minutes |
| Plans over 5× tests and gate evaluations | pause planning |

It writes a status line every 5 minutes, with the strongest verified result first.

## Memory (`vf-memory`)

Verdicts persist across campaigns under a **stable fingerprint** (app, surface, boundary, claim type):

- `confirmed`
- `needs_validation`: an exact blocker; never severity
- `rejected`
- `proven_secure`

The carry-forward rules (Cloudflare's):

- rejected or proven secure, and unchanged: **suppress** (don't repeat without new evidence);
- confirmed and unchanged: **re-verify** (never just trusted);
- changed: **revalidate**;
- needs validation: still **open**.

`apply_to(ranker)` folds earlier verdicts into ranking. **Notes** (from search, docs) enter semantic memory only once linked to a confirmed record or reviewed by a person. The **Target Dossier** is the campaign's working slice (ranked assets with prior verdicts, components, verified notes) in an in-RAM FTS5 index.

## Search (`vf-search`)

`search(query)`: local first (the knowledge base, verified notes), then a self-hosted SearXNG when configured. For a **private program** (an `authorized` scope), every query is generalized before it leaves: scope hosts, the program and scope id, principals, tenants and their identity attributes are removed. URLs, email addresses, IP addresses and token-shaped strings are removed in every program. If too little is left, the query is answered locally only. Every query that went out is logged as sent. Results are untrusted: sanitized and tagged with where they came from.

## Exit checks (lab)

| Check | Result | Test |
|---|---|---|
| ≥ 95% of planted assets found | 127 / 127 (37 API endpoints, 85 pages and files, 5 hosts), 261 requests, resumes after an interruption, a second pass diffs empty | `vf-recon/tests/recon_twin.rs` |
| Planted-bug assets in the top 10% | all 8 in the top 13 of 123 (H1 exactly at the cutoff: narrow) | `vf-rank/tests/rank_twin.rs` |
| Every scope item reaches its minimum tier; a 48-hour campaign runs unattended without stalling | 6 of 6 entries; 8 passes, 5 re-arms, a status line at least every 6 minutes, no interventions, killed at hour 20 and resumed; terminal state `complete` | `vf-coverage/tests/l1_campaign.rs` |
| Private-program queries never leave the machine | no host, principal, tenant, program, URL, address or token reached a stand-in SearXNG | `vf-search/tests/private_queries.rs` |

Held out: on VAmPI, recon's first run classed its `/books/v1` API as pages, a bug the twin lab couldn't show; fixed. After the fix, VAmPI's known bugs rank 4 (password change), 6 (book BOLA) and 8 (mass assignment, whose `admin` field VAmPI's OpenAPI document doesn't mention) of 14, and its top-ranked asset is its `_debug` endpoint, which really does expose every user. VAmPI is too small for "top 10%" to mean anything; it's a check against tuning to the lab.

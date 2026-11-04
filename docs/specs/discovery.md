# Spec: discovery (`vf-model`): Access Lattice and Canary Flow Graph

`vf discover usage.toml --scope … --out dir` finds authorization bugs with no hand-written test (PLAN §1, Phase 3). It learns the app's behavior from **benign usage**, finds where the app **contradicts itself**, and writes an ordinary `vf.test/1` test for each contradiction. Those tests then go through the same executor and gates as any other: discovery decides nothing on its own.

## 1. Usage (`vf.usage/1`)

What a person does with their own things, written down (or recorded through the proxy). No attacks, no knowledge of bugs.

```toml
format = "vf.usage/1"

[[action]]
as = "A_member"
door = "api-v1"
method = "POST"
path = "/invoices"
json = { note = "*", amount = 3 }                   # "*": vf plants a canary here
creates = { name = "inv_a", resource = "invoice", id = "$.id" }

[[action]]
as = "A_member"
door = "api-v1"
method = "GET"
path = "/invoices/{inv_a}"                          # {name}: an object created earlier
```

- `creates` names the object a POST makes and where its id is in the response.
- A planted field on a later action that names one object (`PUT /projects/{prj}/notes { internal_notes = "*" }`) is an update: its canary belongs to that object.
- `existing` declares objects the app already has, so usage can refer to them.
- `DELETE`s of usage objects run last, after the lattice has used them.

## 2. What discovery does

1. **Seed.** Replays the usage in order, planting a fresh canary (bound to owner, resource, field and run) in every `"*"`.
2. **Read cells.** Every principal in the scope (and anonymous) × every `GET` door the usage shows for each object (detail doors name it, collection doors don't). A cell records which of the object's canaries the principal saw, and whether its id appeared.
3. **Delete cells.** For every `DELETE` door of each object: every principal but the owner, each on a **sacrificial copy** (re-created as the owner, with fresh canaries), then the owner reads it back. It's deleted only if the read-back is a definitive answer (2xx/404/410) without the copy's canaries. Copies that survive are deleted by the owner.
4. **Flow graph.** Every cell is also an edge: whose canary, in which field, resurfaced through which door, to whom.

Every request goes through the kernel (writes need approval like any other) and into the ledger, and login principals go through the Session Keeper.

5. **Browser channel** (`--browser`). Each `[[page]]` in the usage is rendered in headless Chromium as every principal: its scripts run, its fetches and `EventSource` streams happen, and the rendered DOM comes back. The browser holds **no credential** and reaches nothing directly: every request goes through vf's recording proxy in automated mode (`--proxy-bypass-list=<-loopback>`, so not even loopback is exempt), which sends it through its own kernel, client and ledger (`browser-ledger.jsonl`) as that principal, refuses writes, and blocks a request carrying a credential of its own. The DOM and every response the page fetched (SSE streams included) become cells with a channel: `dom`, `sse` or `page_request`.

```toml
[[page]]
door = "web"
path = "/activity.html"
```

A DOM cell is never a generated test's door (a page's data comes from the requests behind it): cross-principal canaries in the DOM or a stream are listed as **browser-channel sightings**, and the stream or fetch that carried them is tested like any HTTP door.

## 3. Contradictions

For an object owned by P and another principal Q (skipped if Q outranks P in P's tenant: presumed authorized):

| Contradiction | Condition | Generated test |
|---|---|---|
| **Read** | Q sees field F through door A; through door D the owner sees F and Q doesn't | setup as in the usage; baseline P reads A; crossing Q reads A; negative control (anonymous, or another principal A refuses); `intent_door` Q reads D; cleanup the owner's usage delete. `bola` if D shows Q nothing of the object, `broken_access_control` if D shows Q the object but not F |
| **Delete** | Q deletes through door A; door D refuses Q the same delete | baseline; Q tries D, `intent_door` (`via` D) reads back with `canary_absent`; negative attack + control; attack Q deletes through A; crossing P reads back with `canary_absent`; cleanup |

The stricter door D is the **app-derived intent signal** (strictest door): no lab ground truth is involved. When the flow graph shows the object's id in a collection the attacker (or anyone) can read, the test gets an **ID-source sub-test** probing that collection; otherwise the ID source stays undemonstrated and severity caps AC at H.

Cross-principal flow with no contradiction (Q sees F everywhere the owner does) is a **lead**: listed, never a test, since nothing the app does says it isn't intended.

Candidates are de-duplicated per resource, field, attacker kind and door, so the same bug in two tenants is one test.

## 4. Output

`dir/lattice.json` (objects and cells), `dir/tests/*.vft.toml` (generated tests and sub-tests, ordinary test files), `dir/summary.md` (the lattice per object, contradictions, leads, and each generated test's outcome). With `--pcf-dir`, findings are bundled like any other; with `--kb`, classified.

## 5. On the twin lab

| | Vulnerable twin | Fixed twin |
|---|---|---|
| Cells (requests) | 295 (310) | 295 (311) |
| Contradictions → generated tests | 4 | 0 |
| Findings | 4: H1 (other tenant reads an invoice via v1; v2 and the list deny), F1 (member reads internal notes via the export; the project page hides them), F2 (member reads another project's event by id; the event list hides it; AC:H), H2 (member deletes a project via v1; v2 refuses). With `--browser`, 5: also B1 (the activity page's event stream carries tenant A's invoices to tenant B; the invoice list doesn't) | **0** |
| Browser channel (`--browser`) | tenant A's invoice canary in tenant B's rendered DOM and event stream | only same-tenant sightings (members of tenant A seeing tenant A's invoices) |

Each discovered finding has the same CVSS vector as its hand-written counterpart. The other planted bugs (H3, F3–F6) aren't contradictions between doors; they need the lattice's later engines: policy learning, intent mining from the UI, and property-level experiments.

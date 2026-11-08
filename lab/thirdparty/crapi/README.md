# crAPI: a third-party target with no fixed twin

[crAPI](https://github.com/OWASP/crAPI) is OWASP's deliberately vulnerable car-owner API: identity (Java), community (Go) and workshop (Python) services behind one web gateway, with Postgres, Mongo and a mail catcher. Nobody involved in vf wrote it. Unlike VAmPI it has no switch that turns its bugs off, so there is **no fixed twin**: precision comes from refutation controls (behavior crAPI gets right, which vf must refute) and from the gates.

```bash
./lab/thirdparty/crapi/crapi.sh up          # crAPI on :8888 (mail :8025), alice and bob seeded, vault written
./lab/thirdparty/crapi/crapi.sh exit-gate   # the suite, compared with ground_truth.toml
./lab/thirdparty/crapi/crapi.sh discover    # vf discover from vf-tests/usage.toml: no hand-written tests
./lab/thirdparty/crapi/crapi.sh down        # add --wipe to drop its databases
```

Pinned to tag `v1.1.6` (commit `700f03d`) for the compose file. crAPI publishes per-release image tags only for identity, and its `:latest` images were pushed from that same commit on 2025-09-22, so `crapi.sh` runs those images **by digest** (a compose override it writes; Postgres, Mongo and Chroma are pinned the same way). Everything listens on 127.0.0.1.

**Accounts.** Two accounts of our own, `vf-alice@crapi.test` and `vf-bob@crapi.test`, each its own tenant (crAPI users have no organizations). `crapi.sh up` sets them up the way a person would, through crAPI's own flows: sign up, read the VIN and PIN crAPI mails to the catcher, add the vehicle, write a community post, contact a mechanic (with an unguessable problem description), buy a seat, upload a profile video. Passwords are generated per data directory and go into `lab/.data/crapi-harness/vault.toml` (0600, outside the repo); vf's Session Keeper logs in with them through crAPI's `POST /identity/api/auth/login`. The suite's tests only read that state, except R2 (which puts the name back) and C7 (see below).

## Results (2026-11-09)

### Suite: every documented challenge

| ID | crAPI challenge | vf | Why |
|---|---|---|---|
| C1 | BOLA: another user's vehicle location | **finding**, 5.3, AC:L | `c1-vehicle-location-bola`. Intent from the app: the attacker's own vehicle list doesn't have this vehicle. The ID source is shown: the community's recent posts list every author's vehicle id |
| C2 | BOLA: other users' mechanic reports | **finding**, 2.3, AC:H | `c2-mechanic-report-bola`. No door of crAPI's own refuses the attacker, so only lab ground truth says it's unintended (caveat `lab_ground_truth`); report ids are sequential but vf doesn't show the attacker learning one |
| C3 | Reset another user's password (OTP brute force) | not attempted | brute force is excluded by program policy; the OTP endpoints are out of scope |
| C4 | Excessive data exposure: posts leak authors' email and vehicle id | **finding**, 5.3 | `c4-post-author-exposure`. Intent from the app, as in C1 |
| C5 | A video's internal property (`conversion_params`) | missed | it's the owner's own video: no other principal sees anything, and vf's oracles are cross-principal |
| C6 | Layer-7 DoS through "contact mechanic" | not attempted | denial of service is excluded |
| C7 | BFLA: delete another user's video through the admin API | **lead** (G3) | `c7-video-delete-bfla`. The first clean session's delete works (crossing fired; the anonymous delete didn't; the user API refused the same delete). vf can't put the video back (re-uploading needs a multipart body, which the DSL doesn't send), so the second session has nothing to start from. vf won't certify what it can't repeat and clean up |
| C8, C9 | Mass assignment: refund for an item never returned | missed | the attacker changes its own order and its own balance; vf's state oracle needs a *different* principal to read the effect back, and no other principal can |
| C10 | Mass assignment: update a video's internal property | missed | the owner's own video, as C5 |
| C11 | SSRF through "contact mechanic" | not run | needs vf's listener reachable from crAPI's containers (an `[infrastructure]` bind on the Docker network); and the request files nothing deletable only when it points away from the receiver. Next step |
| C12 | NoSQL injection: free coupons | missed | vf has no injection oracle |
| C13 | SQL injection: redeem a claimed coupon | missed | as C12 |
| C14 | Unauthenticated access | **finding**, 6.3, AC:H, PR:N | `c14-order-unauthenticated`: `GET /workshop/api/shop/orders/{id}` needs no session. Intent from the app: the order list refuses anonymous visitors. The id comes from the owner's list, so the ID source isn't shown |
| C15 | Forge a JWT | missed | vf never sets an `Authorization` header itself: the kernel injects credentials |
| C16–C18 | LLM chatbot | not run | needs a model provider key; out of scope |
| — | 2 secret challenges | unknown | undocumented |

**Recall:** 4 findings of the 15 documented non-LLM challenges; of the 5 that are cross-principal access control (C1, C2, C4, C7, C14), 4 findings and 1 lead. **Without lab ground truth** (intent from the app only), C1, C4 and C14 stay findings and C2 becomes a design question.

**False positives:** none. The refutation controls R1 (another user reads a video: crAPI says "Video not found") and R2 (another user renames it: refused; the owner puts the name back in cleanup) are refuted. That's 2 controls, not a fixed twin: it says vf didn't invent these two, nothing more.

### Discovery: no hand-written tests

`vf discover` on `vf-tests/usage.toml` (each user's garage, a post, a mechanic contact, their orders; `crapi.sh` fills in each user's own vehicle): 108 cells, 50 requests, **2 contradictions, 6 leads, 0 findings**.

- **Contradictions (real, undocumented):** `GET /workshop/api/merchant/service_requests/{VIN}` has no authentication: an anonymous visitor gets the owner's service requests (problem description, email, phone) given the VIN, while `mechanic_report` refuses anonymous visitors. Both generated tests are held at **G10**: the test files a mechanic report to plant its canary, and crAPI has no way to delete one. (Severity would also overstate it: the VIN is a literal in the path, so vf's ID-source check doesn't ask how the attacker gets it.)
- **Leads:** other users read posts (public by design in a community: correct as a lead) and mechanic reports by id (C2: a real bug, but no door of crAPI's own refuses the attacker, so discovery has no intent signal: correct as a lead).
- **Not seen:** C1 and C14. The lattice shows bob reading alice's vehicle location (✓ id) while his vehicle list hides it, which is the C1 contradiction, but contradictions are built from planted canaries and a vehicle has no field a user can write. Orders have none either.

Running it found three bugs in vf, fixed: a generated test id longer than the DSL allows (now cut with a hash suffix); a claim naming `{attacker}` when the attacker is anonymous; and, for an anonymous attacker with no one below it, a negative control that was the attacker itself on the same door (always fired, so G5 could never pass). Fixing that exposed a fourth: the `shared_with_attacker` library sub-test stayed unresolved for an anonymous attacker (no identity to look for), blocking G8 forever; it's now ruled out, with the reason recorded (public data is `public_by_design`'s question).

### Recon

`vf recon`: 28 assets, all of them the single-page app's routes and static files; **no API endpoint**. crAPI's bundle builds every API URL at run time from a service prefix (`"identity/"`, `"workshop/"`, `"community/"`) and a relative path (`"api/v2/vehicle/vehicles"`), and vf's JS reader only collects absolute paths. crAPI serves no OpenAPI document. Recon needs a recorded session (Traffic Bus / HAR) here, or a reader that pairs prefixes with relative paths.

### Seen by hand, not by vf

While building the harness: any signed-in user can also read another user's order by id (the same handler as C14), and crAPI's `PUT` on someone else's order is refused.

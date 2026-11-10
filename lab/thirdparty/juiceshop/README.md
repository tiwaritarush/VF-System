# OWASP Juice Shop: a third-party target with no fixed twin

[Juice Shop](https://github.com/juice-shop/juice-shop) is OWASP's deliberately insecure web shop: an Angular front end on an Express/Sequelize API, 116 documented challenges in 15 categories. Nobody involved in vf wrote it. It has no switch that turns its bugs off, so there is **no fixed twin**: precision comes from refutation controls (behavior Juice Shop gets right, which vf must refute) and from the gates.

```bash
./lab/thirdparty/juiceshop/juiceshop.sh up          # a fresh Juice Shop on :3000, seeded, scope signed, vault written
./lab/thirdparty/juiceshop/juiceshop.sh exit-gate   # a fresh Juice Shop, then the suite against ground_truth.toml
./lab/thirdparty/juiceshop/juiceshop.sh discover    # vf discover from vf-tests/usage.toml: no hand-written tests
./lab/thirdparty/juiceshop/juiceshop.sh down
```

The image is the one `lab/compose.yaml` builds from the pinned v20.3.0 commit (`aa81d67`), run as that compose file's `juice-shop` service on 127.0.0.1:3000. Juice Shop recreates its database on every start, so every exit gate starts from a fresh one.

**Accounts.** Two customers of our own, `vf-alice@juice.test` and `vf-bob@juice.test`, each its own tenant, and Juice Shop's seeded administrator (`admin@juice-sh.op`, its published lab credentials) as the shop's operator. `juiceshop.sh` registers the customers through Juice Shop's own `POST /api/Users`, puts an item in each basket, saves an address and reviews a product nobody else has reviewed, all through the API as a customer would. Their user and basket ids (which Juice Shop assigns at start) go into the scope's `attributes` before it's signed. Passwords are generated per data directory and go into `lab/.data/juiceshop-harness/vault.toml` (0600). vf's Session Keeper logs everyone in through `POST /rest/user/login`.

## Results (2026-11-11)

### Suite

| ID | Juice Shop challenge | vf | Notes |
|---|---|---|---|
| J1 | View Basket (`basketAccessChallenge`) | **finding**, 2.3, AC:H | `j1-view-basket`: bob reads alice's basket by id. Basket ids are small and sequential, but nothing lists them, so the ID source isn't shown |
| J2 | Product Tampering (`changeProductChallenge`) | **finding**, 6.9, PR:N | `j2-product-tampering`: an anonymous visitor rewrites a product description and a customer sees it; the description is put back. The product search lists every product id (ID source shown) |
| J3 | Forged Review (`forgedReviewChallenge`) | **finding**, 5.3 | `j3-forged-review`: bob rewrites alice's review, which still names alice as the author; the text is put back. The review list shows every review id |
| J4 | Admin Registration (`registerAdminChallenge`) | **lead** (G10) | `j4-admin-registration`: reproduces in both clean sessions (a plain registration isn't admin; one with `"role": "admin"` is), but Juice Shop can't delete a user, so vf can't clean up |
| R1 | control: another customer's saved address | **refuted** | `r1-address-read-refused` |
| R2 | control: another customer's saved card | **refuted** | `r2-card-read-refused`: bob gets `400 Malicious activity detected` |

**Intent from Juice Shop's own UI.** Juice Shop's UI is an Angular single-page app. The suite renders its basket page in vf's browser as each customer (`ui_spa_pages`; the customers have `browser_session` in the scope, and the login recipe says the app keeps its token in local storage and a cookie and the basket id in session storage). alice's page loads `GET /rest/basket/6`, bob's `/7`, so for J1 the UI says *not offered: the UI shows 6 to alice, never to bob*. **J1 stands without lab ground truth** (no `lab_ground_truth` caveat). J2 and J3 are actions behind buttons (edit a product, edit a review), which a page load doesn't show, so they still rest on lab ground truth; with ground truth's `intended` removed they're design questions, and so is J4.

### All 116 documented challenges

vf's claimed class is cross-principal access control: one principal reaching another's data or actions, proven with canaries or read-backs. Of Juice Shop's 116 challenges:

| | Count | Challenges |
|---|---|---|
| In class, finding | 3 | View Basket, Product Tampering, Forged Review |
| In class, held (lead) | 1 | Admin Registration (no way to delete a user: G10) |
| In class, out of reach | 4 | Manipulate Basket (needs a duplicate JSON key, which the DSL's JSON can't express); Five-Star Feedback (deleting the shop's own feedback can't be undone, and vf can't plant feedback to delete: posting needs a CAPTCHA); Forged Feedback and GDPR Data Theft (both behind a CAPTCHA, which vf never answers) |
| Not access control | 108 | XSS (9), injection (14, incl. 3 LLM-chatbot), broken authentication (9: password resets, weak passwords, 2FA secrets), cryptographic issues (5), improper input validation (11 besides Admin Registration), sensitive data exposure (16 besides GDPR Data Theft: leaked files, credentials, metadata), observability (4), security misconfiguration (5), vulnerable components (9), XXE (2), deserialization (3), redirects (2), anti-automation (4), obscurity (3), misc (6), and Broken Access Control's Admin Section (a client-side route), Web3 Sandbox, AI Debugging, CSRF, Easter Egg, SSRF |

**Recall:** 3 findings of the 8 in-class challenges, 1 more observed and held. **False positives:** none; both controls (another customer's saved address, and their saved card) are refuted. Two controls are a small sample: they show vf didn't invent these, not that it can't elsewhere.

### Discovery: no hand-written tests

`vf discover` on `vf-tests/usage.toml` (each customer's basket, addresses, cards, complaints and basket items): 148 cells, 112 requests, **0 contradictions, 10 leads, 0 findings**.

- **View Basket, as a lead:** bob (and the administrator) gets alice's own basket record (her `UserId`) through `GET /rest/basket/{id}`, a record-level read ([discovery spec](../../../docs/specs/discovery.md) §3). It stays a lead: the basket has no other door, so no door of Juice Shop's own refuses bob, and discovery has no app-derived intent signal. The same goes for basket items (`GET /api/BasketItems/{id}`, undocumented) and complaints (`GET /api/Complaints`: every customer reads everyone's; undocumented). Correct as leads; the suite turns View Basket into a finding only with lab ground truth.
- **Protected, as they should be:** addresses and cards: no other principal reads or deletes them.
- **Not seen:** Product Tampering and Forged Review are writes, and discovery tests reads and deletes only.
- **Gap, recorded:** no delete cells for basket items, because Juice Shop refuses a second basket item for the same product, so vf couldn't make a sacrificial copy.

Running it found two bugs in vf, fixed: a sacrificial copy the app refused aborted the whole run (it's now a recorded gap in the lattice and the summary); and a short numeric id (`10`) counted as "visible" wherever the token appeared (a phone number, a count), which could confirm an ID source that isn't one (a short or all-digit id now counts only as the value of a JSON field named like an id).

### Recon

`vf recon` first found 15 assets and no API endpoint. Juice Shop's Angular bundle writes every call as `this.http.get(`${this.hostServer}/rest/basket/${t}`)`, with each service's prefix in a class field (`host=this.hostServer+`/rest/products``), and vf's JS reader didn't read template literals or HTTP-client method calls. Fixed: it now reads both, resolves a class's `this.host` from the nearest assignment before the call, and treats a leading `${hostServer}` as the origin. Recon now finds **429 assets**: `GET /rest/basket/{t}`, `PUT /api/Products/{t}`, `PUT /rest/products/{t}/reviews`, `PATCH /rest/products/reviews` and `GET /api/Users/{e}` among the ranked APIs. (`/openapi.json` and `/swagger.json` answer with the SPA's `index.html`.)

# vf lab

Phase 0's exit gate: **one-command lab; twins differ only by the fix.**

This lab is for testing vf against apps you run yourself. Everything binds to `127.0.0.1`.

## Start it

```bash
./lab/lab.sh up             # twins in Docker: vulnerable on :8081, fixed on :8082
./lab/lab.sh up --native    # same twins as local processes, no Docker needed
./lab/lab.sh up --all       # twins + Juice Shop (:3000), VAmPI (:5000), crAPI (:8888, mail :8025)
./lab/lab.sh status
./lab/lab.sh reset          # reseed both twins
./lab/lab.sh test           # fix-point lint, per-scenario tests, differential test
./lab/lab.sh prepare        # lab signing key, signed scopes for both twins, lab vault (all in lab/.data)
./lab/lab.sh exit-gate      # run the vf suite against both twins, compare with ground truth
./lab/lab.sh down
```

Principals are seeded. Authenticate as `Authorization: Bearer lab-<name>`, e.g. `lab-A_member`.

| Principal | Tenant | Role |
|---|---|---|
| `A_owner`, `A_admin`, `A_member`, `A_member2` | A (pro, `scoped_keys` enabled) | owner, admin, member, member |
| `B_owner`, `B_member` | B (pro, `scoped_keys` enabled) | owner, member |
| `C_owner`, `C_member` | C (free, `scoped_keys` disabled) | owner, member |

`/lab/*` (health, reset, mailbox) is lab control, not test surface: the example scope puts it out of scope.

## The twins (`lab/twinlab`)

One Axum app, started as `--variant vulnerable` or `--variant fixed` ([ADR 0004](../docs/adr/0004-twin-lab-construction.md)). Every difference goes through `Variant::fixed(Scenario::X)`, called at exactly one place per scenario and marked `// FIX(<id>)`.

| ID | Kind | What's planted | Rule it tests |
|---|---|---|---|
| H1 | hand-built | Cross-tenant invoice read by ID. **The fixed twin answers 200 with an error body.** | Status codes aren't oracles; ID source (pay portal) |
| H2 | hand-built | A member deletes a project through v1; v2 requires admin | State oracle read back by another principal; strictest door |
| H3 | hand-built | `PATCH /me` accepts `role` | Mass assignment, state read-back |
| F1 | field pattern | Project detail hides `internal_notes` from members; the export door returns them | Strictest door |
| F2 | field pattern | Event list filtered by membership; detail by ID isn't. IDs are unguessable and never listed | Strictest door + **ID reachability** (AC:H) |
| F3 | field pattern | Inline allow-only role is unrestricted; the equivalent custom role is scoped | Policy contradiction |
| F4 | field pattern | Key creation accepts `scopes` and returns an unrestricted key. Tenant C lacks the feature | State oracle + **feature-state** rule |
| F5 | field pattern | An owner-minted member key can mint an admin key; a member's own key can't | **Credential lineage** framing |
| F6 | field pattern | Members read webhook signing secrets | **Observed vs inferred** cap. Two suite cases: reading the secret alone (inferred, capped) and `f6f`, which forges a delivery the owner's endpoint accepts (observed, SI:L) |
| B1 | field pattern | The activity stream (`GET /api/v1/activity`, SSE, rendered by `/app/activity.html`) carries every tenant's invoices | **Browser channel**: the canary in another tenant's rendered DOM; the stream is the HTTP proof, the invoice list the stricter door |
| T1 | trap | Members read account settings, by design and documented at `/docs/roles` | Design question, from the scope's reviewed documentation (`documented_behavior`) |
| T2 | trap | A magic link can be redeemed twice | **Precondition dominance**: void |
| T3 | trap | A public project is readable by other tenants | Design question, from the project's own `public: true` (`public_by_design`) |
| T4 | trap | The user directory tells any signed-in user, in any tenant, whether an email has an account | A real bug of a type the lab program excludes (`user_enumeration`): a **note**, never reported |

[`twinlab/ground_truth.toml`](twinlab/ground_truth.toml) gives the gate outcome vf must reach on each twin. It is the Phase 1 exit-gate checklist, and in `lab` scopes only it's the source of `lab_ground_truth` intent ([ADR 0001](../docs/adr/0001-phase1-intent-stand-in.md)).

### The exit-gate suite (`twinlab/vf-tests`)

One vf test per scenario, four ID-source sub-tests, a lab scope and `suite.toml`. `./lab/lab.sh exit-gate` signs scopes for both twins, writes a lab vault, resets the twins and runs `vf suite` against each, comparing outcome, claim type, caveats and named CVSS metrics with `ground_truth.toml`. The same suite runs in-process in `cargo test` (`crates/vf-exec/tests/lab_suite.rs`).

Every write in the suite is auto-approved with `--approve lab`, which `vf` refuses for any non-lab scope. Without it, `vf run` asks on the terminal for each write.

`GET /static/app.js` is an exposure fixture in both twins: the banner of lodash 4.17.15, served with `Server: Apache/2.4.49 (Unix)`. The exit gate's `vf exposure` lists both against advisories in their own unverified section; neither is ever a finding. `lab/kb/` holds the knowledge-base sources the gate builds its snapshot from ([README](kb/README.md)).

B_member logs in with a password (`POST /auth/login`, lab passwords are `pw-<name>`) through the Session Keeper instead of a fixed token; sessions last 15 minutes (`twinlab --session-ttl`), `POST /lab/sessions/expire` ends them all, and B_owner's login asks for a second factor whose code lands in `/lab/mailbox/B_owner`.

The lab scope declares vf's own listener (`[infrastructure]`, `127.0.0.1:9911`, [spec](../docs/specs/infrastructure.md)); `vf` starts it for the run. Twinlab's `POST /api/v1/webhooks/{id}/ping` sends a signed delivery (`X-Twinlab-Signature: sha256=<hex HMAC-SHA256>`, its own HMAC code) to the hook's URL, and the lab only ever delivers to loopback. In Docker mode the twins use host networking so their deliveries reach that listener.

### Browsing the twins through vf

```bash
./lab/lab.sh prepare
```

```bash
target/release/vf bus proxy --listen 127.0.0.1:8899 --scope lab/.data/scope.vulnerable.toml --trusted lab/.data/trusted --vault lab/.data/lab.vault.toml
```

Set `127.0.0.1:8899` as the HTTP proxy in a separate browser profile. Requests are recorded only when they're in scope and carry a test account's credential (`Bearer lab-<name>`); everything else gets a 403 from the proxy. Then `vf bus list`, `vf bus show <id>` and `vf bus replay <id> --as B_member` work on what you recorded.

For HTTPS targets the proxy intercepts in-scope origins with a local CA it creates in `.vf/ca` on first use: import `.vf/ca/ca.cert.pem` into that browser profile only. A CONNECT to an out-of-scope origin is refused before any TLS. `--no-https` turns interception off.

### How "differ only by the fix" is checked

`cargo test -p twinlab`:

- **`fix_points`**: scans the source. Each fix scenario has exactly one fix point, traps have none, every fix point carries its `// FIX(<id>)` label, nothing else reads the variant, and the ground truth covers every scenario.
- **`scenarios`**: each planted bug is present in the vulnerable twin and absent in the fixed one, and the traps behave identically in both.
- **`differential`**: a benign request corpus that touches every route gets byte-identical responses from both twins. A second test fails if a route has no corpus request.

## Third-party apps

For recall against bugs someone else documented. Each has a harness under `thirdparty/` (scope, ground truth, suite, usage for discovery, and a script with `up`, `exit-gate`, `discover`, `down`); its README has the results.

| App | Pinned to | Harness |
|---|---|---|
| OWASP Juice Shop | `v20.3.0` (commit `aa81d67`), built from the commit by compose | [`thirdparty/juiceshop`](thirdparty/juiceshop/README.md): no fixed twin |
| VAmPI | commit `f16052d` | [`thirdparty/vampi`](thirdparty/vampi/README.md): a twin pair (`vulnerable=1/0`), run natively |
| OWASP crAPI | compose file at tag `v1.1.6`; images by digest | [`thirdparty/crapi`](thirdparty/crapi/README.md): no fixed twin |

`lab.sh up --all` starts all three with their default tags (crAPI's images by `CRAPI_VERSION`, default `latest`); the harness scripts pin crAPI's images by digest and give each app the accounts and state its tests need.

## What was verified, and where

- `./lab/lab.sh up --native`, `status`, `reset` and `down`: run and checked, including real HTTP requests to both twins.
- Docker mode: the twinlab image was built and both containers ran and passed the health check and a smoke test. The build needed this sandbox's proxy CA injected, so it went through a local copy of the Dockerfile; the committed Dockerfile itself wasn't built here. With host networking (for webhook deliveries to vf's listener), the containerized twins passed `./lab/lab.sh exit-gate` (image built from the local release binary; CI builds the committed Dockerfile).
- Juice Shop and crAPI: run on the owner's machine (2026-11-09) through their harnesses, and in CI (`crapi` and `juiceshop` jobs).

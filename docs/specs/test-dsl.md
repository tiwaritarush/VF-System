# Spec: test DSL (`vf.test/1`)

One declarative format for hand-written tests, Skeptic sub-tests and Technique Library templates. Models draft it too, so it is **data with a schema, not a programming language**: no loops, no conditionals, no expressions, no raw hosts, no raw credentials. The executor turns each step into an `ArmedRequest` through the policy kernel, so a DSL file can never reach anything the scope doesn't allow.

Example: [`examples/bola-invoice-read.vft.toml`](examples/bola-invoice-read.vft.toml). Reference parser and static checks: `vf-core::dsl`. ([ADR 0003](../adr/0003-dsl-is-data.md) records why it's data, not code.)

## 1. Syntax

- Canonical syntax: TOML, extension `.vft.toml`. Written by people.
- JSON with the same structure is accepted. Models emit JSON.
- Both parse into the same types. Unknown fields are errors.

## 2. Layout

```toml
format = "vf.test/1"

[test]        # what is claimed (becomes EvidenceSet.candidate)
[params]      # typed parameters; bound for a concrete test, open for a template
[canaries]    # canary labels this test plants
[[step]]      # ordered steps, at most 64
[impact]      # declared impact; the executor checks it against what fired
[replay]      # how many clean sessions and attempts
[subtest]     # only when test.kind = "subtest"
[[receiver]]  # stand-ins for the victim's systems on vf's listener (§7a)
```

## 3. `[test]`

| Field | Type | Rule |
|---|---|---|
| `id` | string | `[a-z0-9.\-]{3,96}` |
| `kind` | `test`, `subtest`, `template` | |
| `title` | string | |
| `oracle_class` | string | e.g. `canary_cross_principal`, `state_cross_principal` |
| `vuln_type` | string | e.g. `bola`, `bfla`, `mass_assignment`. Matched against excluded types (G9) |
| `claim` | string | One sentence. Placeholders allowed |
| `attacker` | `{ kind, principal }` | `kind` from the attacker-model menu |
| `victim` | principal | Optional |
| `asset` | `{ resource, owner }` | |
| `control` | string | Optional. Feature name of the control claimed to be bypassed |
| `preconditions` | list of capabilities | Default `["internet", "own_account"]` (`["internet"]` for anonymous) |
| `claimed` | authority string | e.g. `read:invoice@{owner}` |

## 4. `[params]`

```toml
[params]
owner    = { type = "principal", value = "A_member" }
attacker = { type = "principal", value = "B_member" }
api      = { type = "door",      value = "invoices-rest" }
```

Types: `principal`, `door`, `string`, `integer`. A `template` leaves `value` out, and binding fills it from the Asset Graph and scope. A `subtest` may leave values out too; they're bound from the parent candidate when it runs: first from the parent's parameters and captures with the same name, then from the built-ins `owner_tenant` and `attacker_tenant` (the tenants of the candidate's asset owner and attacker, from the scope). A sub-test parameter's `value` may itself hold placeholders resolved against the parent, e.g. `value = "{canary:title}"` for an ID the parent planted as a canary. A `test` must bind every parameter. `anonymous` is a built-in principal and needs no parameter.

## 5. Placeholders

- `{name}` → a parameter, or a value captured by an **earlier** step.
- `{canary:label}` → a fresh canary for the label (§8).
- `{oob.token}`, `{oob.url}`, `{oob.host}`, `{oob.mail}`, `{oob.hook.<receiver>}` → this session's addresses on vf's listener (§7a). A parameter can't be named `oob`.
- `{{` and `}}` → literal braces.
- Placeholders are allowed in `claim`, `path`, `query` values, `json` string values and `headers` values. Nowhere else.

## 6. `[[step]]`

| Field | Type | Rule |
|---|---|---|
| `id` | string | Unique in the file |
| `role` | see below | |
| `as` | principal | A parameter or `anonymous`. The kernel injects that principal's credentials; the test never sees them |
| `door` | door | A parameter of type `door`. Its `base` comes from the scope |
| `method` | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` | |
| `path` | string | Relative to the door's base. Must start with `/`. Absolute URLs are rejected |
| `query` | table of string | Optional |
| `headers` | table of string | Optional. `authorization`, `cookie`, `host` and `proxy-*` are rejected |
| `json` | any TOML/JSON value | Optional request body |
| `write` | bool | **Required `true`** for `POST`, `PUT`, `PATCH`, `DELETE`. Also set it on a safe method that changes state anyway (an app that resets on `GET`): the kernel asks for per-action approval whenever `write` is true |
| `capture` | table name → path | Values to capture from the JSON response. Path subset: `$.a.b`, `$.a[0].b` |
| `require` | `{ status = [..] }` | A **precondition**, not an oracle. If it fails the run is a `Lead` (inconclusive), never a refutation and never a finding |
| `expect` | oracle (§7) | Required for every role except `setup` and `cleanup` |
| `sign` | `{ scheme = "hmac_sha256", key, header, prefix }` | Optional, only on a door of kind `infrastructure`: adds `header: prefix + hex(HMAC-SHA256(key, exact body bytes))`. Needs a `json` body. The header can't be `authorization`, `cookie`, `host`, `content-type` or `proxy-*` |
| `rotates` | canary label | Only on `cleanup`: this step rotates that credential canary (§8) |
| `ok_if` | `fired`, `not_fired` | Required on `cleanup_check`, nowhere else |
| `via` | door | Only on `intent_door`: the door whose policy the step checks when it reads the result back through another (a delete tried through `/v2`, read back through `/v1`); the intent signal names it |
| `retry` | 0–3 | Only on `cleanup` and `cleanup_check`: try again this many times if it doesn't succeed (cleanup must be idempotent); every attempt is ledgered |

**Roles** say what a step's oracle means. The oracle always measures "was the protected data or action observed"; the role decides whether firing is good or bad.

| Role | Count | Becomes | Expected for a finding |
|---|---|---|---|
| `setup` | any | — | — |
| `attack` | exactly 1 in a `state_cross_principal` test, before `crossing` | — (a write with no `expect`; the `crossing` read-back judges it) | — |
| `negative_attack` | at most 1, before `negative_control` | — (the same write attempted by the negative-control principal) | — |
| `baseline` | exactly 1 in a `test` | `oracles.baseline` | fires (owner sees it) |
| `crossing` | exactly 1 in a `test` | `oracles.crossing` | fires (attacker sees it) |
| `negative_control` | exactly 1 in a `test` | `oracles.negative_control` | does **not** fire |
| `intent_door` | any | `intent: strictest_door { door, denied = !fired }` | does not fire (the stricter door denies) |
| `breadth` | any | allows `high` impact (§9) | fires |
| `probe` | ≥ 1 in a `subtest` | sub-test result (§10) | — |
| `impact_baseline` | any, before the `impact` steps; needs an `impact` step | the impact channel works for the legitimate party (e.g. the app's genuine delivery verifies at the owner's endpoint) | fires |
| `impact` | any, after the `crossing`; runs only in sessions where the crossing fired | `impact.exercised`; with `level = "observed"`, the level stands only if every impact step fired in every session it ran in and every `impact_baseline` fired (§9) | fires (the consequence happened) |
| `cleanup` | any | `cleanup.verified` (every cleanup `require` passed) | — |
| `cleanup_check` | any, after a `cleanup` step | `cleanup.verified` also needs its oracle to match `ok_if` (e.g. the leaked secret no longer signs) | matches `ok_if` |

Cleanup and cleanup_check steps run together in file order after everything else, even after a stop.

## 7. Oracles

```toml
expect = { oracle = "canary_present", canary = "note" }
expect = { oracle = "value_present", value = "{invoice_id}" }
expect = { oracle = "exact_value", json_path = "$.role", equals = "admin" }
```

| Oracle | Fires when | Phase |
|---|---|---|
| `canary_present` | The labeled canary appears anywhere in the response headers or body (case-insensitive) | 1 |
| `value_present` | A captured value appears in the response body as a **whole token** (not inside a longer run of letters and digits: `1007` doesn't match `10070`) | 1 |
| `exact_value` | The JSON value at `json_path` equals `equals` exactly | 1 |
| `canary_absent` | The object that carried the canary is gone: a definitive answer about it (2xx, 404 or 410) without the canary. Only in `state_cross_principal` tests, never in a baseline; an error or auth failure never counts | 3 |
| `record_present` | Some JSON object in the response, at any depth, has **every** field in `fields` with exactly that value (string values may hold placeholders). Placeholders and captures are strings, so a wanted string also matches a JSON number whose text is exactly that string (`"25"` matches `25`, not `250` or `25.0`); nothing else is converted: `{ oracle = "record_present", fields = { username = "{canary:u}", admin = true } }` | 1 |
| `oob_callback` | vf's listener received something for **this session's token** carrying the canary: an HTTP callback, a DNS query, a mail, or a delivery to a receiver. A delivery to a verifying receiver counts only if its signature verified (one that didn't settles it as not fired). Waits up to 3 s | 2 |
| `browser_beacon` | A real browser executed the beacon for the canary | 3 |

**There is no status-code oracle.** A step that only checks `require.status` proves nothing.

A state change is not a separate oracle. In a `state_cross_principal` test, the `attack` step writes as the attacker, and the `crossing` step reads the result back as a **different** principal with `exact_value` or `canary_present`. The static check enforces that the `crossing` step's `as` differs from the `attack` step's `as`.

## 7a. vf's listener: placeholders and receivers

Each session gets a run token ([infrastructure spec](infrastructure.md) §2). With the scope's `[infrastructure]`:

| Placeholder | Value |
|---|---|
| `{oob.token}` | the token, for paths on an `infrastructure` door: `path = "/h/{oob.token}/owner-endpoint"` |
| `{oob.url}` | `<public_base>/c/<token>`: a callback URL to plant in the target (SSRF, link previews, webhooks) |
| `{oob.host}` | `<token>.<zone>`: a name whose lookup is recorded |
| `{oob.mail}` | `<token>@<domain>`: an inbox |
| `{oob.hook.<id>}` | `<public_base>/h/<token>/<id>`: the URL of receiver `<id>` |

```toml
[[receiver]]
id = "owner-endpoint"
verify = { scheme = "hmac_sha256", key = "{canary:secret}", header = "X-Twinlab-Signature", prefix = "sha256=" }
```

A receiver stands in for a system the victim owns. `verify.key` may use parameters and canaries only (it's resolved before the first step). The twin lab's `f6f-forged-delivery.vft.toml` is the worked example: the owner points the webhook at the receiver, a genuine delivery verifies (`impact_baseline`), the member reads the secret (`crossing`) and signs a forged delivery with it (`impact`, `sign = { key = "{leaked}" … }`), and cleanup rotates the secret and checks that the app's next delivery no longer verifies under the leaked one (`cleanup_check`, `ok_if = "not_fired"`).

## 8. Canaries

```toml
[canaries]
note = { owner = "{owner}", field = "invoice.note" }
```

- Format: `vfc` followed by 16 characters of lowercase base32 (`a-z`, `2-7`): 80 bits, e.g. `vfc7k2qxm4fz9...`. Letters and digits only, so they survive HTML escaping, URL encoding and case folding.
- Value: the first 10 bytes of `HMAC-SHA256(campaign_key, owner | field | run_id | label)`, base32-encoded. Unguessable without the campaign key, and the same run regenerates the same canary for replay.
- The registry records `canary → (owner, field, run_id, step)`. Finding a canary in a response served to someone other than its owner is the cross-principal signal.
- `credential = true` marks a canary that is a credential (`secret = { owner = "{owner}", field = "webhook.signing_secret", credential = true }`). If a `crossing` or `impact` oracle fires on it, the attacker obtained it, and the finding is held (G11) unless a cleanup step with `rotates = "secret"` succeeded in every session.

## 9. `[impact]`

```toml
[impact]
level = "observed"         # observed | inferred
confidentiality = "low"    # none | low | high
integrity = "none"
availability = "none"
subsequent = { confidentiality = "none", integrity = "none", availability = "none" }
```

The executor, not the author, has the last word:

- `level = "observed"` stands only if the `crossing` step fired. If it didn't, the test is `Refuted` anyway.
- A test that reads a capability without exercising it (e.g. reads a signing secret) must declare `inferred`. The static check rejects `observed` with a non-`none` `subsequent` unless a step exercised that subsequent system.
- `high` on any axis requires a `breadth` step that fired. Otherwise it's lowered to `low`.
- With `impact` steps, `observed` has to be earned: every impact step fired in every session it ran in, and every `impact_baseline` fired. Otherwise the level drops to `inferred` (and the severity caps with it). A test with impact steps must declare `observed`.
- Subsequent-system impact counts only through an `impact` step whose `oob_callback` or `browser_beacon` oracle fired (`impact.exercised`).
- `boundary_only` can't be declared. It's what the executor records when only `require` checks passed.

## 10. `[subtest]`

```toml
[test]
kind = "subtest"

[subtest]
limitation = "id_source_unknown"     # from the evidence spec §3
kind = "precondition_probe"          # dsl_experiment | precondition_probe | intent_lookup
confirmed_if = "not_fired"           # fired | not_fired
```

A sub-test's `probe` steps are run once, in the first clean session, **after the parent's `setup` and `baseline` steps and before its first attack, crossing or negative step**: a sub-test asks what holds before the attacker acts (an ID-source probe run after a delete would find nothing). If **all** probe oracles match `confirmed_if`, the limitation is confirmed; otherwise it's ruled out. Example: the ID-source probe has the attacker list invoices through another door with `value_present = "{invoice_id}"`. If it doesn't fire, the attacker has no demonstrated way to learn the ID, so `id_source_unknown` is confirmed.

`intent_lookup` sub-tests have no steps. They name a deterministic lookup instead:

```toml
[subtest]
limitation = "documented_behavior"
kind = "intent_lookup"
lookup = { source = "kb", key = "role-semantics:member:account-settings" }
```

## 11. `[replay]`

```toml
[replay]
clean_sessions = 2       # >= 2 for a test (G7)
attempts = 1             # 1–200; > 1 measures practicality (success rate)
timing_window_required = false
```

## 12. Static checks

Run at parse time, all reported together with the field path:

- every placeholder resolves; captures are used only after the step that captures them;
- the role counts in §6 hold for the test kind;
- every step has `expect` except `setup`, `cleanup`, `attack` and `negative_attack`, which must not have one;
- `write = true` on every state-changing method;
- no forbidden headers, no absolute URLs in `path`;
- all parameters bound unless `kind` is `template`, or `subtest` (a sub-test is bound from its parent candidate at run time);
- `[subtest]` present if and only if `kind = "subtest"`;
- receivers: unique ids; `{oob.hook.<id>}` names a declared receiver; `sign` and `verify` headers allowed, keys resolvable, `sign` only with a `json` body;
- `impact` after the `crossing`, `impact_baseline` before the `impact` steps, `cleanup_check` after a `cleanup` step, `ok_if` exactly on `cleanup_check`, `rotates` only on `cleanup` and only for a `credential` canary; no impact roles in a sub-test;
- limits: ≤ 64 steps, `attempts` 1–200, `clean_sessions` 2–10 for a `test` and 1–10 otherwise.

Checks against a scope (`validate_against(scope)`): every principal and door exists, and every door's base is in scope; a test that uses vf's listener needs `[infrastructure]`; `sign` only on a step whose door is `kind = "infrastructure"`.

# Spec: scope file (`vf.scope/1`)

The scope file is the only thing that authorizes vf to send traffic. It is written by you, signed by you, and read by the policy kernel (`vf-policy`). Nothing in it is ever set by a model.

Example: [`examples/scope.lab.toml`](examples/scope.lab.toml).

## 1. Format and signing

- TOML, UTF-8, file extension `.scope.toml`.
- Signed with Ed25519. The signature is a **detached** file next to it, `<name>.scope.toml.sig`, containing the hex-encoded 64-byte signature over the **exact file bytes**. No canonicalization: changing one byte, including whitespace, invalidates it.
- The public key that verifies it is listed in the operator's local trust file (`~/.config/vf/trusted_keys`, one hex key per line). The private key lives in the OS keychain.
- `vf scope sign <file>` and `vf scope verify <file>` do this. The kernel refuses an unsigned or badly signed scope.

## 2. Top-level layout

```toml
format = "vf.scope/1"

[scope]          # identity, environment, authorization, validity
[[scope.in]]     # in-scope rules (one or more)
[[scope.out]]    # out-of-scope rules (zero or more); out always wins
[policy]         # program policy: excluded types, capability classes, write rules
[limits]         # rate and budget limits
[roles]          # the app's role names, highest first
[[principal]]    # test principals (one or more)
[[account]]      # per-tenant account state: plan + features (one or more)
[[door]]         # known doors to resources (zero or more; recon adds more later)
[infrastructure] # vf's own listener: callbacks, webhook receivers, DNS, mail (optional)
```

## 3. Fields

### `[scope]`

| Field | Type | Rule |
|---|---|---|
| `id` | string | `[a-z0-9-]{3,64}` |
| `environment` | `"lab"` or `"authorized"` | See §4. Controls whether lab-only evidence is accepted |
| `program` | string | Free text, the program or engagement name |
| `authorization.document` | string | Path or URL of the written authorization |
| `authorization.sha256` | hex string | Hash of that document; `vf scope verify --check-authorization` checks it when the path is local |
| `authorization.granted_by` | string | Who granted it |
| `valid_from`, `valid_until` | RFC 3339 datetime | `valid_from < valid_until`; arming outside the window is refused |

### `[[scope.in]]` and `[[scope.out]]`

Each rule has exactly one of:

- `host = "api.example.com"`: exact host match (case-insensitive).
- `host = "*.example.com"`: any subdomain at any depth, **not** the apex. Add the apex as its own rule if it's in scope.
- `url = "https://example.com/app/"`: scheme + host + port + path prefix. The prefix matches on path segment boundaries (`/app/` matches `/app/x`, not `/apple`).

Optional on `host` rules: `ports = [443, 8443]` (default: the scheme's default port only). A `url` rule carries its port in the URL, and `ports` on it is an error. Optional on every rule: `note`.

Evaluation: a URL is in scope if **at least one** `in` rule matches **and no** `out` rule matches. This is checked on every request, again after DNS resolution (the resolved IP must not be a loopback/link-local/metadata address unless `environment = "lab"`), and again on every redirect hop.

### `[policy]`

| Field | Type | Default | Rule |
|---|---|---|---|
| `allow_classes` | list of `C0`–`C4` | `["C0","C1"]` | `C5` is rejected at parse time. `C4` also requires `allow_high_risk = true` |
| `allow_high_risk` | bool | `false` | Only meaningful with `C4` |
| `writes` | `"per_action_approval"` | same | The only value in v1. Reserved for later policies |
| `excluded_types` | list of strings | built-in list | Merged with the built-in exclusions (self-XSS, logout CSRF, missing headers without impact, rate limiting without impact, clickjacking on non-sensitive pages, version disclosure). Matching types become notes, never findings |
| `rating_scale` | `"cvss4"`, `"vrt"` or both | `["cvss4"]` | Which scales the report uses |

### `[limits]`

| Field | Type | Default |
|---|---|---|
| `requests_per_second` | number > 0 | `2` |
| `max_requests` | integer > 0 | `5000` per armed window |
| `halt_on_error_rate` | 0–1 | `0.2` (5xx share over the last 50 responses) |
| `max_arming_hours` | integer 1–24 | `8` |

### `[roles]`

| Field | Type | Rule |
|---|---|---|
| `order` | list of strings | The app's roles, **highest first**, e.g. `["owner", "admin", "member"]`. `anonymous` is implicitly the lowest. Every principal's `role` and `lineage.authority` must be in this list or be `anonymous` |

The credential-lineage rule compares roles with this order.

### `[[principal]]`

A test account **you own**. Secrets are never in this file.

| Field | Type | Rule |
|---|---|---|
| `name` | string | Unique. `[A-Za-z0-9_]{1,32}`. This is the only thing a model ever sees |
| `tenant` | string | Must match an `[[account]]` `tenant`, or be `"none"` for anonymous |
| `role` | string | The app's role name, e.g. `owner`, `admin`, `member`, `anonymous` |
| `attacker_roles` | list | Which attacker-model rows this principal can play: `anonymous`, `other_tenant`, `low_privilege_member`, `victim` |
| `auth.kind` | `"none"`, `"bearer"`, `"cookie"`, `"basic"` | |
| `auth.vault_ref` | string | `vf://<scope-id>/<name>`. Required unless `kind = "none"` |
| `auth.login` | string | Optional. A `[[login]]` recipe id: the Session Keeper logs the principal in (§ below) and `kind` (`bearer` or `cookie`) is the session it gets. The vault entry is then `username` + `password` |
| `lineage.created_by` | string | `"self_signup"`, `"operator"`, or `"principal:<name>"`. Who created **this credential**: an invited user who set their own password is `self_signup`; an API key minted by the owner is `principal:<owner>` |
| `lineage.authority` | string | The role whose authority created this credential |

`attributes` (optional table of strings): the principal's identity **in the app**, e.g. `{ username = "alice", user_id = "1042" }`. Tests refer to it as `{attacker.username}`, so a test (and a PCF replayed by someone else, with their own principals) never confuses vf's principal name with the app's identifiers. Identifiers only: names that look like credentials (`password`, `token`, `secret`, `cookie`, `api_key`, `session`) are rejected.

**Credential lineage is mandatory.** The attacker-model gate (G2) reads it. If `created_by` is another principal whose role is higher than this principal's role, any finding using this principal as the attacker is reframed as **delegated-authority behavior** naming that creator. In Phase 1 you fill this in by hand. R1 (Phase 3c) checks it automatically.

### `[[login]]`: Session Keeper recipes

How a principal with `auth.login` gets a session ([spec](session-keeper.md)). Declared here so the signature covers it: the kernel arms exactly this request without per-action approval.

```toml
[[login]]
id = "password"
door = "auth"
method = "POST"
path = "/login"
json = { username = "{login.username}", password = "{login.password}" }
token = "$.token"                 # bearer sessions: where the token is (or cookie = "sid" for cookie sessions)
expires_in = "$.expires_in"       # optional: the lifetime in seconds
mfa = { challenge = "$.mfa_challenge", path = "/login/mfa", json = { challenge = "{login.challenge}", code = "{login.code}" } }
```

| Field | Rule |
|---|---|
| `id` | Unique `[a-z0-9-]{1,32}` |
| `door` | A door id; not `infrastructure` |
| `method`, `path` | Fixed: no placeholders in the path |
| `json` | Only `{login.username}` and `{login.password}`, filled from the vault when the request is sent; the kernel and the ledger see them unfilled |
| `token` / `cookie` | Exactly one: the JSON path of a bearer token, or the `Set-Cookie` name of a session cookie |
| `mfa` | Optional second factor: if the first response has `challenge`, a person supplies the code (`{login.code}`); vf never answers it |
| `browser` | Optional, for single-page apps that keep the session in the page: `local_storage`, `session_storage` and `cookies`, each key → a JSON path into the login response (what the app's own login code would store). Used only for principals with `browser_session` |

**`browser_session`** (optional on `[[principal]]`, default `false`): vf's automated browser may hold this principal's session while it renders a page, so a single-page app's UI shows what it offers that principal. It needs `auth.login` with a recipe that has `browser`. The session goes only into that render's throwaway browser profile (it's deleted afterwards), the proxy lets the page send no credential but that principal's own (and strips it, sending the kernel's), every request still goes through the kernel, and writes are refused. Use it for test accounts only, like every principal.

```toml
[[principal]]
name = "alice"
auth = { kind = "bearer", vault_ref = "vf://shop/alice", login = "shop" }
browser_session = true

[login.browser]                                  # on the [[login]] "shop" recipe
local_storage = { token = "$.authentication.token" }
session_storage = { bid = "$.authentication.bid" }
```

### `[documentation]`

What the app's documentation allows, as reviewed for this campaign. The `documented_behavior` library sub-test looks every candidate up here ([ADR 0005](../adr/0005-library-v1-subtests.md)). Without this section that sub-test doesn't run, and G8 holds every finding as a lead: declare the review even if the docs allow nothing.

```toml
[documentation]
reviewed = ["https://docs.example.com/roles"]

[[documentation.statement]]
id = "members-see-account-settings"
source = "https://docs.example.com/roles"
quote = "Members can view account settings (billing contact, SSO status, retention)."
allows = { attacker_role = "member", claimed = "read:settings@*" }
```

| Field | Rule |
|---|---|
| `reviewed` | At least one source |
| `statement.source` | One of `reviewed` |
| `statement.quote` | The documentation's own words |
| `statement.allows.attacker_role` | A role from `[roles]`, or `"*"` for any signed-in principal |
| `statement.allows.claimed` | `read:<resource>@*`, `write:<resource>@*` or `account:*` |

### `[passive]`

Public data sources that passive (C1) tools may query about this scope: certificate transparency, web archives ([Tool Fabric](tool-fabric.md)). They aren't the target: the kernel lets a request through to one only if it comes from a C1 tool, as `anonymous`, with `GET` or `HEAD`, and is the same origin as a source and under its path. Everything else to them is denied.

```toml
[passive]
sources = ["https://crt.sh/", "https://web.archive.org/"]
```

| Field | Rule |
|---|---|
| `sources` | At least one; `https` (`http` only in a lab scope); no query, fragment or userinfo; not in the target's scope and not vf's own listener |

### `[[account]]`

| Field | Type | Rule |
|---|---|---|
| `tenant` | string | Unique |
| `plan` | string | The app's plan name |
| `features` | table of string → `"enabled"`, `"disabled"` or `"unknown"` | Features relevant to controls under test |
| `features_source` | `"operator"`, `"observed"` | `observed` means read from the app (e.g. an account API) and the evidence is in the ledger |

A control under test whose feature is not `"enabled"` reclassifies any bypass to **silent acceptance / validation issue** (G2, feature-state rule).

### `[[door]]`

A known way to reach a resource. Recon adds more in later phases, but Phase 1 tests name them here.

| Field | Type | Rule |
|---|---|---|
| `id` | string | Unique |
| `resource` | string | The resource type, e.g. `invoice` |
| `kind` | `"rest"`, `"graphql"`, `"export"`, `"search"`, `"other"`, `"infrastructure"` | `infrastructure`: a door on vf's own listener (below), never the target |
| `base` | URL | Must be in scope; an `infrastructure` door must be under `[infrastructure].public_base` |

### `[infrastructure]`

vf's own listener (the Campaign Infrastructure Kit, [spec](infrastructure.md)). Optional; tests that use `{oob.*}`, receivers or the `oob_callback` oracle need it.

| Field | Type | Rule |
|---|---|---|
| `http_bind` | `ip:port` | Where the HTTP listener binds |
| `public_base` | URL | How targets reach it. Not inside the target's scope. Under `authorized`: `https` on a public host |
| `dns` | `{ bind, zone, answer }` | Optional. A DNS listener answering every name under `zone` with the IPv4 `answer` |
| `mail` | `{ bind, domain }` | Optional. A catch-all SMTP sink for `domain` |

Requests to `public_base` aren't target requests: the kernel arms them without the target's scope rules and without write approval, and the client never sends a target credential there.

## 4. `environment = "lab"`

`lab` exists so Phase 1 can use **lab ground truth** as a stand-in intent signal ([ADR 0001](../adr/0001-phase1-intent-stand-in.md)). It is deliberately hard to misuse:

- Every `in` rule must name a lab host: `localhost`, a loopback address, an RFC 1918 address, or a host ending in `.localhost`, `.test` or `.lab.internal`. A `lab` scope that names any other host fails validation.
- Evidence tagged `lab_ground_truth` is rejected by G8 when the scope is `authorized`.
- PCFs produced under a `lab` scope are marked `environment = "lab"` and `vf` refuses to export them for submission.

## 5. Validation errors

The loader reports **all** problems, not the first, each with the field path, e.g.

```
scope.in[2].host: wildcard must be of the form "*.domain", got "api.*.com"
principal[3].lineage.created_by: unknown principal "A_ownr"
account[1].features.scoped_keys: expected "enabled" | "disabled" | "unknown"
```

## 6. Open (deliberately not in v1)

- Time-of-day testing windows.
- Per-host limits that differ from the global ones.
- Machine-readable import of program briefs (Bugcrowd/HackerOne). For now, `excluded_types` and `scope.out` are written by hand.

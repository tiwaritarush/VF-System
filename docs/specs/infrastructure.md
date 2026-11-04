# Spec: Campaign Infrastructure Kit (`vf-infra`)

Many real proofs fail for lack of infrastructure, not skill (PLAN §0c). The kit is vf's **own** listener: never the target, declared in the same signed scope, started by `vf run | suite | replay | campaign run` when the scope has an `[infrastructure]` section. Implemented by `vf-infra`; the `oob_callback` oracle, receivers and signed steps are in `vf-exec`.

## 1. Declaring it

```toml
[infrastructure]
http_bind = "127.0.0.1:9911"           # where the HTTP listener binds
public_base = "http://127.0.0.1:9911"  # how targets and browsers reach it
dns = { bind = "127.0.0.1:5354", zone = "oob.lab.test", answer = "127.0.0.1" }   # optional
mail = { bind = "127.0.0.1:2526", domain = "mail.lab.test" }                       # optional

[[door]]
id = "oob"
resource = "listener"
kind = "infrastructure"               # a door on vf's own listener
base = "http://127.0.0.1:9911"
```

Rules (checked when the scope loads):

- `public_base` must not be inside the target's scope, and the target's doors can't point at it; a door on it must be `kind = "infrastructure"`.
- Under `environment = "authorized"`, `public_base` must be `https` on a public host: a target can't reach the tester's loopback, and browsers block pages from reaching private addresses. Run the listener on a host you own (behind a TLS proxy that forwards to `http_bind`), with the DNS zone delegated to it.
- The kernel arms a request to `public_base` without the target's scope rules and **without write approval** (nothing on the target changes), counts it in the budget, and marks it `infrastructure`. The client **never** attaches a target credential to it.

## 2. Run tokens

Every session of a run gets a token: `vft` + base32 of the first 10 bytes of `HMAC-SHA256(campaign_key, "oob" ␟ run_id)`, the same construction as canaries. Unguessable without the campaign key, letters and digits only, so it survives DNS labels (case-folded), URLs and mail addresses. A record belongs to a run if its token appears, as a whole token, in the HTTP path, the DNS name or a mail recipient (or the message body).

A test uses it through placeholders (DSL spec §7a): `{oob.token}`, `{oob.url}` = `<public_base>/c/<token>`, `{oob.host}` = `<token>.<zone>`, `{oob.mail}` = `<token>@<domain>`, `{oob.hook.<receiver>}` = `<public_base>/h/<token>/<receiver>`.

## 3. Listeners

| Listener | Accepts | Records |
|---|---|---|
| HTTP callbacks, `<base>/c/<token>[/…]` | any method; CORS open so a page can reach it | method, path and query, headers (`authorization`, `cookie`, `set-cookie`, `proxy-authorization` redacted), body up to 64 KiB, its SHA-256 and length |
| Webhook receivers, `POST <base>/h/<token>/<receiver>` | a delivery | the same, plus the receiver id and, if it verifies, `verified` |
| DNS, UDP | standard queries for names under `zone`: A (and ANY) answered with `answer`, TTL 0; other types under the zone answered with no records; names outside the zone **refused** | the name (lowercased) and query type |
| Mail, SMTP | `HELO/EHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT`; recipients `@domain` only (never a relay); messages up to 1 MiB, dot-unstuffed | recipients, sender, the message up to 64 KiB |

Records live in memory for the life of the process. What a finding relies on is copied into the ledger: the oracle entry carries the matching record's summary (sequence, channel, time, method, receiver, verified, body hash and length; never header values or the body).

## 4. Receivers: stand-ins for the victim's system

A test declares a receiver for a system the victim owns, e.g. the owner's webhook endpoint:

```toml
[[receiver]]
id = "owner-endpoint"
verify = { scheme = "hmac_sha256", key = "{canary:secret}", header = "X-Twinlab-Signature", prefix = "sha256=" }
```

For each session the executor registers it under the run token with the key resolved (the canary the owner set as the secret). A delivery verifies if `header` equals `prefix + hex(HMAC-SHA256(key, exact body bytes))` (constant-time compare). A delivery that doesn't verify gets `401`, the way the victim's endpoint would answer, and is recorded with `verified = false`.

A receiver proves something only if it checks what the **app** actually signs. So a test that forges deliveries first has the app send a genuine one (`impact_baseline`, DSL spec §6); if the genuine one doesn't verify, impact stays inferred.

## 5. The `oob_callback` oracle

Fires when a record of the session's token contains the canary (in the path, a header value or the body, case-insensitive). For a delivery to a verifying receiver, it fires only if the signature verified; a delivery that arrived and didn't verify **settles it as not fired** immediately. Otherwise it waits up to 3 s (`OOB_WAIT`) for the record to arrive.

## 6. Verified rotation

A canary declared `credential = true` (a signing secret, an API key) is a credential. If a `crossing` or `impact` oracle fires on it, the attacker obtained it (`cleanup.credentials_obtained`), and G11 holds the finding unless a cleanup step with `rotates = "<label>"` succeeded in every session (`cleanup.credentials_rotated`). A `cleanup_check` can show the rotation worked, e.g. the app's next delivery no longer verifies under the leaked secret (`ok_if = "not_fired"`).

## 7. Not in this version

- A test identity provider (Keycloak or similar) for SSO, OIDC and SAML flows.
- Persisting records across processes, and a remote listener API (the listener runs in the vf process; a public deployment runs vf on that host).
- Browser execution beacons (`browser_beacon`, Phase 3).

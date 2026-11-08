# Spec: Session Keeper (`vf-session`)

Keep every test principal logged in for the whole campaign (PLAN §0c). Implemented by `vf-session` (the recipe, the response reading and the login driver), `vf-http` (the session cache and filling the login body) and `vf-exec` / `vf-campaign` / `vf-bus` (when it runs).

## 1. Declaring it

A principal opts in with `auth = { kind = "bearer", vault_ref = "vf://…/B_member", login = "password" }` and the scope declares the recipe (`[[login]]`, [scope spec](scope-file.md)). The vault entry holds `username` and `password` (`vf vault put … --kind login --user B_member` reads the password from stdin).

## 2. What happens

| When | What vf does |
|---|---|
| The start of each clean session | Logs in every principal the test binds that has a recipe, **before anything acts** (a test may change a principal's password, and its cleanup still has to run as that principal): the declared request, through the kernel (pre-authorized by the signed scope, so no per-action approval; budget and scope still apply). The client fills `{login.username}` and `{login.password}` from the vault at send time and keeps the session it gets. Any other principal (a sub-test's) logs in on its first request |
| Each new clean session | Forgets every session: each clean session logs in afresh |
| The session nears the lifetime the app gave (`expires_in`) | Logs in again before sending (10% early, at most 30 s) |
| The app answers 401 to a principal with a session | Notes `rejected_by_app`, logs in again **once** and resends the request. A second 401 is the app's answer |
| The login asks for a second factor | Asks a person ([`Approver::ask_human`]: the terminal in `vf run`/`suite`/`campaign` without `--approve lab`). vf never computes, guesses or skips a second factor |
| No session can be had (bad credentials, unanswered second factor) | The run stops with `session: …` and `Executor::session_failure()` names the principal. In a campaign that job is `paused`, later jobs that bind the same principal are paused without running, and everyone else's jobs go on. `vf campaign run --resume` re-queues them |

The Traffic Bus's `replay` uses the same login driver, so a replay as a login principal works the same way.

Validated on a third-party app: [VAmPI](../../lab/thirdparty/vampi/README.md)'s accounts log in through its own `POST /users/v1/login` (JWTs that last 5 minutes there), and its exit gate still gives exactly its three documented bugs, including V3, which changes `name2`'s password mid-test and restores it in cleanup as `name2`.

## 2a. A session in vf's browser

For a principal with `browser_session` whose recipe has `browser` ([scope spec](scope-file.md)), the Session Keeper also reads, from the login response, what the app's page would keep (local storage, session storage, cookies) and holds it in memory beside the session. Only vf's automated browser ever gets it, through the proxy's bootstrap page, into a profile deleted after the render; it's dropped with the session. The ledger records which keys were seeded (`browser_session` note), never their values.

## 3. What is recorded

The ledger gets a `request` entry per login step (`role = "session"`, the recipe id, the hash of the **unfilled** body), a `response` entry with only the body's hash (the body holds the session), and `note` entries: `logged_in` (with the lifetime), `asked_a_person`, `rejected_by_app`. No password, second-factor code or session token is ever written. The twin-lab tests check this on every run.

## 4. Not in this version

- Logins that need a browser (redirect flows, JavaScript-built forms, CAPTCHA). A CAPTCHA would be handed to a person the same way; the browser driver comes with Phase 3's capture.
- Refresh tokens (a recipe re-logs in instead).
- Attributing a manually driven browser's session to a login principal in the recording proxy (it matches vault credentials, and a login principal's session isn't one).

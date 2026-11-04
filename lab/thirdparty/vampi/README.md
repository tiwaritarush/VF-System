# VAmPI: a third-party twin pair

[VAmPI](https://github.com/erev0s/VAmPI) is a deliberately vulnerable API written by someone else. It has a switch, `vulnerable=1` / `vulnerable=0`, that turns its documented bugs on and off. That makes it a twin pair vf didn't design: the precision check (0 findings on the fixed instance) and the recall check (its known bugs found on the vulnerable one) on code vf has never seen.

```bash
./lab/thirdparty/vampi/vampi.sh up          # vulnerable on :5001, fixed on :5002 (Python 3.11 via uv or python3.11)
./lab/thirdparty/vampi/vampi.sh exit-gate   # the VAmPI suite against both, compared with ground_truth.toml
./lab/thirdparty/vampi/vampi.sh down
```

Pinned to commit `f16052d`, run natively from a clone. The only local change is the bind line in each instance's copy of `app.py`: `127.0.0.1` on our port with debug off, instead of `0.0.0.0:5000` with the Werkzeug debugger. Each instance has its own copy, so they have separate databases.

| ID | VAmPI bug | vf test | Vulnerable | Fixed |
|---|---|---|---|---|
| V1 | BOLA: `GET /books/v1/{title}` returns other users' secrets | `v1-book-bola` + book-list ID source | finding, AC:L (titles are public), PR:L | refuted |
| V2 | Mass assignment: register with `"admin": true` | `v2-register-as-admin` | finding, PR:N (anonymous) | refuted |
| V3 | Another user's password can be set | `v3-password-of-other-user` | finding, VC:H/VI:H (a session as the victim) | refuted |

VAmPI users have no organizations, so each user is modeled as its own tenant: "another user" is an other-tenant attacker, and the same-organization check stays meaningful. VAmPI has no way to delete a book, so V1 cleans up with VAmPI's own reset endpoint, a `GET` that writes; the test flags it `write = true`, so the kernel asks for approval like any write.

Seeded accounts (`name1`/`pass1`, `name2`/`pass2`, `admin`/`pass1`): their usernames and passwords go into `lab/.data/vampi/vault.toml` (0600, outside the repo), and vf's Session Keeper logs them in through VAmPI's own `POST /users/v1/login` (the scope's `[[login]]` recipe) at the start of every clean session. VAmPI runs here with 5-minute JWTs.

# Intent Mining (Phase 4)

G8 asks whether a behavior is intended. vf answers from **the app itself** (PLAN §1, Engine 2), with three signals of different strength:

| Signal | Source | Strength | Where |
|---|---|---|---|
| **UI-implied policy** | the app's own UI, read as each principal | app-derived: can make a finding, or a design question | `vf-intent`; the executor |
| **Strictest door** | a stricter door to the same resource denies what this one allows | app-derived | intent-door steps; `vf-model` contradictions |
| **Declared policy** | documentation statements ("Members can view account settings") | weakest: a design question, never a finding by itself | `vf intent docs`; `[documentation]` in the scope |

A finding needs at least one app-derived signal. Lab ground truth (`lab_ground_truth`) is only a stand-in for these, and only under a `lab` scope (ADR 0001).

## UI-implied policy

`vf_intent::mine` reads UI pages (a suite's `ui_pages`, or `vf intent ui <pages>`) with GETs through the kernel, as every principal that can sign in, ledgered. `parse` records what each principal is offered:

- **Actions**: every link (GET) and every form (`method`, or `data-method` for the verbs HTML forms can't send), named by method and path shape with ids and the API version dropped. `DELETE /api/v1/projects/prj_a1` and `DELETE /api/v2/projects/{id}` are the same action, `DELETE /api/projects/{}`.
- **Fields**: the inputs each form offers.
- **Objects**: the ids the UI's links and forms name.

`UiPolicy::judge(attacker, victim, method, path, fields)` checks, in order:

1. **Object**: the path names an object the UI shows someone else (the victim first) and never the attacker. *Not offered.*
2. **Action**: the attacker's UI has no such action and someone else's does. *Not offered.*
3. **Field**: the attacker's form for the action lacks a field the request sends, and some form in the app offers that field. *Not offered.*
4. **Offered**: the attacker's UI offers the action, with every field, and any object the path names is one its UI shows.
5. Otherwise the UI says nothing.

The executor records every request the attack and crossing steps send as the attacker (session 0). After setup, when the test's objects exist, it reads the UI again as the attacker and the victim. It then adds `IntentSignal::UiPolicy`:

- `offered: false` when any request isn't offered, for any claim;
- `offered: true` only for a **read** claim. Offering an action says nothing about what it should produce: a member may create a key, but that doesn't make getting an unrestricted one intended.

Each judgment is ledgered with its reason.

The twin's console (`/app/console`) is that UI. It's server-rendered per caller and **identical on both twins** (checked by `tests/differential.rs`), since the UI states intent and the fixes are in the API. Owners and admins get project deletion, notes, export, key levels and roles, role changes and secret rotation. Members get their projects, their events, invoices, scoped keys, account settings, public projects, and a profile form with `display_name` only.

## Declared policy

`vf_intent::statements(text)` mines `<role>s can <verb> <what>` statements from documentation. `vf intent docs <pages>` prints them as `[[documentation.statement]]` blocks for a person to review before adding them to the scope; the `documented_behavior` sub-test then uses them. Mined statements never enter the scope by themselves.

## Exit check

| Check | Result | Test |
|---|---|---|
| **The twin's intended traps are design questions, from intent mined from the app** | With no lab ground truth at all: T1 (settings the UI offers members) and T3 (public projects the UI lists) are design questions, T2 is void | `vf-exec/tests/lab_suite.rs`, `intent_mined_from_the_app_classifies_the_traps_without_lab_ground_truth` |
| Real bugs stay findings without lab help | H1, H2, H3, F1, F2, F3, F5, B1 are findings with no `lab_ground_truth` caveat | same test |
| What the app's signals don't settle isn't guessed | F4 (what a requested key turns into) and F6 (a secret field in a list response) become design questions without lab intent | same test |
| The suite with lab intent | Still 12 findings / 0 on the fixed twin. H2, H3, F3 and F5 now carry UI-derived intent (`lab_ground_truth` dropped from their caveats); only F4 and F6 still lean on lab intent | `lab_suite.rs`, the exit gate |

Not yet: response-field-level UI intent (what the UI *displays* of a response, for F6-style exposure), mining UI rendered by client-side JavaScript (the browser channel can supply the DOM), and model-assisted parsing of free-form documentation.

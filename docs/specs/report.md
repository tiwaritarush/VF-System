# Spec: caveat-first report

`vf report <bundle.pcf | dir>... [--trusted file] [--title t] [--out file.md]` turns Proof-Carrying Findings into Markdown. Implemented by `vf-report`. The report is built **only from bundles**: if it isn't in a signed bundle, it isn't in the report.

## 1. Inputs

- Every bundle is opened with `vf_pcf::open`: the signature, every file hash and the ledger segment's chain are checked. A bundle that fails any check stops the report (exit 1).
- A signer outside `--trusted` doesn't stop the report: that finding gets a banner saying who made it is unverified.

## 2. One finding

Each finding opens with four lines, always in this order (PLAN §0c):

| Line | Source |
|---|---|
| **Claim** | `manifest.claim` |
| **Exact principal** | `exact_principal`: role, attacker kind, and lineage ("own credential (self_signup)" or "credential created by A_owner") |
| **Caveat** | `caveats[0]`, the strongest; "none" if there isn't one |
| **Decision needed** | §4 |

A lab bundle (`environment = lab`) gets a "not for submission" banner above them.

Then a table (severity, claim type, VRT category, finding id, replay command), the evidence (baseline, crossing with its clean-session and success counts, negative control, intent signals, sub-tests with their status, impact level, cleanup), the steps from the template test (principals as test parameters, not names), every caveat, and the proof (ledger range, root, signer). Hashes are shortened to 12 hex characters; the bundle has them in full.

Nothing in the report is taken from response bodies, and no credential, vault reference or token appears: the bundle doesn't carry them (PCF spec §3).

**Severity** is `vf_verify::cvss4::score(manifest.cvss4_vector)`: the score, the rating and the vector.

## 3. Whole report

A title, a lab banner with a count if any finding is a lab finding, then a summary table (score, claim type, short decision, claim), then the findings, highest score first; ties keep input order (bundle file names, sorted).

## 4. Decision rules

The first rule that matches wins. A lab finding always reads "Lab finding: not for submission. On an authorized target: …" followed by the rule below, so the lab exercises the same rules.

| Condition | Decision |
|---|---|
| `claim_type = validation_issue` | Downgrade or drop: confirm the feature on a plan that has it, or report only as silent acceptance |
| `claim_type = delegated_authority` | Decide the framing: report naming the credential's creator, or drop if owner-minted credentials are intended |
| caveat "Impact is inferred" | Get more proof: exercise the consequence, or submit as inferred with the capped severity |
| caveat about the object ID's source | Get more proof: show how the attacker learns the ID, or submit with AC:H |
| caveat "lab ground truth" | Confirm intent from the app itself before submitting |
| cleanup not verified | Hold: restore the target state first |
| otherwise | Submit |

## 5. VRT mapping

**vf-authored.** Bugcrowd's Vulnerability Rating Taxonomy publishes categories and baseline priorities, not a mapping from vf's claims; this table is vf's, written against VRT release 2026-07-08 (`bugcrowd/vulnerability-rating-taxonomy` @ `75f888a`). The report labels it as such on every finding.

| vf test `type` | Condition | VRT id | Baseline |
|---|---|---|---|
| `bola`, `idor` | read; numeric object ID in the crossing request | `broken_access_control.idor.view_sensitive_information_iterable_object_identifiers` | P3 |
| `bola`, `idor` | write (an `attack` step); numeric object ID | `broken_access_control.idor.modify_sensitive_information_iterable_object_identifiers` | P2 |
| `bola`, `idor` | non-numeric object ID | `broken_access_control.idor.modify_view_sensitive_information_guid` | P4 |
| `bfla`, `mass_assignment`, `privilege_escalation`, `broken_access_control` | | `broken_access_control.privilege_escalation` | varies |
| `sensitive_data_exposure` | | `sensitive_data_exposure.disclosure_of_secrets.for_internal_asset` | P3 |
| anything else | | no mapping (said so in the report) | |

"Numeric object ID" is read from the bundle's own ledger: the last path segment of the `crossing` request's URL is all digits.

The VRT priority is the program's starting point, not vf's severity: vf reports its CVSS 4.0 score next to it and doesn't adjust one by the other.

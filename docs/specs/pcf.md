# Spec: Proof-Carrying Finding (`vf.pcf/1`) and the ledger (`vf.ledger/1`)

A PCF is a signed, self-checking bundle that lets someone else re-run a finding with **their own** accounts. It carries the claim, the parameterized test, the redacted evidence, the ledger segment that produced it and the cleanup record. It never carries credentials or raw victim data.

Example manifest: [`examples/pcf-manifest.json`](examples/pcf-manifest.json). Reference implementation: `vf-core::pcf` (manifest) and `vf-ledger` (ledger).

## 1. Ledger (`vf.ledger/1`)

The ledger is written from Phase 1 day one, for every campaign. It's the source of truth the Brain learns from and the PCF quotes.

- JSON Lines, one entry per line, append-only.
- Each entry:

  ```json
  {"seq":0,"ts":"2026-11-04T17:00:00Z","kind":"request","body":{...},"prev":"000…0","hash":"9f2c…"}
  ```

  | Field | Rule |
  |---|---|
  | `seq` | 0, 1, 2, … with no gaps |
  | `ts` | RFC 3339, UTC |
  | `kind` | `campaign_start`, `request`, `response`, `oracle`, `subtest`, `gate`, `approval`, `cleanup`, `note`, `campaign_end` |
  | `body` | Kind-specific object. Never a credential. Response bodies are stored redacted (§3) |
  | `prev` | `hash` of the previous entry; 64 zeros for `seq = 0` |
  | `hash` | `sha256(canonical_json({seq, ts, kind, body, prev}))`, lowercase hex |

- **Canonical JSON:** object keys sorted by Unicode code point, no insignificant whitespace, UTF-8, strings escaped as `serde_json` does. **No floating-point numbers** anywhere in the ledger, the manifest or the EvidenceSet: rates are stored as integer pairs (`successes`, `attempts`), so canonical form is unambiguous.
- **Verification** recomputes every hash and checks `seq` and `prev`. One changed byte breaks the chain from that entry on.
- **Root:** the `hash` of the last entry. Anchoring the root in a public transparency log (for duplicate disputes) is Phase 7.

To reconcile with `ldbb`'s ledger format before Phase 1 freezes this.

## 2. Bundle layout

A `.pcf` file is a **deterministic tar** (ustar; entries sorted by path; mtime 0; uid/gid 0; mode 0644):

```
manifest.json        canonical JSON (§4)
test.vft.json        the test, as a template: principals unbound, roles kept
subtests/<n>.vft.json the library sub-tests the run used, in order
evidence.json        the EvidenceSet, redacted
ledger.jsonl         the ledger entries this finding cites, contiguous, with the chain intact
classification.json  optional: how the finding was classified (CWE, OWASP, ASVS, WSTG, NIST), against kb_snapshot
artifacts/<sha256>   redacted response excerpts, named by their hash
signature            hex Ed25519 signature over the exact bytes of manifest.json
```

`manifest.json` lists the SHA-256 of every other file, so the single signature covers the whole bundle.

## 3. Redaction

- A response is stored as `{ status, content_type, length, sha256 }` plus **oracle hits**.
- An oracle hit stores `{ offset, length, token }`, where `token` is a value vf itself created: a canary or an ID vf captured from an object it created. Nothing else from the body is stored in clear.
- Excerpts in `artifacts/` contain only vf-created tokens and the surrounding JSON structure with every other string value replaced by `"<redacted:len=N>"`.
- Principal names appear; tokens, cookies and keys never do. The vault reference (`vf://…`) is also stripped.

## 4. Manifest

| Field | Content |
|---|---|
| `format` | `"vf.pcf/1"` |
| `finding_id` | Stable ID |
| `created_at` | RFC 3339 |
| `environment` | `lab` or `authorized`. `lab` bundles can't be exported for submission |
| `scope` | `{ id, sha256 }` of the signed scope file |
| `claim` | One sentence |
| `claim_type` | `control_bypass`, `validation_issue`, `delegated_authority`, `access_violation` |
| `exact_principal` | `{ role, attacker_kind, lineage }` |
| `caveats` | Strongest first (evidence spec §4) |
| `cvss4_vector` | e.g. `CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` |
| `principals_required` | What a re-runner must supply, per test parameter: `{ param, role, tenant, attacker_role, lineage }`, where `tenant` is `"any"`, `"same_as:<param>"` or `"different_from:<param>"`, `lineage` is `"any"`, `"self"` or `"created_by:<param>"` (e.g. an owner-minted key), so the re-run keeps the same lineage framing, and `features` lists feature states the principal's account must have (recorded for the asset owner when the test names a control), so the feature-state framing holds too |
| `doors_required` | `{ id, resource, kind }` per door the test uses: the re-runner's scope must define doors with these ids (bases can differ) |
| `assumptions` | Declared assumptions, e.g. "feature `scoped_keys` enabled on the owner's account" |
| `files` | `{ path: sha256 }` for every other file in the bundle |
| `ledger` | `{ first_seq, last_seq, root }` |
| `kb_snapshot` | Hash of the knowledge-base snapshot the finding was classified with ([KB spec](knowledge-base.md)), or `null` without one. Required if `classification.json` is present |
| `runtime` | `{ vf_version, tools: [{ name, version, sha256 }], fallbacks_used: [..] }` |
| `cleanup` | `{ verified, credentials_rotated }` |
| `signer` | Hex Ed25519 public key |

## 5. `vf replay finding.pcf --principals mine.scope.toml`

1. **Check the bundle**: signature over `manifest.json`, every file hash, the ledger chain, and that the signer is in the local trust file (or warn and continue if `--untrusted-signer`).
2. **Bind principals**: map each `principals_required` entry to a principal in the re-runner's own signed scope, checking the tenant relations (`same_as` / `different_from`) and attacker roles.
3. **Re-run** the test as a fresh run: new `run_id`, new canaries, the re-runner's own kernel, scope, limits and approvals. Nothing from the original run (tokens, canaries, captured IDs) is reused.
4. **Re-evaluate** G3–G7 on the new evidence.
5. **Verdict**:
   - `reproduced`: baseline fired, crossing fired, negative control didn't, in ≥ 2 clean sessions;
   - `not_reproduced`: preconditions held but the crossing didn't fire;
   - `inconclusive`: a `require` precondition failed, a principal couldn't be bound, or cleanup couldn't be verified.

`vf replay` writes its own ledger, so the re-run is itself evidence.

## 6. Phasing

| Piece | Phase |
|---|---|
| Ledger format, writer and verifier | 1 (implemented here as `vf-ledger`) |
| Manifest types and validation | 0/1 (implemented as `vf-core::pcf`) |
| Bundle writer and bundle signing | 2 (implemented as `vf-pcf`; `--pcf-dir` on `vf run` / `vf suite`) |
| `vf replay` | 2 (implemented; binds by role, tenant relation, lineage and feature state) |
| `artifacts/` redacted excerpts | 2 (not yet: the ledger's oracle entries carry the vf-created tokens and offsets) |
| Transparency-log anchoring | 7 |

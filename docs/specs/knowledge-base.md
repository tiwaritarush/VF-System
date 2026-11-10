# Spec: knowledge base (`vf-kb`)

An offline, versioned mirror of public security knowledge, linked into one graph (PLAN §4b). It belongs to the app, not to a model. **Knowledge never creates a finding**: it classifies findings, maps what was covered, and lists version-based exposure in its own section.

## 1. Sources and snapshots

`vf kb sync --to <dir> [--ghsa <path>]... [--cve <id>]... [--osv <id>]...` fetches each source from its publisher and writes `SOURCES.sha256`:
- from GitHub: OWASP, NIST's OSCAL content, CISA's KEV repository, the GitHub Advisory Database, and the CVE Program's CVE List;
- from MITRE: the CWE catalog (published as a zip; `sync` unpacks its XML) and the CAPEC catalog (XML);
- for each `--cve`: its NVD record from NIST's NVD API (paced to NVD's keyless limit of 5 requests per 30 seconds), and its score from FIRST's EPSS API;
- for each `--osv`: its record from OSV.dev's API.

Downloads are data; nothing fetched is run.

`vf kb build --from <dir> --out kb.sqlite` imports what's there:

| Path in the source directory | Source | Gives |
|---|---|---|
| `mitre-cwe/*.xml` | MITRE CWE XML | weaknesses, their names and descriptions, and the CWE-1000 parent link |
| `mitre-capec/*.xml` | MITRE CAPEC XML | attack patterns, their descriptions and related CWEs |
| `owasp-top10-2021/*.md` | OWASP Top 10 2021 pages | categories and their "List of Mapped CWEs" (with CWE names) |
| `owasp-api-top10-2023/*.md` | OWASP API Security Top 10 2023 pages | categories and the CWEs each page references |
| `owasp-asvs-4.0.3.json` | OWASP ASVS 4.0.3 | requirements, levels, their CWE numbers |
| `owasp-wstg-checklist.json` | OWASP WSTG checklist | test ids and names (the coverage checklist) |
| `owasp-cheatsheets-index.md` | OWASP Cheat Sheet Series index | remediation pages |
| `nist-sp800-53-rev5.json` | NIST SP 800-53 Rev. 5 (OSCAL) | controls and enhancements |
| `cisa-kev.json` | CISA KEV | known exploited CVEs |
| `ghsa/*.json` | GitHub Advisory Database (OSV format) | package advisories with version ranges |
| `cve/*.json` | CVE List (CVE JSON 5) | CNA titles, CWEs, CVSS, affected product versions |
| `osv/*.json` | OSV.dev (any ecosystem: GHSA, PYSEC, GO, RUSTSEC, …) | package advisories with version ranges; a record also in `ghsa/` stays one advisory |
| `nvd/*.json` | NVD API 2.0, one CVE each | NVD's CPE match ranges (`versionStart*`/`versionEnd*`) for products |
| `epss.json` | FIRST EPSS API | probability of exploitation activity in the next 30 days, and its percentile, per CVE |

The **snapshot** is `sha256` over the parser version and, per source, every file's name and hash. Same inputs, same snapshot; one byte changed anywhere, a different one. A malformed record fails the build. Each source's license is recorded with it (`vf kb info`).

Storage is SQLite, with an FTS5 full-text index over every record (`vf kb search`, `vf kb show <id>`).

## 2. Classification

`classify(vuln_type, credential_obtained)` runs on every finding when `--kb` is given, and the result is signed into its PCF as `classification.json`, with `manifest.kb_snapshot` naming the snapshot.

| Tag | How |
|---|---|
| CWE | **vf-authored**, from the test's vulnerability type and its evidence: `bola` → CWE-639, `bfla` → CWE-285, `broken_access_control` → CWE-863, `privilege_escalation` → CWE-269 + CWE-285, `mass_assignment` → CWE-915, `sensitive_data_exposure` → CWE-200 (+ CWE-522 when a credential canary was obtained), `user_enumeration` → CWE-204. An unknown type gets no CWE: no guessing from text. Names, and the parent links used when a framework maps nothing to a CWE, come from the snapshot's MITRE CWE XML |
| OWASP Top 10 2021, API Top 10 2023, ASVS 4.0.3 | the **publishers' own** CWE lists in the snapshot. If a framework maps nothing to the CWE, its nearest parent in MITRE's CWE-1000 view is tried, and the tag says so (`via CWE-285 (parent of CWE-863, CWE hierarchy)`). Direct mappings are listed first |
| WSTG | **vf-authored**, from the vulnerability type (`bola` → WSTG-ATHZ-04, WSTG-APIT-02, …) |
| NIST SP 800-53 | **vf-authored**, from the CWE (access control → AC-3, privilege → AC-6, credentials → IA-5, input → SI-10, errors → SI-11) |
| Fix | **vf-authored**, Cheat Sheets from the CWE |

The mapping tables are versioned (`vf-class/1`) and recorded with every classification.

## 3. WSTG coverage

`vf suite … --kb kb.sqlite --coverage coverage.md` maps every test that ran to WSTG tests and reports each as **found** (some run found something), **tested, nothing found** (refuted, design question, void, note), **inconclusive** (lead, stopped) or **not covered**, against the snapshot's full checklist.

## 4. Version-based exposure

`vf exposure static:/app.js … --kb kb.sqlite --out exposure.md` fetches pages through the kernel (GET, ledgered), fingerprints components with vf-authored rules (lodash and jQuery banners, Apache and nginx `Server` headers), and matches them:

- packages against GitHub advisory ranges (`introduced` ≤ v < `fixed`, or ≤ `last_affected`);
- products against CVE records' affected versions (a CNA's free-text version, e.g. "Apache HTTP Server 2.4 2.4.49" or "prior to 4.17.21", is read for its version number);
- every CVE against CISA KEV.

An exposure has its own type with no path to a finding, and its own report section, **"Version-based exposure (unverified)"**. It's never counted as a finding. It becomes one only if a test with a real oracle reproduces it and passes the gates.

## 5. Not in this version

- CAPEC patterns are stored and searchable, but classification doesn't map findings to CAPEC yet.
- NVD CPE matching covers the products vf fingerprints (a vf-authored `vendor:product` table); OSV.dev's bulk per-ecosystem dumps and the full EPSS CSV aren't fetched, only the records asked for.
- KEV/EPSS daily freshness jobs and Brain priors from advisory history (Phase 4b).

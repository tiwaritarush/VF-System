# ADR 0006: Knowledge base storage, sources and what's vf-authored

- Status: accepted
- Date: 2026-11-04

## Context

PLAN §4b asks for an offline, content-hashed mirror of CWE, CAPEC, OWASP, NIST, CVE/NVD, KEV, EPSS and OSV/GHSA, stored in SQLite plus a `tantivy` index, with every PCF recording the snapshot it was classified against. Two things got in the way of doing that literally.

- The build environment's network policy allows GitHub but not `cwe.mitre.org`, `capec.mitre.org`, `cisa.gov`, FIRST's EPSS hosts, `osv.dev` or the NVD API. Routing around a policy denial isn't an option.
- `tantivy` would add a second storage engine for what is, at this size, a few thousand short records.

## Decision

1. **SQLite FTS5, not tantivy.** One file holds the graph (relational tables) and the full-text index. It's enough for `search`/`show`; tantivy can come back if the corpus outgrows it (full CVE List, OSV dumps).
2. **Sources come from their publishers' own channels**, which for every source used here is a GitHub repository the publisher maintains: OWASP's Top 10, API Security, ASVS, WSTG and Cheat Sheet repositories; `usnistgov/oscal-content`; `cisagov/kev-data`; `github/advisory-database`; `CVEProject/cvelistV5`. No third-party mirrors.
3. **CWE names** come from the OWASP Top 10 and API Top 10 pages that list them. The **CWE hierarchy** links classification needs (CWE-863 → CWE-285, CWE-269 → CWE-284, …) are transcribed from MITRE's Research Concepts view into `classify::parent_of`, used only as a fallback when a framework maps nothing to a CWE, and every tag that comes through one says so. When the CWE XML is importable, it replaces the table.
4. **What's official and what's vf's is labeled on every tag.** Official: OWASP Top 10 / API Top 10 / ASVS CWE lists, NIST control titles, KEV, GHSA ranges, CNA affected versions. vf-authored: type → CWE, type → WSTG, CWE → NIST control, CWE → Cheat Sheet, and the fingerprint rules.
5. **Lab sources are committed** (`lab/kb`), excerpted where large (NIST, KEV) and otherwise as published, with licenses recorded, so the lab's snapshot and every test that depends on it are reproducible offline.

## Consequences

- Classification is reproducible: a PCF names its snapshot and carries its signed classification.
- EPSS scores, CAPEC patterns and NVD CPE matching are missing until those hosts are reachable from where `vf kb sync` runs; nothing else depends on them.
- Update (2026-11): the environment now allows the NVD, CVE Services, EPSS and OSV.dev hosts. `vf kb sync` fetches NVD records, EPSS scores and OSV records, and the lab bundle carries real ones. MITRE CWE/CAPEC remain unreachable.
- The parent-link table is small and easy to audit, but it's a transcription: keep it to the CWEs vf classifies into.

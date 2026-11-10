# ADR 0006: Knowledge base storage, sources and what's vf-authored

- Status: accepted
- Date: 2026-11-04

## Context

PLAN §4b asks for an offline, content-hashed mirror of CWE, CAPEC, OWASP, NIST, CVE/NVD, KEV, EPSS and OSV/GHSA, stored in SQLite plus a `tantivy` index, with every PCF recording the snapshot it was classified against. Two things got in the way of doing that literally.

- The build environment's network policy allows GitHub but not `cwe.mitre.org`, `capec.mitre.org`, `cisa.gov`, FIRST's EPSS hosts, `osv.dev` or the NVD API. Routing around a policy denial isn't an option.
- `tantivy` would add a second storage engine for what is, at this size, a few thousand short records.

## Decision

1. **SQLite FTS5, not tantivy.** One file holds the graph (relational tables) and the full-text index. It's enough for `search`/`show`; tantivy can come back if the corpus outgrows it (full CVE List, OSV dumps).
2. **Sources come from their publishers' own channels**: OWASP's Top 10, API Security, ASVS, WSTG and Cheat Sheet repositories; `usnistgov/oscal-content`; `cisagov/kev-data`; `github/advisory-database`; `CVEProject/cvelistV5`; and MITRE's own `cwe.mitre.org` / `capec.mitre.org` for the CWE and CAPEC catalogs. No third-party mirrors.
3. **CWE names and hierarchy** come from MITRE's CWE XML. Until 2026-11-11 that XML wasn't reachable: names came from the OWASP pages that list CWEs, and classification's few parent links (CWE-863 → CWE-285, CWE-269 → CWE-284, …) were transcribed into `classify::parent_of`, used only as a fallback when a framework maps nothing to a CWE. The XML now fills `cwe` and `cwe_parent`, classification reads the parent link from the snapshot, and the transcription is gone. Every tag that comes through a parent says so.
4. **What's official and what's vf's is labeled on every tag.** Official: OWASP Top 10 / API Top 10 / ASVS CWE lists, NIST control titles, KEV, GHSA ranges, CNA affected versions. vf-authored: type → CWE, type → WSTG, CWE → NIST control, CWE → Cheat Sheet, and the fingerprint rules.
5. **Lab sources are committed** (`lab/kb`), excerpted where large (NIST, KEV) and otherwise as published, with licenses recorded, so the lab's snapshot and every test that depends on it are reproducible offline.

## Consequences

- Classification is reproducible: a PCF names its snapshot and carries its signed classification.
- EPSS scores, CAPEC patterns and NVD CPE matching are missing until those hosts are reachable from where `vf kb sync` runs; nothing else depends on them.
- Update (2026-11): the environment now allows the NVD, CVE Services, EPSS and OSV.dev hosts. `vf kb sync` fetches NVD records, EPSS scores and OSV records, and the lab bundle carries real ones.
- Update (2026-11-11): MITRE CWE and CAPEC are importable too. `vf kb sync` downloads CAPEC's XML and unpacks CWE's zip; the lab carries excerpts (CWE 5.0, 14 weaknesses; CAPEC 3.9, 6 patterns). Classification's parent links now come from the XML, not the transcription.
- The parent-link table stays small because the importer takes only CWE-1000 `ChildOf` links; the committed excerpt carries the CWEs classification uses and their parents.

# Lab knowledge-base sources

The inputs `vf kb build --from lab/kb` turns into the lab's knowledge-base snapshot. They're kept in the repository so the snapshot (and every classification and test that depends on it) is reproducible offline. Files are as their publishers ship them, except where noted.

| Path | Source | License | Changes |
|---|---|---|---|
| `mitre-cwe/` | [MITRE CWE](https://cwe.mitre.org/data/) XML 5.0 (2026-10-28) | MITRE CWE Terms of Use | **excerpt**: 14 weaknesses — the CWEs vf classifies into and their CWE-1000 parents — the publisher's elements, re-serialized |
| `mitre-capec/` | [MITRE CAPEC](https://capec.mitre.org/data/) XML 3.9 (2023-01-24) | MITRE CAPEC Terms of Use | **excerpt**: 6 attack patterns that relate to those CWEs — the publisher's elements, re-serialized |
| `owasp-top10-2021/` | [OWASP Top 10 2021](https://github.com/OWASP/Top10/tree/master/2021/docs/en) pages | CC BY-SA 4.0, OWASP Foundation | none |
| `owasp-api-top10-2023/` | [OWASP API Security Top 10 2023](https://github.com/OWASP/API-Security/tree/master/editions/2023/en) pages | CC BY-SA 4.0, OWASP Foundation | none |
| `owasp-asvs-4.0.3.json` | [OWASP ASVS 4.0.3](https://github.com/OWASP/ASVS/tree/v4.0.3) flat JSON | CC BY-SA 4.0, OWASP Foundation | none |
| `owasp-wstg-checklist.json` | [OWASP WSTG checklist](https://github.com/OWASP/wstg/blob/master/checklists/checklist.json) | CC BY-SA 4.0, OWASP Foundation | none |
| `owasp-cheatsheets-index.md` | [OWASP Cheat Sheet Series index](https://github.com/OWASP/CheatSheetSeries/blob/master/Index.md) | CC BY-SA 4.0, OWASP Foundation | none |
| `nist-sp800-53-rev5.json` | [NIST SP 800-53 Rev. 5 OSCAL catalog](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5) | Public domain (U.S. Government work) | **excerpt**: only AC-3, AC-6, IA-5, SI-10 and SI-11 (with their enhancements), same format |
| `cisa-kev.json` | [CISA KEV catalog](https://github.com/cisagov/kev-data) | CC0 1.0 | **excerpt**: only CVE-2021-41773 and CVE-2021-42013, same format |
| `ghsa/` | [GitHub Advisory Database](https://github.com/github/advisory-database) records for lodash (OSV format) | CC BY 4.0, GitHub | none |
| `cve/` | [CVE List](https://github.com/CVEProject/cvelistV5) records (CVE JSON 5) | CVE Program terms of use | none |
| `osv/` | [OSV.dev](https://osv.dev) records for jQuery's 3.5.0 XSS fixes (`GHSA-gxr4-xjj5-5px2`, `GHSA-jpcq-cgw6-v4j6`) | CC BY 4.0 | none |
| `nvd/` | [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) responses for the four bundled CVEs. This product uses NVD data but is not endorsed or certified by the NVD. | Public domain (U.S. Government work) | none |
| `epss.json` | [FIRST EPSS API](https://www.first.org/epss/api) response for the four bundled CVEs, fetched 2026-11-08 | free to use with attribution, FIRST.org | none |

A full snapshot comes from `vf kb sync --to <dir>` (the whole of every source above), then `vf kb build --from <dir>`. `sync` unpacks the CWE catalog from MITRE's zip and fetches CAPEC's XML directly. The lab's MITRE files are excerpts cut from those catalogs: the elements are unchanged, the serialization is not.

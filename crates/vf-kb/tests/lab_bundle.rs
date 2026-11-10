//! The knowledge base built from the committed lab sources (`lab/kb`): a reproducible snapshot,
//! classification through the publishers' own crosswalks, version-based exposure with KEV, coverage.

use std::path::{Path, PathBuf};

use vf_kb::coverage::{Run, Status, coverage};
use vf_kb::exposure::{Component, Sighting, fingerprint, matches};
use vf_kb::{Kb, build, classify};

fn bundle() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/kb")
}

fn kb(tag: &str) -> Kb {
    let out = std::env::temp_dir().join(format!("vf-kb-{}-{tag}.sqlite", std::process::id()));
    build(&bundle(), &out).unwrap()
}

fn ids(tags: &[vf_kb::Tag]) -> Vec<&str> {
    tags.iter().map(|t| t.id.as_str()).collect()
}

#[test]
fn the_snapshot_is_reproducible_and_names_its_sources() {
    let (a, b) = (kb("a"), kb("b"));
    assert_eq!(a.snapshot().unwrap(), b.snapshot().unwrap(), "same inputs, same snapshot");
    let sources = a.sources().unwrap();
    let names: Vec<&str> = sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names.len(), 14, "{names:?}");
    for feed in ["osv", "nvd", "epss", "mitre-cwe", "mitre-capec"] {
        assert!(names.contains(&feed), "{feed} is in the snapshot: {names:?}");
    }
    assert!(sources.iter().all(|s| s.records > 0 && !s.license.is_empty()));
    assert_eq!(sources.iter().find(|s| s.name == "owasp-asvs-4.0.3").unwrap().version.as_deref(), Some("4.0.3"));
    let cwe = sources.iter().find(|s| s.name == "mitre-cwe").unwrap();
    assert_eq!(cwe.version.as_deref(), Some("5.0 (2026-10-28)"));
    assert!(cwe.records >= 14, "{cwe:?}");
    let capec = sources.iter().find(|s| s.name == "mitre-capec").unwrap();
    assert_eq!(capec.version.as_deref(), Some("3.9 (2023-01-24)"));
    assert!(capec.records >= 6, "{capec:?}");
    // The parent link and the attack-pattern record are usable, not just stored.
    assert_eq!(a.cwe_parent(639).unwrap(), Some(863));
    assert!(
        a.show("CAPEC-1")
            .unwrap()
            .is_some_and(|(kind, title, _)| kind == "capec" && title.contains("Accessing Functionality")),
        "CAPEC-1"
    );

    // One changed byte in one source changes the snapshot.
    let tmp = std::env::temp_dir().join(format!("vf-kb-src-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    copy_dir(&bundle(), &tmp);
    let p = tmp.join("cisa-kev.json");
    let text = std::fs::read_to_string(&p).unwrap().replacen("\"count\": 2", "\"count\":  2", 1);
    std::fs::write(&p, text).unwrap();
    let c = build(&tmp, &tmp.join("kb.sqlite")).unwrap();
    assert_ne!(c.snapshot().unwrap(), a.snapshot().unwrap());

    // A malformed source fails the build: nothing is half-imported.
    std::fs::write(tmp.join("owasp-asvs-4.0.3.json"), "{\"Requirements\": [").unwrap();
    let err = build(&tmp, &tmp.join("kb2.sqlite")).err().unwrap().to_string();
    assert!(err.contains("owasp-asvs-4.0.3.json") && err.contains("invalid JSON"), "{err}");
    let _ = std::fs::remove_dir_all(&tmp);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

#[test]
fn findings_are_classified_through_the_publishers_crosswalks() {
    let k = kb("classify");
    let bola = classify(&k, "bola", false).unwrap();
    assert_eq!(ids(&bola.cwe), ["CWE-639"]);
    assert_eq!(bola.cwe[0].title, "Authorization Bypass Through User-Controlled Key");
    assert_eq!(ids(&bola.owasp_top10), ["A01:2021"]);
    assert_eq!(bola.owasp_top10[0].from, "owasp-top10-2021", "OWASP's own CWE list");
    assert_eq!(ids(&bola.api_top10), ["API1:2023"]);
    assert!(ids(&bola.asvs).contains(&"V4.2.1"), "{:?}", ids(&bola.asvs));
    assert_eq!(ids(&bola.wstg), ["WSTG-ATHZ-04", "WSTG-APIT-02"]);
    assert_eq!(
        bola.nist.iter().map(|t| (t.id.as_str(), t.title.as_str())).collect::<Vec<_>>(),
        [("AC-3", "Access Enforcement")]
    );
    assert_eq!(bola.cheatsheets[0].title, "Insecure Direct Object Reference Prevention Cheat Sheet");
    assert!(bola.cheatsheets[0].url.as_deref().unwrap().starts_with("https://cheatsheetseries.owasp.org/"));

    let mass = classify(&k, "mass_assignment", false).unwrap();
    assert_eq!(ids(&mass.cwe), ["CWE-915"]);
    assert_eq!(ids(&mass.owasp_top10), ["A08:2021"]);
    assert_eq!(ids(&mass.api_top10), ["API3:2023"]);
    assert!(ids(&mass.asvs).contains(&"V5.1.2"));
    assert_eq!(ids(&mass.nist), ["AC-3", "SI-10"]);

    // The evidence refines it: a readable credential is CWE-522 too, with IA-5.
    let secret = classify(&k, "sensitive_data_exposure", true).unwrap();
    assert_eq!(ids(&secret.cwe), ["CWE-200", "CWE-522"]);
    assert!(ids(&secret.nist).contains(&"IA-5"));
    assert!(ids(&secret.owasp_top10).contains(&"A01:2021") && ids(&secret.owasp_top10).contains(&"A04:2021"));

    let bfla = classify(&k, "bfla", false).unwrap();
    assert_eq!(ids(&bfla.api_top10), ["API1:2023", "API5:2023"], "OWASP's API pages both list CWE-285");
    assert!(classify(&k, "something_new", false).unwrap().cwe.is_empty(), "no guessing");
    let md = bola.markdown();
    assert!(
        md.contains("| OWASP Top 10 2021 | [A01:2021](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |"),
        "{md}"
    );
}

#[test]
fn version_exposure_matches_ranges_and_kev_and_is_never_a_finding() {
    let k = kb("exposure");
    let js = std::fs::read_to_string(bundle().join("../twinlab/static/app.js")).unwrap_or_else(|_| {
        "/**\n * @license\n * Lodash <https://lodash.com/>\n */\n  var VERSION = '4.17.15';".to_string()
    });
    let seen = fingerprint("GET /static/app.js", &[("server".into(), "Apache/2.4.49 (Unix)".into())], &js);
    assert_eq!(seen.len(), 2);
    let lodash = matches(&k, &seen[0]).unwrap();
    assert_eq!(lodash.sighting.component, Component::Package { ecosystem: "npm".into(), name: "lodash".into() });
    let found: Vec<&str> = lodash.advisories.iter().map(|a| a.id.as_str()).collect();
    for want in ["GHSA-p6mc-m468-83gw", "GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"] {
        assert!(found.contains(&want), "{want} affects 4.17.15: {found:?}");
    }
    for fixed_earlier in ["GHSA-jf85-cpcp-j695", "GHSA-4xc9-xhrj-v574"] {
        assert!(!found.contains(&fixed_earlier), "{fixed_earlier} was fixed before 4.17.15");
    }
    let apache = matches(&k, &seen[1]).unwrap();
    let cves: Vec<(&str, bool)> = apache.advisories.iter().map(|a| (a.id.as_str(), a.kev.is_some())).collect();
    assert_eq!(cves, [("CVE-2021-41773", true), ("CVE-2021-42013", true)], "both known exploited");

    // EPSS: both Apache CVEs are among the most likely to be exploited of all CVEs.
    for a in &apache.advisories {
        let e = a.epss.as_ref().unwrap_or_else(|| panic!("{} has an EPSS score", a.id));
        assert!(e.percentile.parse::<f64>().unwrap() > 0.99, "{}: {e:?}", a.id);
    }

    let mut newer = seen[1].clone();
    newer.version = "2.4.51".into();
    assert!(matches(&k, &newer).unwrap().advisories.is_empty(), "2.4.51 is past both");

    // OSV.dev: jQuery 3.4.1's XSS advisories come from OSV records; 3.5.0 has the fix.
    let jq = |v: &str| Sighting {
        component: Component::Package { ecosystem: "npm".into(), name: "jquery".into() },
        version: v.into(),
        seen: "GET /static/vendor.js".into(),
        evidence: format!("jQuery v{v}"),
    };
    let old: Vec<String> = matches(&k, &jq("3.4.1")).unwrap().advisories.into_iter().map(|a| a.id).collect();
    assert_eq!(old, ["GHSA-gxr4-xjj5-5px2", "GHSA-jpcq-cgw6-v4j6"]);
    assert!(matches(&k, &jq("3.5.0")).unwrap().advisories.is_empty());

    let md = vf_kb::exposure::markdown(&[lodash, apache], &k.snapshot().unwrap());
    assert!(md.starts_with("## Version-based exposure (unverified)"));
    assert!(md.contains("none of them is a finding"));
    assert!(md.contains("**yes**, since 2021-11-03"), "{md}");
    assert!(md.contains("EPSS (30-day)") && md.contains("% (p99."), "{md}");
}

#[test]
fn nvd_cpe_ranges_match_products_without_the_cna_records() {
    // Without the CVE List records, NVD's CPE match ranges still place Apache 2.4.49 and 2.4.50.
    let tmp = std::env::temp_dir().join(format!("vf-kb-nvd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    copy_dir(&bundle(), &tmp);
    std::fs::remove_dir_all(tmp.join("cve")).unwrap();
    let k = build(&tmp, &tmp.join("kb.sqlite")).unwrap();
    let apache = |v: &str| {
        let s = &fingerprint("GET /", &[("server".into(), format!("Apache/{v} (Unix)"))], "")[0];
        matches(&k, s).unwrap().advisories.into_iter().map(|a| a.id).collect::<Vec<_>>()
    };
    assert_eq!(apache("2.4.49"), ["CVE-2021-41773", "CVE-2021-42013"]);
    assert_eq!(apache("2.4.50"), ["CVE-2021-42013"]);
    assert!(apache("2.4.51").is_empty());
    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn search_and_coverage() {
    let k = kb("search");
    let hits = k.search("\"Insecure Direct Object\"", 10).unwrap();
    assert!(hits.iter().any(|(kind, id, _)| kind == "wstg" && id == "WSTG-ATHZ-04"), "{hits:?}");
    assert!(k.show("CWE-639").unwrap().unwrap().1.contains("Authorization Bypass"));

    let runs = [
        Run { test: "h1".into(), vuln_type: "bola".into(), outcome: "finding".into() },
        Run { test: "t3".into(), vuln_type: "bola".into(), outcome: "design_question".into() },
        Run { test: "t4".into(), vuln_type: "user_enumeration".into(), outcome: "note".into() },
        Run { test: "x".into(), vuln_type: "bfla".into(), outcome: "stopped".into() },
    ];
    let c = coverage(&k, &runs).unwrap();
    let status = |id: &str| c.rows.iter().find(|r| r.0 == id).unwrap().3;
    assert_eq!(status("WSTG-ATHZ-04"), Status::Found, "found beats tested-clean");
    assert_eq!(status("WSTG-IDNT-04"), Status::TestedClean);
    assert_eq!(status("WSTG-ATHZ-02"), Status::Inconclusive);
    assert_eq!(status("WSTG-INJT-05"), Status::NotCovered);
    let md = c.markdown(&k.snapshot().unwrap());
    assert!(md.starts_with("## WSTG coverage") && md.contains("**Not covered**"), "{md}");
}

#[test]
fn a_cwe_without_a_mapping_rolls_up_to_its_parent_and_says_so() {
    let k = kb("rollup");
    // CWE-863 (incorrect authorization) has no ASVS 4.0.3 mapping; its parent CWE-285 does.
    let c = classify(&k, "broken_access_control", false).unwrap();
    assert_eq!(ids(&c.cwe), ["CWE-863"]);
    assert!(ids(&c.owasp_top10).contains(&"A01:2021"), "A01 lists CWE-863 itself");
    assert_eq!(c.owasp_top10[0].from, "owasp-top10-2021");
    assert!(ids(&c.asvs).contains(&"V4.1.3"), "{:?}", ids(&c.asvs));
    assert!(c.asvs[0].from.contains("via CWE-285 (parent of CWE-863"), "{}", c.asvs[0].from);
    // Every lab finding type gets CWE, OWASP Top 10, ASVS and NIST tags.
    for t in
        ["bola", "bfla", "broken_access_control", "privilege_escalation", "mass_assignment", "sensitive_data_exposure"]
    {
        let c = classify(&k, t, false).unwrap();
        assert!(
            !c.cwe.is_empty()
                && !c.owasp_top10.is_empty()
                && !c.asvs.is_empty()
                && !c.nist.is_empty()
                && !c.wstg.is_empty(),
            "{t}: {c:?}"
        );
    }
}

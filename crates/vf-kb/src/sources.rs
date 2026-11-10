//! The sources a snapshot is built from: where each lives in a source directory, its publisher's URL and
//! its license. `sync` fetches them from the publishers' own channels: GitHub for OWASP, NIST's OSCAL
//! content, CISA's KEV feed, the GitHub Advisory Database and the CVE Program's CVE List; MITRE's own sites
//! for the CWE (a zip) and CAPEC catalogs; NIST's NVD API (CPE match ranges), FIRST's EPSS API and OSV.dev's
//! API for the records asked for.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::KbError;

pub struct Source {
    pub name: &'static str,
    /// File or directory under the source directory.
    pub path: &'static str,
    pub license: &'static str,
    /// The publisher's page for it.
    pub url: &'static str,
}

pub const ALL: &[Source] = &[
    Source {
        name: "mitre-cwe",
        path: "mitre-cwe",
        license: "MITRE CWE Terms of Use, The MITRE Corporation",
        url: "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    },
    Source {
        name: "mitre-capec",
        path: "mitre-capec",
        license: "MITRE CAPEC Terms of Use, The MITRE Corporation",
        url: "https://capec.mitre.org/data/xml/capec_latest.xml",
    },
    Source {
        name: "owasp-top10-2021",
        path: "owasp-top10-2021",
        license: "CC BY-SA 4.0, OWASP Foundation",
        url: "https://github.com/OWASP/Top10/tree/master/2021/docs/en",
    },
    Source {
        name: "owasp-api-top10-2023",
        path: "owasp-api-top10-2023",
        license: "CC BY-SA 4.0, OWASP Foundation",
        url: "https://github.com/OWASP/API-Security/tree/master/editions/2023/en",
    },
    Source {
        name: "owasp-asvs-4.0.3",
        path: "owasp-asvs-4.0.3.json",
        license: "CC BY-SA 4.0, OWASP Foundation",
        url: "https://github.com/OWASP/ASVS/tree/v4.0.3",
    },
    Source {
        name: "owasp-wstg",
        path: "owasp-wstg-checklist.json",
        license: "CC BY-SA 4.0, OWASP Foundation",
        url: "https://github.com/OWASP/wstg/blob/master/checklists/checklist.json",
    },
    Source {
        name: "owasp-cheatsheets",
        path: "owasp-cheatsheets-index.md",
        license: "CC BY-SA 4.0, OWASP Foundation",
        url: "https://github.com/OWASP/CheatSheetSeries/blob/master/Index.md",
    },
    Source {
        name: "nist-sp800-53-rev5",
        path: "nist-sp800-53-rev5.json",
        license: "Public domain (U.S. Government work), NIST",
        url: "https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5",
    },
    Source {
        name: "cisa-kev",
        path: "cisa-kev.json",
        license: "CC0 1.0, CISA",
        url: "https://github.com/cisagov/kev-data",
    },
    Source {
        name: "ghsa",
        path: "ghsa",
        license: "CC BY 4.0, GitHub",
        url: "https://github.com/github/advisory-database",
    },
    Source {
        name: "cve",
        path: "cve",
        license: "CVE Program terms of use",
        url: "https://github.com/CVEProject/cvelistV5",
    },
    Source {
        name: "osv",
        path: "osv",
        license: "CC BY 4.0 (OSV.dev; each record under its source's terms)",
        url: "https://osv.dev",
    },
    Source {
        name: "nvd",
        path: "nvd",
        license: "Public domain (U.S. Government work), NIST NVD; uses NVD data but isn't endorsed by it",
        url: "https://nvd.nist.gov",
    },
    Source {
        name: "epss",
        path: "epss.json",
        license: "FIRST EPSS, free to use with attribution (FIRST.org)",
        url: "https://www.first.org/epss/",
    },
];

const NVD: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const EPSS: &str = "https://api.first.org/data/v1/epss";
const OSV: &str = "https://api.osv.dev/v1/vulns";
/// NVD's public rate limit without an API key is 5 requests in 30 seconds.
const NVD_PACE: std::time::Duration = std::time::Duration::from_millis(6500);

const RAW: &str = "https://raw.githubusercontent.com";

/// Every file a fixed source is fetched from: `(path under the source dir, URL)`.
fn fixed_files() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for f in [
        "A01_2021-Broken_Access_Control",
        "A02_2021-Cryptographic_Failures",
        "A03_2021-Injection",
        "A04_2021-Insecure_Design",
        "A05_2021-Security_Misconfiguration",
        "A06_2021-Vulnerable_and_Outdated_Components",
        "A07_2021-Identification_and_Authentication_Failures",
        "A08_2021-Software_and_Data_Integrity_Failures",
        "A09_2021-Security_Logging_and_Monitoring_Failures",
        "A10_2021-Server-Side_Request_Forgery_%28SSRF%29",
    ] {
        let name = f.replace("%28", "(").replace("%29", ")");
        v.push((format!("owasp-top10-2021/{name}.md"), format!("{RAW}/OWASP/Top10/master/2021/docs/en/{f}.md")));
    }
    for f in [
        "0xa1-broken-object-level-authorization",
        "0xa2-broken-authentication",
        "0xa3-broken-object-property-level-authorization",
        "0xa4-unrestricted-resource-consumption",
        "0xa5-broken-function-level-authorization",
        "0xa6-unrestricted-access-to-sensitive-business-flows",
        "0xa7-server-side-request-forgery",
        "0xa8-security-misconfiguration",
        "0xa9-improper-inventory-management",
        "0xaa-unsafe-consumption-of-apis",
    ] {
        v.push((
            format!("owasp-api-top10-2023/{f}.md"),
            format!("{RAW}/OWASP/API-Security/master/editions/2023/en/{f}.md"),
        ));
    }
    v.push((
        "owasp-asvs-4.0.3.json".into(),
        format!("{RAW}/OWASP/ASVS/v4.0.3/4.0/docs_en/OWASP%20Application%20Security%20Verification%20Standard%204.0.3-en.json"),
    ));
    v.push(("owasp-wstg-checklist.json".into(), format!("{RAW}/OWASP/wstg/master/checklists/checklist.json")));
    v.push(("owasp-cheatsheets-index.md".into(), format!("{RAW}/OWASP/CheatSheetSeries/master/Index.md")));
    v.push((
        "nist-sp800-53-rev5.json".into(),
        format!("{RAW}/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"),
    ));
    v.push(("cisa-kev.json".into(), format!("{RAW}/cisagov/kev-data/main/known_exploited_vulnerabilities.json")));
    v.push(("mitre-capec/capec.xml".into(), "https://capec.mitre.org/data/xml/capec_latest.xml".into()));
    v.push(("mitre-cwe/cwec.xml".into(), "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip".into()));
    v
}

/// The CVE List path of a CVE id: `cves/2021/41xxx/CVE-2021-41773.json`.
pub fn cve_path(id: &str) -> Option<String> {
    let rest = id.strip_prefix("CVE-")?;
    let (year, num) = rest.split_once('-')?;
    let n: u64 = num.parse().ok()?;
    (year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()))
        .then(|| format!("cves/{year}/{}xxx/{id}.json", n / 1000))
}

fn safe_id(id: &str) -> Result<&str, KbError> {
    let ok =
        !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then_some(id).ok_or_else(|| KbError::Other(format!("{id}: not a record id")))
}

/// The most a zipped catalog may unpack to. CWE 5.0's XML is about 18 MiB; a member that unpacks past this is a
/// corrupt or hostile archive, refused before it can fill memory.
const MAX_UNZIPPED: u64 = 64 * 1024 * 1024;

/// CWE publishes its catalog only as a zip; take its single XML member.
fn unzip_one_xml(url: &str, bytes: &[u8]) -> Result<Vec<u8>, KbError> {
    unzip_one_xml_capped(url, bytes, MAX_UNZIPPED)
}

fn unzip_one_xml_capped(url: &str, bytes: &[u8], cap: u64) -> Result<Vec<u8>, KbError> {
    use std::io::Read;

    let mut archive =
        zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| KbError::Other(format!("{url}: {e}")))?;
    let mut xml = Vec::new();
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).map_err(|e| KbError::Other(format!("{url}: {e}")))?;
        if f.name().to_ascii_lowercase().ends_with(".xml") {
            if !xml.is_empty() {
                return Err(KbError::Other(format!("{url}: more than one XML member")));
            }
            // Read one byte past the cap: the archive's declared size can lie, the bytes can't.
            (&mut f).take(cap + 1).read_to_end(&mut xml)?;
            if xml.len() as u64 > cap {
                return Err(KbError::Other(format!("{url}: XML member unpacks past {cap} bytes")));
            }
        }
    }
    if xml.is_empty() {
        return Err(KbError::Other(format!("{url}: no XML member")));
    }
    Ok(xml)
}

/// Fetch every fixed source, plus the given GitHub advisories (`2020/07/GHSA-p6mc-m468-83gw`, the path under
/// `advisories/github-reviewed/`), CVE records (from the CVE List, with their NVD record and EPSS score) and
/// OSV records by id, into `dir`. Writes `SOURCES.sha256` listing each file's hash. Downloads are data:
/// nothing fetched is ever run.
pub async fn sync(
    dir: &Path,
    ghsa: &[String],
    cves: &[String],
    osv: &[String],
) -> Result<Vec<(String, String)>, KbError> {
    let mut files = fixed_files();
    for g in ghsa {
        let id = g.rsplit('/').next().unwrap_or(g);
        files.push((
            format!("ghsa/{id}.json"),
            format!("{RAW}/github/advisory-database/main/advisories/github-reviewed/{g}/{id}.json"),
        ));
    }
    let mut paced = Vec::new();
    for c in cves {
        let p = cve_path(c).ok_or_else(|| KbError::Other(format!("{c}: not a CVE id")))?;
        files.push((format!("cve/{c}.json"), format!("{RAW}/CVEProject/cvelistV5/main/{p}")));
        paced.push(format!("nvd/{c}.json"));
        files.push((format!("nvd/{c}.json"), format!("{NVD}?cveId={c}")));
    }
    if !cves.is_empty() {
        files.push(("epss.json".into(), format!("{EPSS}?cve={}", cves.join(","))));
    }
    for o in osv {
        let id = safe_id(o)?;
        files.push((format!("osv/{id}.json"), format!("{OSV}/{id}")));
    }
    let http = reqwest::Client::builder()
        .https_only(true)
        .timeout(std::time::Duration::from_secs(120))
        .user_agent(concat!("vf-kb/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| KbError::Other(e.to_string()))?;
    let mut out = Vec::new();
    let mut nvd_calls = 0;
    for (rel, url) in files {
        if paced.contains(&rel) {
            if nvd_calls > 0 {
                tokio::time::sleep(NVD_PACE).await;
            }
            nvd_calls += 1;
        }
        let r = http.get(&url).send().await.map_err(|e| KbError::Other(format!("{url}: {e}")))?;
        if !r.status().is_success() {
            return Err(KbError::Other(format!("{url}: HTTP {}", r.status())));
        }
        let bytes = r.bytes().await.map_err(|e| KbError::Other(format!("{url}: {e}")))?;
        let bytes = if url.ends_with(".zip") { unzip_one_xml(&url, &bytes)? } else { bytes.to_vec() };
        let path = dir.join(&rel);
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&path, &bytes)?;
        out.push((rel, hex::encode(Sha256::digest(&bytes))));
    }
    out.sort();
    let listing: String = out.iter().map(|(p, h)| format!("{h}  {p}\n")).collect();
    std::fs::write(dir.join("SOURCES.sha256"), listing)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    #[test]
    fn cve_paths_follow_the_cve_list_layout() {
        assert_eq!(super::cve_path("CVE-2021-41773").unwrap(), "cves/2021/41xxx/CVE-2021-41773.json");
        assert_eq!(super::cve_path("CVE-2020-8203").unwrap(), "cves/2020/8xxx/CVE-2020-8203.json");
        assert!(super::cve_path("GHSA-x").is_none());
    }

    #[test]
    fn a_cwe_zip_yields_its_single_xml_member() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file("cwec.xml", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(b"<Weakness_Catalog/>").unwrap();
            z.finish().unwrap();
        }
        assert_eq!(super::unzip_one_xml("test.zip", buf.get_ref()).unwrap(), b"<Weakness_Catalog/>");
    }

    #[test]
    fn a_member_that_unpacks_past_the_cap_is_refused() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file("cwec.xml", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(&[b' '; 4096]).unwrap();
            z.finish().unwrap();
        }
        // Exactly at the cap is fine; one byte over is not.
        assert_eq!(super::unzip_one_xml_capped("test.zip", buf.get_ref(), 4096).unwrap().len(), 4096);
        let e = super::unzip_one_xml_capped("test.zip", buf.get_ref(), 4095).unwrap_err();
        assert!(e.to_string().contains("unpacks past 4095 bytes"), "{e}");
    }
}

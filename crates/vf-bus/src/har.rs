//! HAR import and principal attribution.
//!
//! A HAR from your browser or another proxy carries live credentials. On import each request is attributed
//! to a scope principal by matching its credential against the vault, then the credential is dropped: the
//! history keeps *who*, never the token. Out-of-scope entries are counted and skipped, never stored.

use base64::Engine;
use serde::Deserialize;
use url::Url;
use vf_core::scope::ScopeFile;
use vf_http::{Credential, Vault};

use crate::history::{History, HistoryError, NewExchange, Source};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribution {
    Principal(String),
    /// No credential on the request.
    Anonymous,
    /// A credential that matches no principal in the vault.
    Unknown,
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn cookie_pairs(s: &str) -> Vec<String> {
    s.split(';').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
}

fn matches(cred: &Credential, h: &[(String, String)]) -> bool {
    let auth = header(h, "authorization");
    match cred {
        Credential::Bearer(t) => {
            auth.and_then(|a| a.strip_prefix("Bearer ").or_else(|| a.strip_prefix("bearer "))) == Some(t)
        }
        Credential::Basic { user, password } => auth
            .and_then(|a| a.strip_prefix("Basic "))
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim()).ok())
            .is_some_and(|d| d == format!("{user}:{password}").as_bytes()),
        Credential::Cookie(c) => header(h, "cookie").is_some_and(|have| {
            let have = cookie_pairs(have);
            cookie_pairs(c).iter().all(|p| have.contains(p))
        }),
        // A login principal's session is minted at run time, so a recorded one can't be matched to it.
        Credential::Login { .. } => false,
    }
}

/// Which scope principal sent a request, judged by its credential.
pub fn attribute(scope: &ScopeFile, vault: &dyn Vault, h: &[(String, String)]) -> Attribution {
    if header(h, "authorization").is_none() && header(h, "cookie").is_none() {
        return Attribution::Anonymous;
    }
    for p in &scope.principal {
        let Some(r) = &p.auth.vault_ref else { continue };
        if vault.credential(r).is_some_and(|c| matches(&c, h)) {
            return Attribution::Principal(p.name.clone());
        }
    }
    Attribution::Unknown
}

#[derive(Deserialize)]
struct Har {
    log: HarLog,
}
#[derive(Deserialize)]
struct HarLog {
    entries: Vec<HarEntry>,
}
#[derive(Deserialize)]
struct HarEntry {
    request: HarRequest,
    response: HarResponse,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarRequest {
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<HarHeader>,
    post_data: Option<HarPostData>,
}
#[derive(Deserialize)]
struct HarPostData {
    text: Option<String>,
}
#[derive(Deserialize)]
struct HarResponse {
    status: u16,
    #[serde(default)]
    headers: Vec<HarHeader>,
    content: Option<HarContent>,
}
#[derive(Deserialize)]
struct HarContent {
    text: Option<String>,
    encoding: Option<String>,
}
#[derive(Deserialize)]
struct HarHeader {
    name: String,
    value: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    /// Entries for URLs outside the scope: not stored.
    pub out_of_scope: usize,
    /// Stored, but with a credential that matches no principal.
    pub unattributed: usize,
    /// Entries that couldn't be read (bad URL, undecodable body).
    pub skipped: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("not a HAR file: {0}")]
    Parse(String),
    #[error("{0}")]
    History(#[from] HistoryError),
}

pub fn import_har(
    text: &str,
    scope: &ScopeFile,
    vault: &dyn Vault,
    history: &mut History,
) -> Result<ImportReport, ImportError> {
    let har: Har = serde_json::from_str(text).map_err(|e| ImportError::Parse(e.to_string()))?;
    let mut rep = ImportReport::default();
    for e in har.log.entries {
        let Ok(url) = Url::parse(&e.request.url) else {
            rep.skipped += 1;
            continue;
        };
        if !scope.is_in_scope(&url) {
            rep.out_of_scope += 1;
            continue;
        }
        let req_headers: Vec<(String, String)> = e.request.headers.into_iter().map(|h| (h.name, h.value)).collect();
        // HTTP/2 pseudo-headers (":authority" …) aren't real headers.
        let req_headers: Vec<(String, String)> = req_headers.into_iter().filter(|(k, _)| !k.starts_with(':')).collect();
        let principal = match attribute(scope, vault, &req_headers) {
            Attribution::Principal(p) => Some(p),
            Attribution::Anonymous => Some("anonymous".into()),
            Attribution::Unknown => {
                rep.unattributed += 1;
                None
            }
        };
        let resp_body = match e.response.content {
            Some(HarContent { text: Some(t), encoding: Some(enc) }) if enc == "base64" => {
                match base64::engine::general_purpose::STANDARD.decode(t) {
                    Ok(b) => b,
                    Err(_) => {
                        rep.skipped += 1;
                        continue;
                    }
                }
            }
            Some(HarContent { text: Some(t), .. }) => t.into_bytes(),
            _ => Vec::new(),
        };
        history.insert(
            scope,
            NewExchange {
                source: Source::Har,
                principal,
                method: e.request.method.to_ascii_uppercase(),
                url,
                req_headers,
                req_body: e.request.post_data.and_then(|p| p.text).map(String::into_bytes),
                status: e.response.status,
                resp_headers: e
                    .response
                    .headers
                    .into_iter()
                    .filter(|h| !h.name.starts_with(':'))
                    .map(|h| (h.name, h.value))
                    .collect(),
                resp_body,
                parent: None,
            },
        )?;
        rep.imported += 1;
    }
    Ok(rep)
}

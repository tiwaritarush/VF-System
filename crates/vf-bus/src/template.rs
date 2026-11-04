//! Turning concrete requests into route templates, resources and parameters, so history can be indexed
//! and compared across principals. Deterministic; no model.

use serde_json::Value;
use url::Url;
use vf_core::scope::ScopeFile;

/// True for path segments that look like object identifiers: numbers, UUIDs, long hex, or prefixed
/// tokens such as `evt_3f9a…` / `prj_a1`.
pub fn is_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let uuid = seg.len() == 36
        && seg
            .bytes()
            .enumerate()
            .all(|(i, b)| if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() });
    if uuid {
        return true;
    }
    if seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // prefix_token: a short lowercase prefix, an underscore, then a token containing a digit or 2+ chars.
    if let Some((prefix, rest)) = seg.split_once('_') {
        let prefix_ok = (2..=6).contains(&prefix.len()) && prefix.bytes().all(|b| b.is_ascii_lowercase());
        let rest_ok = !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && rest.bytes().any(|b| b.is_ascii_digit());
        return prefix_ok && rest_ok;
    }
    false
}

/// The door whose base is the longest prefix of `url` (on segment boundaries), if any.
pub fn door_for<'a>(scope: &'a ScopeFile, url: &Url) -> Option<&'a vf_core::scope::Door> {
    scope
        .door
        .iter()
        .filter(|d| {
            let Ok(base) = Url::parse(&d.base) else { return false };
            let bp = base.path().trim_end_matches('/');
            base.scheme() == url.scheme()
                && base.host_str() == url.host_str()
                && base.port_or_known_default() == url.port_or_known_default()
                && (url.path() == bp || url.path().starts_with(&format!("{bp}/")))
        })
        .max_by_key(|d| d.base.len())
}

/// The path relative to the door (or the whole path), with ID segments replaced by `{id}`.
pub fn template(scope: &ScopeFile, url: &Url) -> String {
    let path = match door_for(scope, url).and_then(|d| Url::parse(&d.base).ok()) {
        Some(base) => url.path()[base.path().trim_end_matches('/').len()..].to_string(),
        None => url.path().to_string(),
    };
    let t: Vec<&str> = path.split('/').map(|s| if is_id_segment(s) { "{id}" } else { s }).collect();
    let t = t.join("/");
    if t.is_empty() { "/".into() } else { t }
}

/// The resource a template addresses: its first static segment that isn't an API prefix or version.
pub fn resource(template: &str) -> Option<String> {
    template.split('/').find(|s| !s.is_empty() && *s != "{id}" && *s != "api" && !is_version(s)).map(String::from)
}

fn is_version(s: &str) -> bool {
    s.len() >= 2 && s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit())
}

/// A request parameter, for the history index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// `path`, `query` or `body`
    pub location: &'static str,
    pub name: String,
    pub value: String,
}

/// Parameters of a request: ID segments in the path (named after the segment before them), query pairs,
/// and the top-level scalar fields of a JSON body.
pub fn params(url: &Url, body: Option<&[u8]>) -> Vec<Param> {
    let mut out = Vec::new();
    let segs: Vec<&str> = url.path().split('/').collect();
    for (i, s) in segs.iter().enumerate() {
        if is_id_segment(s) {
            let before = if i > 0 { segs[i - 1] } else { "" };
            out.push(Param { location: "path", name: format!("{before}.id"), value: s.to_string() });
        }
    }
    for (k, v) in url.query_pairs() {
        out.push(Param { location: "query", name: k.into_owned(), value: v.into_owned() });
    }
    if let Some(Ok(Value::Object(o))) = body.map(serde_json::from_slice::<Value>) {
        for (k, v) in o {
            let value = match v {
                Value::String(s) => s,
                Value::Number(_) | Value::Bool(_) | Value::Null => v.to_string(),
                _ => continue,
            };
            out.push(Param { location: "body", name: k, value });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = include_str!("../../../lab/twinlab/vf-tests/scope.toml");

    #[test]
    fn id_segments() {
        for id in [
            "1003",
            "evt_3f9a1c2b4d5e6f708192a3b4",
            "prj_a1",
            "key_seed_a1",
            "550e8400-e29b-41d4-a716-446655440000",
            "0123456789abcdef0",
        ] {
            assert!(is_id_segment(id), "{id}");
        }
        for not_id in ["invoices", "v1", "api", "me", "secret", "prj_", "x_y", "projects_list", ""] {
            assert!(!is_id_segment(not_id), "{not_id}");
        }
    }

    #[test]
    fn templates_resources_and_params() {
        let scope = ScopeFile::load(SCOPE).unwrap();
        let u = Url::parse("http://127.0.0.1:8081/api/v1/invoices/1003?expand=notes").unwrap();
        assert_eq!(door_for(&scope, &u).unwrap().id, "api-v1");
        assert_eq!(template(&scope, &u), "/invoices/{id}");
        assert_eq!(resource("/invoices/{id}").as_deref(), Some("invoices"));
        let u2 = Url::parse("http://127.0.0.1:8081/api/v1/export/projects").unwrap();
        assert_eq!(door_for(&scope, &u2).unwrap().id, "export", "longest base wins");
        let p = params(&u, Some(br#"{"note":"x","amount":3,"tags":["a"]}"#));
        assert!(p.contains(&Param { location: "path", name: "invoices.id".into(), value: "1003".into() }));
        assert!(p.contains(&Param { location: "query", name: "expand".into(), value: "notes".into() }));
        assert!(p.contains(&Param { location: "body", name: "amount".into(), value: "3".into() }));
        assert!(!p.iter().any(|x| x.name == "tags"), "non-scalar body fields aren't parameters");
    }
}

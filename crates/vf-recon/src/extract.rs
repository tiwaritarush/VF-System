//! What a fetched document says about the surface: links, forms and scripts in HTML; API calls, routes and
//! hosts in JavaScript; robots.txt, sitemaps, OpenAPI documents and CSP headers. Pure functions over target
//! content (untrusted): they only ever produce candidate URLs, which the crawler checks against the scope.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// A reference found in a document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    /// As written: absolute, root-relative, or relative. `{name}` marks a value the code fills in.
    pub target: String,
    pub method: String,
    pub how: How,
    /// Query or body field names the reference shows.
    pub fields: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    Link,
    Script,
    Form,
    /// A call in a JS bundle (`fetch`, an API client wrapper, `EventSource`).
    JsCall,
    /// A path or URL string in a JS bundle, with no call site.
    JsString,
    Stream,
    Robots,
    Sitemap,
    OpenApi,
    Csp,
    /// A well-known location vf asks every host for (`/robots.txt`, `/openapi.json`, …).
    Probe,
    /// A redirect's `Location`.
    Redirect,
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("static regex"))
}

fn found(target: &str, method: &str, how: How) -> Found {
    Found { target: target.trim().to_string(), method: method.to_ascii_uppercase(), how, fields: BTreeSet::new() }
}

/// `href`, `src` and form `action` attributes.
pub fn html(body: &str) -> Vec<Found> {
    static ATTR: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    static INPUT: OnceLock<Regex> = OnceLock::new();
    let attr =
        re(&ATTR, r#"(?i)<(a|link|script|img|iframe|area|source)\b[^>]*?\s(href|src)\s*=\s*["']([^"'#][^"']*)["']"#);
    let form = re(&FORM, r#"(?is)<form\b([^>]*)>(.*?)</form>"#);
    let input = re(&INPUT, r#"(?i)<(?:input|select|textarea)\b[^>]*?\sname\s*=\s*["']([^"']+)["']"#);
    let mut out = Vec::new();
    for c in attr.captures_iter(body) {
        let how = if c[1].eq_ignore_ascii_case("script") { How::Script } else { How::Link };
        out.push(found(&c[3], "GET", how));
    }
    for c in form.captures_iter(body) {
        let attrs = &c[1];
        let get = |name: &str| {
            Regex::new(&format!(r#"(?i)\s{name}\s*=\s*["']([^"']*)["']"#))
                .ok()?
                .captures(attrs)
                .map(|m| m[1].to_string())
        };
        let action = get("action").unwrap_or_default();
        let method = get("method").unwrap_or_else(|| "GET".into());
        let mut f = found(if action.is_empty() { "." } else { &action }, &method, How::Form);
        f.fields = input.captures_iter(&c[2]).map(|m| m[1].to_string()).collect();
        out.push(f);
    }
    out
}

/// Split `a + "b" + c` at top-level `+`.
fn split_plus(expr: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut quote) = (Vec::new(), String::new(), 0i32, None::<char>);
    for ch in expr.chars() {
        match quote {
            Some(q) => {
                cur.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' | '`' => {
                    quote = Some(ch);
                    cur.push(ch);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    cur.push(ch);
                }
                ')' | ']' | '}' => {
                    depth -= 1;
                    cur.push(ch);
                }
                '+' if depth == 0 => out.push(std::mem::take(&mut cur)),
                _ => cur.push(ch),
            },
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// Evaluate a string expression with known constants; unknown parts become `{name}`.
fn eval(expr: &str, consts: &BTreeMap<String, String>) -> Option<String> {
    static TPL: OnceLock<Regex> = OnceLock::new();
    static CALL: OnceLock<Regex> = OnceLock::new();
    let tpl = re(&TPL, r"\$\{\s*([^}]*?)\s*\}");
    let call = re(&CALL, r"^[A-Za-z_$][\w$.]*\(\s*([A-Za-z_$][\w$.]*)?[^)]*\)$");
    let mut s = String::new();
    let mut any_literal = false;
    for part in split_plus(expr) {
        let p = part.as_str();
        if p.len() >= 2 && (p.starts_with('"') && p.ends_with('"') || p.starts_with('\'') && p.ends_with('\'')) {
            s.push_str(&p[1..p.len() - 1]);
            any_literal = true;
        } else if p.len() >= 2 && p.starts_with('`') && p.ends_with('`') {
            let inner = &p[1..p.len() - 1];
            let filled = tpl.replace_all(inner, |c: &regex::Captures| {
                let name = c[1].trim();
                consts.get(name).cloned().unwrap_or_else(|| format!("{{{}}}", ident(name)))
            });
            s.push_str(&filled);
            any_literal = true;
        } else if let Some(v) = consts.get(p) {
            s.push_str(v);
            any_literal = true;
        } else if let Some(c) = call.captures(p) {
            s.push_str(&format!("{{{}}}", c.get(1).map(|m| ident(m.as_str())).unwrap_or_else(|| "value".into())));
        } else if p.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$' || c == '.') {
            s.push_str(&format!("{{{}}}", ident(p)));
        } else {
            return None;
        }
    }
    any_literal.then_some(s)
}

fn ident(expr: &str) -> String {
    let last = expr.rsplit(['.', '(', ' ']).find(|s| !s.is_empty()).unwrap_or("value");
    let clean: String = last.chars().filter(|c| c.is_alphanumeric() || *c == '_').collect();
    if clean.is_empty() { "value".into() } else { clean }
}

/// `{hostServer}/rest/basket/{t}` → `/rest/basket/{t}`: a value the code fills in right before the first `/`
/// is the origin it calls (`${this.hostServer}/…`, `${baseUrl}/…`), not part of the path.
fn strip_origin(p: String) -> String {
    match (p.starts_with('{'), p.find("}/")) {
        (true, Some(i)) if !p[1..i].contains(['{', '}', '/']) => p[i + 1..].to_string(),
        _ => p,
    }
}

fn looks_like_path(s: &str) -> bool {
    (s.starts_with('/') && s.len() > 1 && !s.starts_with("//") && !s.contains(' ') && !s.contains('\n'))
        || s.starts_with("http://")
        || s.starts_with("https://")
}

/// Object-literal keys (`{ a, b: 1, c }`) at the start of `rest`.
fn object_keys(rest: &str) -> BTreeSet<String> {
    let rest = rest.trim_start();
    let Some(body) = rest.strip_prefix('{') else { return BTreeSet::new() };
    let mut depth = 1;
    let mut end = body.len();
    for (i, ch) in body.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = i;
                    break;
                }
            }
            _ => {}
        }
    }
    static KEY: OnceLock<Regex> = OnceLock::new();
    let key = re(&KEY, r"^\s*([A-Za-z_$][\w$]*)\s*(?::|$)");
    let inner = &body[..end];
    // Only top-level keys: drop nested objects first, then read each comma-separated entry.
    let flat = Regex::new(r"\{[^{}]*\}").map(|r| r.replace_all(inner, "0").into_owned()).unwrap_or_default();
    flat.split(',').filter_map(|e| key.captures(e).map(|c| c[1].to_string())).collect()
}

/// API calls, routes and hosts in a JS bundle.
pub fn js(body: &str) -> Vec<Found> {
    static CONST: OnceLock<Regex> = OnceLock::new();
    static CALL: OnceLock<Regex> = OnceLock::new();
    static FETCH: OnceLock<Regex> = OnceLock::new();
    static ES: OnceLock<Regex> = OnceLock::new();
    static STR: OnceLock<Regex> = OnceLock::new();
    static CLIENT: OnceLock<Regex> = OnceLock::new();
    let konst = re(&CONST, r#"(?m)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*("[^"\n]*"|'[^'\n]*')\s*;"#);
    // A wrapper call: name("METHOD", <path expr>[, <body>])
    let call = re(&CALL, r#"\b[A-Za-z_$][\w$]*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,\s*"#);
    let fetch = re(&FETCH, r#"\bfetch\(\s*"#);
    let es = re(&ES, r#"\bnew\s+EventSource\(\s*"#);
    // An HTTP client's method call: `this.http.get(…)`, `axios.post(…)`, `api.delete(…)`.
    let client = re(&CLIENT, r#"\.(get|post|put|patch|delete|head)\(\s*"#);
    // Quoted strings, including template literals with nothing filled in (`` `/api/Cards` ``).
    let string = re(
        &STR,
        r#""(/[A-Za-z0-9_\-./{}]+|https?://[^"\s]+)"|'(/[A-Za-z0-9_\-./{}]+|https?://[^'\s]+)'|`(/[A-Za-z0-9_\-./]+|https?://[^`\s$]+)`"#,
    );
    let consts: BTreeMap<String, String> =
        konst.captures_iter(body).map(|c| (c[1].to_string(), c[2][1..c[2].len() - 1].to_string())).collect();

    // The path expression runs to the first top-level comma or closing paren.
    let take_expr = |rest: &str| -> (String, usize) {
        let (mut depth, mut quote, mut end) = (0i32, None::<char>, rest.len());
        for (i, ch) in rest.char_indices() {
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None => match ch {
                    '"' | '\'' | '`' => quote = Some(ch),
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' if depth == 0 => {
                        end = i;
                        break;
                    }
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        end = i;
                        break;
                    }
                    _ => {}
                },
            }
        }
        (rest[..end].trim().to_string(), end)
    };
    // Assignments of a path prefix (`host=this.hostServer+`/rest/products``, `this.base = API + "/v2"`), by
    // position: a call reads `this.host` from the nearest one before it, which in a minified bundle is its own
    // class's field.
    static ASSIGN: OnceLock<Regex> = OnceLock::new();
    let assign = re(&ASSIGN, r"(?:\bthis\.|[;{}\s,(])([A-Za-z_$][\w$]*)\s*=");
    let mut prefixes: Vec<(usize, String, String)> = Vec::new();
    for m in assign.captures_iter(body) {
        let end = m.get(0).map(|g| g.end()).unwrap_or(0);
        if matches!(body[end..].chars().next(), Some('=' | '>')) {
            continue; // `==`, `=>`
        }
        let rest = &body[end..];
        let stmt = &rest[..rest.find([';', '\n']).unwrap_or(rest.len())];
        let (expr, _) = take_expr(stmt);
        if let Some(v) = eval(&expr, &consts).filter(|v| looks_like_path(&strip_origin(v.clone()))) {
            prefixes.push((end, m[1].to_string(), v));
        }
    }
    let scoped = |at: usize| -> BTreeMap<String, String> {
        let mut c = consts.clone();
        for (_, name, v) in prefixes.iter().take_while(|(off, ..)| *off < at) {
            c.insert(format!("this.{name}"), v.clone());
            c.insert(name.clone(), v.clone());
        }
        c
    };
    let mut out = Vec::new();
    // Byte ranges of the path expressions already read, so their string pieces aren't read again as routes.
    let mut used: Vec<(usize, usize)> = Vec::new();
    for m in call.captures_iter(body) {
        let start = m.get(0).map(|g| g.end()).unwrap_or(0);
        let (expr, len) = take_expr(&body[start..]);
        if let Some(path) = eval(&expr, &scoped(start)).map(strip_origin).filter(|p| looks_like_path(p)) {
            let mut f = found(&path, &m[1], How::JsCall);
            let after = &body[start + len..];
            if let Some(rest) = after.strip_prefix(',') {
                f.fields = object_keys(rest);
            }
            used.push((start, start + len));
            out.push(f);
        }
    }
    for m in client.captures_iter(body) {
        let start = m.get(0).map(|g| g.end()).unwrap_or(0);
        if used.iter().any(|(a, b)| start >= *a && start < *b) {
            continue;
        }
        let (expr, len) = take_expr(&body[start..]);
        // Only a path: `form.get('email')` and `map.get(key)` aren't calls to the server.
        let Some(path) = eval(&expr, &scoped(start)).map(strip_origin).filter(|p| looks_like_path(p)) else {
            continue;
        };
        let mut f = found(&path, &m[1], How::JsCall);
        if let Some(rest) = body[start + len..].strip_prefix(',') {
            f.fields = object_keys(rest);
        }
        used.push((start, start + len));
        out.push(f);
    }
    static METHOD: OnceLock<Regex> = OnceLock::new();
    let method_re = re(&METHOD, r#"method\s*:\s*["']([A-Za-z]+)["']"#);
    for (rx, how) in [(fetch, How::JsCall), (es, How::Stream)] {
        for m in rx.find_iter(body) {
            let (expr, len) = take_expr(&body[m.end()..]);
            let Some(path) = eval(&expr, &scoped(m.end())).map(strip_origin).filter(|p| looks_like_path(p)) else {
                continue;
            };
            used.push((m.end(), m.end() + len));
            // fetch(url, { method: "…" }): only this call's own options; an EventSource is always a GET.
            let method = match how {
                How::Stream => "GET".to_string(),
                _ => body[m.end() + len..]
                    .strip_prefix(',')
                    .map(|rest| take_expr(rest).0)
                    .and_then(|opts| method_re.captures(&opts).map(|c| c[1].to_string()))
                    .unwrap_or_else(|| "GET".into()),
            };
            out.push(found(&path, &method, how));
        }
    }
    // Strings that are paths or URLs with no call site (a constant used elsewhere, a host).
    for c in string.captures_iter(body) {
        let Some(g) = c.get(1).or(c.get(2)).or(c.get(3)) else { continue };
        let s = g.as_str();
        if used.iter().any(|(a, b)| g.start() >= *a && g.end() <= *b)
            || consts.values().any(|v| v == s && !s.starts_with("http"))
        {
            continue;
        }
        out.push(found(s, "GET", How::JsString));
    }
    // A bundle that joins URLs at run time from a short service prefix (`og="identity/"`) and a relative path
    // (`GET_USER:"api/v2/user/dashboard"`): pair every prefix with every path. Recon checks each against the
    // scope and budget, so a wrong pair costs one GET and becomes nothing. Only when both kinds appear.
    static PREFIX: OnceLock<Regex> = OnceLock::new();
    static RELPATH: OnceLock<Regex> = OnceLock::new();
    let prefix = re(&PREFIX, r#"["']([a-z]+/)["']"#);
    let relpath = re(&RELPATH, r#"["'](api/[A-Za-z0-9_./-]+)["']"#);
    let services: BTreeSet<String> =
        prefix.captures_iter(body).map(|c| c[1].to_string()).filter(|s| s.len() <= 24).collect();
    let rel: BTreeSet<String> = relpath.captures_iter(body).map(|c| c[1].to_string()).collect();
    if !services.is_empty() && !rel.is_empty() {
        for service in &services {
            for path in &rel {
                out.push(found(&format!("/{service}{path}"), "GET", How::JsString));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `Disallow`/`Allow` paths and `Sitemap` URLs. Disallowed paths come back with `fields = {"disallow"}`.
pub fn robots(body: &str) -> Vec<Found> {
    let mut out = Vec::new();
    for line in body.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        if v.is_empty() || v == "/" {
            continue;
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "disallow" => {
                let mut f = found(v, "GET", How::Robots);
                f.fields.insert("disallow".into());
                out.push(f);
            }
            "allow" => out.push(found(v, "GET", How::Robots)),
            "sitemap" => out.push(found(v, "GET", How::Sitemap)),
            _ => {}
        }
    }
    out
}

pub fn sitemap(body: &str) -> Vec<Found> {
    static LOC: OnceLock<Regex> = OnceLock::new();
    re(&LOC, r"(?is)<loc>\s*([^<]+?)\s*</loc>").captures_iter(body).map(|c| found(&c[1], "GET", How::Sitemap)).collect()
}

/// Every path and method in an OpenAPI 3 / Swagger 2 document, with parameter and body field names.
pub fn openapi(doc: &Value) -> Vec<Found> {
    let mut out = Vec::new();
    let Some(paths) = doc.get("paths").and_then(Value::as_object) else { return out };
    for (path, item) in paths {
        let Some(item) = item.as_object() else { continue };
        for (method, op) in item {
            if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete" | "head" | "options") {
                continue;
            }
            let mut f = found(path, method, How::OpenApi);
            for p in op.get("parameters").and_then(Value::as_array).into_iter().flatten() {
                if let Some(n) = p.get("name").and_then(Value::as_str) {
                    if p.get("in").and_then(Value::as_str) != Some("path") {
                        f.fields.insert(n.to_string());
                    }
                }
            }
            let props =
                op.pointer("/requestBody/content/application~1json/schema/properties").and_then(Value::as_object);
            f.fields.extend(props.into_iter().flat_map(|p| p.keys().cloned()));
            out.push(f);
        }
    }
    out
}

/// Origins a Content-Security-Policy lets the page talk to.
pub fn csp(header: &str) -> Vec<Found> {
    header
        .split(';')
        .flat_map(|d| d.split_whitespace().skip(1))
        .filter(|t| t.starts_with("http://") || t.starts_with("https://"))
        .map(|t| found(&format!("{}/", t.trim_end_matches('/')), "GET", How::Csp))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn javascript_calls_become_endpoints_with_methods_and_fields() {
        let src = r#"
          const API = "/api/v1";
          const call = (method, path, body) => fetch(path, { method });
          const a = () => call("GET", API + "/invoices");
          const b = (id) => call("GET", `${API}/invoices/${id}`);
          const c = (name, scopes, role) => call("POST", API + "/keys", { name, scopes, role_id: 1, role });
          const d = (email) => call("GET", `${API}/directory?email=${encodeURIComponent(email)}`);
          const e = () => new EventSource(API + "/activity");
          const f = (id) => fetch("/api/v2/items/" + id, { method: "DELETE" });
          const ADMIN = "http://admin.example.test/";
          const g = (lang) => fetch(`/static/i18n/${lang}.json`);
        "#;
        let got: Vec<(String, String, How)> = js_endpoints(src);
        for want in [
            ("/api/v1/invoices", "GET", How::JsCall),
            ("/api/v1/invoices/{id}", "GET", How::JsCall),
            ("/api/v1/keys", "POST", How::JsCall),
            ("/api/v1/directory?email={email}", "GET", How::JsCall),
            ("/api/v1/activity", "GET", How::Stream),
            ("/api/v2/items/{id}", "DELETE", How::JsCall),
            ("http://admin.example.test/", "GET", How::JsString),
            ("/static/i18n/{lang}.json", "GET", How::JsCall),
        ] {
            assert!(got.contains(&(want.0.to_string(), want.1.to_string(), want.2)), "{want:?} in {got:#?}");
        }
        let keys = js(src).into_iter().find(|f| f.target == "/api/v1/keys").unwrap();
        assert_eq!(keys.fields, ["name", "role", "role_id", "scopes"].map(String::from).into());
        assert!(!got.iter().any(|(t, _, _)| t == "/api/v1"), "a constant isn't an endpoint by itself");
    }

    #[test]
    fn angular_http_client_calls_and_template_literals() {
        // Shapes from Juice Shop's production bundle: each service class has its own `host` field.
        let src = r#"getAll(){return this.http.get(`${this.hostServer}/api/Addresss`).pipe(X(t=>t.data))}
            get(t){return this.http.get(`${this.hostServer}/rest/basket/${t}`)}
            save(t,i){return this.http.put(`${this.hostServer}/api/Products/${t}`,{description:i})}
            remove(t){return this.http.delete(this.hostServer+"/api/Cards/"+t)}
            n=`/api/Complaints`; email=this.form.get('email'); v=cache.get(key);
            class R{hostServer=L.hostServer;host=this.hostServer+`/rest/products`;get(t){return this.http.get(`${this.host}/${t}/reviews`)}
              patch(t){return this.http.patch(`${this.host}/reviews`,t)}}
            class T{hostServer=L.hostServer;host=this.hostServer+`/rest/track-order`;find(t){return this.http.get(`${this.host}/${t}`)}}"#;
        let got = js_endpoints(src);
        for want in [
            ("/api/Addresss", "GET", How::JsCall),
            ("/rest/basket/{t}", "GET", How::JsCall),
            ("/api/Products/{t}", "PUT", How::JsCall),
            ("/api/Cards/{t}", "DELETE", How::JsCall),
            ("/api/Complaints", "GET", How::JsString),
            ("/rest/products/{t}/reviews", "GET", How::JsCall),
            ("/rest/products/reviews", "PATCH", How::JsCall),
            ("/rest/track-order/{t}", "GET", How::JsCall),
        ] {
            assert!(got.contains(&(want.0.to_string(), want.1.to_string(), want.2)), "{want:?} in {got:#?}");
        }
        let put = js(src).into_iter().find(|f| f.method == "PUT").unwrap();
        assert_eq!(put.fields, ["description"].map(String::from).into());
        assert!(!got.iter().any(|(t, ..)| t.contains("email") || t.contains("key")), "{got:#?}");
        assert_eq!(strip_origin("{a}{b}/x".into()), "{a}{b}/x", "only a single leading value is an origin");
    }

    fn js_endpoints(body: &str) -> Vec<(String, String, How)> {
        js(body).into_iter().map(|f| (f.target, f.method, f.how)).collect()
    }

    #[test]
    fn service_prefixes_and_relative_api_paths_are_paired() {
        // crAPI's bundle: minified prefix variables next to object-literal relative paths.
        let src = r#"og="identity/",ig="workshop/",lg="community/";
            const api={GET_USER:"api/v2/user/dashboard",GET_VEHICLES:"api/v2/vehicle/vehicles",
            ORDERS:"api/shop/orders/all"};"#;
        let got = js_endpoints(src);
        for want in [
            ("/identity/api/v2/vehicle/vehicles", "GET", How::JsString),
            ("/workshop/api/shop/orders/all", "GET", How::JsString),
            ("/community/api/v2/user/dashboard", "GET", How::JsString),
        ] {
            assert!(got.contains(&(want.0.to_string(), want.1.to_string(), want.2)), "{want:?} in {got:#?}");
        }
        // One kind alone is not enough to imagine a URL.
        for only in ["const a = 'identity/';", "const b = 'api/v2/x';"] {
            assert!(js(only).iter().all(|f| f.how != How::JsString), "{only}: {got:#?}");
        }
    }

    #[test]
    fn html_robots_sitemap_openapi_and_csp() {
        let h = r##"<a href="/pricing">P</a><script src="/static/main.js"></script><a href="#top">x</a>
                   <form method="post" action="/auth/login"><input name="username"><input name="password"></form>"##;
        let f = html(h);
        assert_eq!(f.len(), 3);
        let form = f.iter().find(|x| x.how == How::Form).unwrap();
        assert_eq!((form.method.as_str(), form.fields.len()), ("POST", 2));
        let r = robots("User-agent: *\nDisallow: /lab/\nAllow: /public\nSitemap: /sitemap.xml\nDisallow:\n");
        assert_eq!(r.len(), 3);
        assert!(r[0].fields.contains("disallow"));
        assert_eq!(sitemap("<urlset><url><loc>/a</loc></url><url><loc> /b </loc></url></urlset>").len(), 2);
        let doc: Value = serde_json::from_str(r#"{"paths":{"/x/{id}":{"get":{"parameters":[{"name":"id","in":"path"},{"name":"q","in":"query"}]},"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"role":{}}}}}}}}}}"#).unwrap();
        let o = openapi(&doc);
        assert_eq!(o.len(), 2);
        assert!(o.iter().any(|f| f.method == "GET" && f.fields.contains("q")));
        assert!(o.iter().any(|f| f.method == "POST" && f.fields.contains("role")));
        let c = csp("default-src 'self'; connect-src 'self' http://api.example.test:8081 https://cdn.example.test");
        assert_eq!(
            c.iter().map(|f| f.target.as_str()).collect::<Vec<_>>(),
            ["http://api.example.test:8081/", "https://cdn.example.test/"]
        );
    }
}

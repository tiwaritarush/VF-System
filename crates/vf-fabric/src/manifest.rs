//! `vf.tool/1`: one manifest per tool, reviewed like code. The model never writes a command line: it fills
//! typed arguments, vf checks them, and vf renders the argv.
//!
//! ```toml
//! format = "vf.tool/1"
//! [tool]
//! name = "httpx"
//! version = "1.6.10"
//! repo = "https://github.com/projectdiscovery/httpx"
//! commit = "…40 hex…"
//! license = "MIT"
//! class = "C2"
//! image = "vf-tools/httpx:1.6.10"
//! entrypoint = ["/usr/local/bin/httpx"]
//! fixed = ["-json", "-silent"]
//!
//! [[arg]]
//! name = "target"
//! type = "url"
//! required = true
//! render = ["-u", "{value}"]
//!
//! [parser]
//! format = "httpx"
//!
//! [limits]
//! rate = 5
//! timeout_s = 120
//! memory = "256m"
//! cpus = "0.5"
//! ```

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use vf_core::scope::{CapabilityClass, ScopeFile};

pub const FORMAT: &str = "vf.tool/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub tool: Tool,
    #[serde(default)]
    pub arg: Vec<Arg>,
    pub parser: ParserSpec,
    pub limits: Limits,
    /// How the image is built from the pinned source (PLAN §5b supply chain).
    pub build: Option<Build>,
}

/// A reproducible build: a recipe in this repository, its build arguments, and every pinned input it pulls
/// in besides the tool's own source (templates, wordlists).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    /// A Dockerfile path relative to the repository root. It gets `REPO` and `COMMIT` as build arguments.
    pub recipe: String,
    #[serde(default)]
    pub args: BTreeMap<String, String>,
    #[serde(default)]
    pub input: Vec<BuildInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInput {
    pub name: String,
    pub repo: String,
    pub commit: String,
    pub license: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    pub version: String,
    /// Where its source is: an `https://` repository, or `vf:<path>` for a tool built from this repository.
    pub repo: String,
    /// The exact commit the image was built from (required for an external repository). Every run also
    /// records the image's content id.
    #[serde(default)]
    pub commit: Option<String>,
    pub license: String,
    /// Its capability class: it can't run under a lower one, and the scope must allow it.
    pub class: CapabilityClass,
    /// The sandbox image, built from that commit.
    pub image: String,
    pub entrypoint: Vec<String>,
    /// Arguments always passed, before the typed ones (output format, quiet mode).
    #[serde(default)]
    pub fixed: Vec<String>,
    /// Fixed environment (offline databases, update checks off). Never a proxy variable: vf sets those.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgType {
    /// A URL, which must be in the signed scope.
    Url,
    Int,
    Bool,
    /// One of `values`.
    Enum,
    /// Free text: never starting with `-`, no control characters.
    Text,
    /// A directory on the operator's machine (source, an SBOM, JS bundles) for an offline (C0) tool. It's
    /// mounted read-only at `/input`, and `{value}` renders as `/input`. At most one per manifest.
    Path,
    /// A DNS name the signed scope covers (for passive tools that enumerate a domain).
    Domain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arg {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: ArgType,
    #[serde(default)]
    pub required: bool,
    /// How it becomes argv: each item, with `{value}` replaced. For a `bool`, rendered only when true.
    pub render: Vec<String>,
    #[serde(default)]
    pub values: Vec<String>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    /// A URL argument may be given more than once.
    #[serde(default)]
    pub repeat: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParserSpec {
    /// One of [`PARSERS`].
    pub format: String,
    /// Read this file (under `/out/`, a temporary directory mounted for the run) instead of stdout.
    pub file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Connections or requests per second through the egress proxy (the kernel's budget applies on top).
    pub rate: u32,
    pub timeout_s: u32,
    pub memory: String,
    pub cpus: String,
    #[serde(default = "default_pids")]
    pub pids: u32,
    /// Most requests one run may make through the egress proxy.
    #[serde(default = "default_max")]
    pub max_requests: u32,
}

fn default_pids() -> u32 {
    256
}
fn default_max() -> u32 {
    1000
}

pub const PARSERS: &[&str] = &[
    "httpx",
    "ffuf",
    "katana",
    "nuclei",
    "gitleaks",
    "sarif",
    "subfinder",
    "urls",
    "feroxbuster",
    "testssl",
    "x8",
    "trufflehog",
];

impl Manifest {
    pub fn load(text: &str) -> Result<Self, String> {
        let m: Manifest = toml::from_str(text).map_err(|e| e.to_string())?;
        m.check()?;
        Ok(m)
    }

    fn check(&self) -> Result<(), String> {
        let t = &self.tool;
        if self.format != FORMAT {
            return Err(format!("expected format \"{FORMAT}\""));
        }
        if t.name.is_empty()
            || t.name.len() > 48
            || !t.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err("tool.name must be [a-z0-9_-]".into());
        }
        if t.class == CapabilityClass::C5 {
            return Err("C5 (destructive / DoS) tools are never included".into());
        }
        let external = t.repo.starts_with("https://");
        if !external && !t.repo.starts_with("vf:") {
            return Err("tool.repo must be an https:// repository or vf:<path> in this repository".into());
        }
        match &t.commit {
            Some(c) if c.len() != 40 || !c.bytes().all(|b| b.is_ascii_hexdigit()) => {
                return Err("tool.commit must be the full 40-hex commit the image was built from".into());
            }
            None if external => return Err("tool.commit is required for an external repository".into()),
            _ => {}
        }
        if t.image.is_empty() || t.entrypoint.is_empty() {
            return Err("tool.image and tool.entrypoint are required".into());
        }
        if !PARSERS.contains(&self.parser.format.as_str()) {
            return Err(format!("parser.format must be one of {PARSERS:?}"));
        }
        if let Some(f) = &self.parser.file {
            // One name directly in /out: no subdirectory the tool could replace with a link.
            let rest = f.strip_prefix("/out/").unwrap_or_default();
            if rest.is_empty() || rest.contains('/') || rest == "." || rest == ".." {
                return Err("parser.file must be a file directly in /out/".into());
            }
        }
        for (k, v) in &t.env {
            let ok_key = !k.is_empty() && k.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !ok_key || k.to_ascii_uppercase().contains("PROXY") || v.chars().any(char::is_control) {
                return Err(format!("tool.env.{k}: an uppercase name, not a proxy variable, no control characters"));
            }
        }
        if let Some(b) = &self.build {
            if b.recipe.starts_with('/') || b.recipe.split('/').any(|c| c == "..") {
                return Err("build.recipe must be a path inside this repository".into());
            }
            for i in &b.input {
                if !i.repo.starts_with("https://")
                    || i.commit.len() != 40
                    || !i.commit.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    return Err(format!("build.input {}: an https:// repo and a 40-hex commit", i.name));
                }
            }
        }
        let mut names = BTreeSet::new();
        for a in &self.arg {
            if !names.insert(&a.name) {
                return Err(format!("duplicate arg {}", a.name));
            }
            if a.render.is_empty() || (a.ty != ArgType::Bool && !a.render.iter().any(|r| r.contains("{value}"))) {
                return Err(format!("arg {}: render needs {{value}}", a.name));
            }
            if a.ty == ArgType::Enum && a.values.is_empty() {
                return Err(format!("arg {}: an enum needs values", a.name));
            }
            if a.ty == ArgType::Path && (a.repeat || t.class != CapabilityClass::C0) {
                return Err(format!("arg {}: a path is one input directory, for a C0 (offline) tool", a.name));
            }
            if a.ty == ArgType::Url && t.class == CapabilityClass::C0 {
                return Err(format!("arg {}: a C0 tool is offline; it takes no URLs", a.name));
            }
        }
        if self.arg.iter().filter(|a| a.ty == ArgType::Path).count() > 1 {
            return Err("at most one path argument".into());
        }
        if self.limits.rate == 0 || self.limits.timeout_s == 0 {
            return Err("limits.rate and limits.timeout_s must be positive".into());
        }
        Ok(())
    }

    /// The host directory a C0 tool reads (its `path` argument), canonicalized.
    pub fn input(&self, args: &BTreeMap<String, Vec<Value>>) -> Result<Option<std::path::PathBuf>, String> {
        let Some(a) = self.arg.iter().find(|a| a.ty == ArgType::Path) else { return Ok(None) };
        match args.get(&a.name).and_then(|v| v.first()).and_then(Value::as_str) {
            None => Ok(None),
            Some(p) => std::fs::canonicalize(p).map(Some).map_err(|e| format!("{}: {p}: {e}", a.name)),
        }
    }

    /// Check typed arguments and render the argv. URLs must be in scope; text can't smuggle a flag.
    pub fn argv(&self, args: &BTreeMap<String, Vec<Value>>, scope: &ScopeFile) -> Result<Vec<String>, String> {
        for k in args.keys() {
            if !self.arg.iter().any(|a| &a.name == k) {
                return Err(format!("{}: no argument {k}", self.tool.name));
            }
        }
        let mut out = self.tool.entrypoint.clone();
        out.extend(self.tool.fixed.iter().cloned());
        for a in &self.arg {
            let given = args.get(&a.name).cloned().unwrap_or_default();
            if given.is_empty() {
                if a.required {
                    return Err(format!("{}: {} is required", self.tool.name, a.name));
                }
                continue;
            }
            if given.len() > 1 && !a.repeat {
                return Err(format!("{}: {} takes one value", self.tool.name, a.name));
            }
            for v in given {
                let value = match a.ty {
                    ArgType::Url => {
                        let s = v.as_str().ok_or_else(|| format!("{}: a URL", a.name))?;
                        let u = Url::parse(s).map_err(|e| format!("{}: {e}", a.name))?;
                        if !matches!(u.scheme(), "http" | "https") || !scope.is_in_scope(&u) {
                            return Err(format!("{}: {s} is not in the signed scope", a.name));
                        }
                        u.to_string()
                    }
                    ArgType::Int => {
                        let n = v.as_i64().ok_or_else(|| format!("{}: an integer", a.name))?;
                        if a.min.is_some_and(|m| n < m) || a.max.is_some_and(|m| n > m) {
                            return Err(format!("{}: {n} is out of range", a.name));
                        }
                        n.to_string()
                    }
                    ArgType::Bool => {
                        if v.as_bool().ok_or_else(|| format!("{}: true or false", a.name))? {
                            out.extend(a.render.iter().cloned());
                        }
                        continue;
                    }
                    ArgType::Enum => {
                        let s = v.as_str().unwrap_or_default();
                        if !a.values.iter().any(|x| x == s) {
                            return Err(format!("{}: one of {:?}", a.name, a.values));
                        }
                        s.to_string()
                    }
                    ArgType::Domain => {
                        let d = v.as_str().ok_or_else(|| format!("{}: a domain", a.name))?.to_ascii_lowercase();
                        let dns = !d.is_empty()
                            && d.len() <= 253
                            && d.split('.').all(|l| {
                                !l.is_empty()
                                    && l.len() <= 63
                                    && !l.starts_with('-')
                                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            });
                        let covered = ["https", "http"]
                            .iter()
                            .any(|sch| Url::parse(&format!("{sch}://{d}/")).is_ok_and(|u| scope.is_in_scope(&u)));
                        if !dns || !covered {
                            return Err(format!("{}: {d} is not a domain the signed scope covers", a.name));
                        }
                        d
                    }
                    ArgType::Path => {
                        let s = v.as_str().ok_or_else(|| format!("{}: a directory", a.name))?;
                        if !std::path::Path::new(s).is_dir() {
                            return Err(format!("{}: {s} is not a directory", a.name));
                        }
                        "/input".to_string()
                    }
                    ArgType::Text => {
                        let s = v.as_str().ok_or_else(|| format!("{}: text", a.name))?;
                        if s.starts_with('-') || s.chars().any(char::is_control) || s.len() > 512 {
                            return Err(format!("{}: text can't start with '-' or hold control characters", a.name));
                        }
                        s.to_string()
                    }
                };
                out.extend(a.render.iter().map(|r| r.replace("{value}", &value)));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");

    fn manifest(extra: &str) -> String {
        format!(
            r#"format = "vf.tool/1"
[tool]
name = "ffuf"
version = "2.1.0"
repo = "https://github.com/ffuf/ffuf"
commit = "0123456789abcdef0123456789abcdef01234567"
license = "MIT"
class = "C2"
image = "vf-tools/ffuf:2.1.0"
entrypoint = ["/ffuf"]
fixed = ["-of", "json", "-o", "/dev/stdout", "-s"]
[[arg]]
name = "url"
type = "url"
required = true
render = ["-u", "{{value}}"]
[[arg]]
name = "rate"
type = "int"
min = 1
max = 20
render = ["-rate", "{{value}}"]
[[arg]]
name = "match"
type = "enum"
values = ["all", "200,204,301,302,307,401,403"]
render = ["-mc", "{{value}}"]
[[arg]]
name = "extension"
type = "text"
render = ["-e", "{{value}}"]
[[arg]]
name = "recursion"
type = "bool"
render = ["-recursion"]
[parser]
format = "ffuf"
[limits]
rate = 5
timeout_s = 600
memory = "256m"
cpus = "0.5"
{extra}"#
        )
    }

    #[test]
    fn typed_arguments_render_and_nothing_else_does() {
        let scope = ScopeFile::load(SCOPE).unwrap();
        let m = Manifest::load(&manifest("")).unwrap();
        let args = |pairs: &[(&str, Value)]| {
            pairs.iter().map(|(k, v)| (k.to_string(), vec![v.clone()])).collect::<BTreeMap<String, Vec<Value>>>()
        };
        let argv = m
            .argv(
                &args(&[
                    ("url", json!("http://127.0.0.1:8081/FUZZ")),
                    ("rate", json!(5)),
                    ("recursion", json!(true)),
                    ("extension", json!(".bak")),
                ]),
                &scope,
            )
            .unwrap();
        assert_eq!(
            argv,
            [
                "/ffuf",
                "-of",
                "json",
                "-o",
                "/dev/stdout",
                "-s",
                "-u",
                "http://127.0.0.1:8081/FUZZ",
                "-rate",
                "5",
                "-e",
                ".bak",
                "-recursion"
            ]
        );
        let bad: &[(&[(&str, Value)], &str)] = &[
            (&[], "url is required"),
            (&[("url", json!("http://203.0.113.9/"))], "not in the signed scope"),
            (&[("url", json!("http://127.0.0.1:8081/lab/reset"))], "not in the signed scope"),
            (&[("url", json!("file:///etc/passwd"))], "not in the signed scope"),
            (&[("url", json!("http://127.0.0.1:8081/")), ("rate", json!(500))], "out of range"),
            (&[("url", json!("http://127.0.0.1:8081/")), ("match", json!("500"))], "one of"),
            (&[("url", json!("http://127.0.0.1:8081/")), ("extension", json!("-o/etc/x"))], "can't start with '-'"),
            (&[("url", json!("http://127.0.0.1:8081/")), ("extension", json!("a\nb"))], "control characters"),
            (&[("url", json!("http://127.0.0.1:8081/")), ("proxy", json!("http://evil/"))], "no argument proxy"),
        ];
        for (a, want) in bad {
            let e = m.argv(&args(a), &scope).unwrap_err();
            assert!(e.contains(want), "{a:?}: {e}");
        }
    }

    #[test]
    fn manifests_are_checked_before_anything_runs() {
        let cases = [
            (manifest("").replace("class = \"C2\"", "class = \"C5\""), "C5"),
            (manifest("").replace("commit = \"0123456789abcdef0123456789abcdef01234567\"\n", ""), "commit is required"),
            (manifest("").replace("0123456789abcdef0123456789abcdef01234567", "v2.1.0"), "40-hex"),
            (manifest("").replace("https://github.com/ffuf/ffuf", "/opt/ffuf"), "https:// repository"),
            (manifest("").replace("format = \"ffuf\"", "format = \"stdout\""), "parser.format"),
            (manifest("").replace("render = [\"-u\", \"{value}\"]", "render = [\"-u\"]"), "render needs {value}"),
            (format!("{}\n[[arg]]\nname = \"src\"\ntype = \"path\"\nrender = [\"{{value}}\"]\n", manifest("")), "C0"),
        ];
        for (text, want) in cases {
            let e = Manifest::load(&text).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        // An offline tool takes a directory, mounted at /input, and no URLs.
        let c0 = manifest("")
            .replace("class = \"C2\"", "class = \"C0\"")
            .replace("type = \"url\"\nrequired = true", "type = \"path\"\nrequired = true");
        let m = Manifest::load(&c0).unwrap();
        let dir = env!("CARGO_MANIFEST_DIR");
        let args = BTreeMap::from([("url".to_string(), vec![json!(dir)])]);
        assert!(m.argv(&args, &ScopeFile::load(SCOPE).unwrap()).unwrap().contains(&"/input".to_string()));
        assert_eq!(m.input(&args).unwrap().unwrap(), std::fs::canonicalize(dir).unwrap());
    }
}

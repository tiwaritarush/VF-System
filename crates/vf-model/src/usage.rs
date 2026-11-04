//! `vf.usage/1`: benign usage of the app, per principal. What a person does when they record normal use
//! through the proxy, written down: create your own things, read them, list them, delete them. No attacks.
//!
//! ```toml
//! format = "vf.usage/1"
//!
//! [[action]]
//! as = "A_member"
//! door = "api-v1"
//! method = "POST"
//! path = "/invoices"
//! json = { note = "*", amount = 3 }              # "*": vf plants a canary here
//! creates = { name = "inv_a", resource = "invoice", id = "$.id" }
//!
//! [[action]]
//! as = "A_member"
//! door = "api-v1"
//! method = "GET"
//! path = "/invoices/{inv_a}"                     # {name}: the object created above
//! ```
//!
//! Deletes of usage objects run last, after the lattice has used them.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vf_core::dsl::Method;
use vf_core::scope::ScopeFile;

pub const FORMAT: &str = "vf.usage/1";
/// A JSON string value of exactly this marks where vf plants a canary.
pub const PLANT: &str = "*";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageFile {
    pub format: String,
    /// Objects that already exist (seeded by the app), so usage can refer to them.
    #[serde(default)]
    pub existing: Vec<Existing>,
    pub action: Vec<Action>,
    /// Pages to render in a real browser, as every principal (with `vf discover --browser`).
    #[serde(default)]
    pub page: Vec<Page>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub door: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Existing {
    pub name: String,
    pub resource: String,
    pub owner: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    #[serde(rename = "as")]
    pub as_principal: String,
    pub door: String,
    pub method: Method,
    pub path: String,
    pub json: Option<Value>,
    pub creates: Option<Creates>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Creates {
    pub name: String,
    pub resource: String,
    /// JSON path of the new object's id in the response.
    pub id: String,
}

impl Action {
    /// The object names this action's path refers to.
    pub fn refs(&self) -> Vec<String> {
        vf_core::dsl::placeholders(&self.path).unwrap_or_default()
    }

    /// JSON paths of the planted fields, e.g. `$.note`.
    pub fn planted(&self) -> Vec<String> {
        fn walk(v: &Value, at: String, out: &mut Vec<String>) {
            match v {
                Value::String(s) if s == PLANT => out.push(at),
                Value::Object(o) => o.iter().for_each(|(k, x)| walk(x, format!("{at}.{k}"), out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        if let Some(j) = &self.json {
            walk(j, "$".into(), &mut out);
        }
        out
    }
}

impl UsageFile {
    pub fn load(text: &str, scope: &ScopeFile) -> Result<Self, String> {
        let u: UsageFile = toml::from_str(text).map_err(|e| e.to_string())?;
        u.check(scope)?;
        Ok(u)
    }

    fn check(&self, scope: &ScopeFile) -> Result<(), String> {
        if self.format != FORMAT {
            return Err(format!("expected format \"{FORMAT}\""));
        }
        let mut names: BTreeSet<String> = BTreeSet::new();
        for e in &self.existing {
            if scope.principal(&e.owner).is_none() || !names.insert(e.name.clone()) {
                return Err(format!("existing {}: unknown owner or duplicate name", e.name));
            }
        }
        for (n, p) in self.page.iter().enumerate() {
            if scope.door(&p.door).is_none() || !p.path.starts_with('/') {
                return Err(format!("page[{n}]: unknown door or path not starting with '/'"));
            }
        }
        for (n, a) in self.action.iter().enumerate() {
            let at = |why: String| format!("action[{n}]: {why}");
            if a.as_principal != "anonymous" && scope.principal(&a.as_principal).is_none() {
                return Err(at(format!("principal {} is not in the scope", a.as_principal)));
            }
            if scope.door(&a.door).is_none() {
                return Err(at(format!("door {} is not in the scope", a.door)));
            }
            if !a.path.starts_with('/') {
                return Err(at("path must start with '/'".into()));
            }
            for r in a.refs() {
                if !names.contains(&r) {
                    return Err(at(format!("{{{r}}} isn't an object created earlier")));
                }
            }
            if let Some(c) = &a.creates {
                if a.method != Method::Post
                    || vf_core::jsonpath::parse(&c.id).is_none()
                    || !names.insert(c.name.clone())
                {
                    return Err(at("creates needs a POST, a JSON path id and a new name".into()));
                }
            }
        }
        Ok(())
    }

    /// Object name → the action that creates it.
    pub fn creators(&self) -> BTreeMap<String, usize> {
        self.action.iter().enumerate().filter_map(|(i, a)| a.creates.as_ref().map(|c| (c.name.clone(), i))).collect()
    }
}

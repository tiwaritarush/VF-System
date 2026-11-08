//! Binding Technique Library templates to an app from its Asset Graph (the no-model `draft_test` path,
//! PLAN §4.4): the Brain's templates run with no model at all.
//!
//! The cross-tenant read template needs a resource with a create endpoint, a read-by-id and a delete
//! through one door, and a stricter (newer) door that reads it too; the field to plant a canary in comes
//! from what the app documents or calls with; the principal pair from the scope.

use std::collections::BTreeMap;

use vf_core::scope::ScopeFile;
use vf_recon::AssetGraph;

use crate::play::{Boundary, pair};

fn version(base: &str) -> Option<u32> {
    base.split('/').find_map(|s| s.strip_prefix('v').and_then(|v| v.parse().ok()))
}

fn path_of(url: &str) -> String {
    url::Url::parse(url).map(|u| u.path().trim_end_matches('/').to_string()).unwrap_or_default()
}

/// Every binding of the cross-tenant read template this app offers.
pub fn bind_cross_tenant_read(scope: &ScopeFile, g: &AssetGraph, app: &str) -> Vec<BTreeMap<String, String>> {
    let (Some(attacker), Some(owner)) = pair(scope, Boundary::CrossTenant) else { return vec![] };
    let mut out = Vec::new();
    let rest: Vec<&vf_core::scope::Door> = scope.door.iter().filter(|d| d.base.starts_with("http")).collect();
    for weak in &rest {
        for strong in &rest {
            if weak.id == strong.id
                || weak.resource != strong.resource
                || version(&strong.base) <= version(&weak.base).or(Some(0))
            {
                continue;
            }
            let (wp, sp) = (path_of(&weak.base), path_of(&strong.base));
            // Collections under the weak door with create, read-by-id and delete, read-by-id under the strong one.
            for a in g
                .assets
                .values()
                .filter(|a| a.method == "POST" && a.template.starts_with(&wp) && !a.template.contains('{'))
            {
                let collection = a.template[wp.len()..].to_string();
                if collection.is_empty() || collection.matches('/').count() != 1 {
                    continue;
                }
                let has = |m: &str, base: &str| {
                    g.assets.values().any(|x| x.method == m && x.shape() == format!("{base}{collection}/{{}}"))
                };
                if !(has("GET", &wp) && has("DELETE", &wp) && has("GET", &sp)) {
                    continue;
                }
                // The field for the canary: the most text-like the app sends; others get a plain value.
                let pick = ["note", "body", "text", "description", "content", "title", "name", "message"];
                let Some(field) = pick
                    .iter()
                    .find(|f| a.params.contains(**f))
                    .map(|f| f.to_string())
                    .or_else(|| a.params.iter().next().cloned())
                else {
                    continue;
                };
                let mut body = vec![format!("{field} = \"{{canary:note}}\"")];
                for p in a.params.iter().filter(|p| **p != field) {
                    let numeric = ["amount", "count", "price", "qty", "quantity", "total"].contains(&p.as_str());
                    body.push(if numeric { format!("{p} = 100") } else { format!("{p} = \"vf\"") });
                }
                // A door that serves every resource names it from the collection (`/notes` → `note`).
                let resource = if weak.resource == "*" {
                    collection.trim_start_matches('/').trim_end_matches('s').to_string()
                } else {
                    weak.resource.clone()
                };
                let values: BTreeMap<String, String> = [
                    ("owner", owner.clone()),
                    ("attacker", attacker.clone()),
                    ("api", weak.id.clone()),
                    ("api_v2", strong.id.clone()),
                    ("create_body_line", format!("json = {{ {} }}", body.join(", "))),
                    ("canary_field_line", format!("field = \"{resource}.{field}\"")),
                    ("collection_quoted", format!("\"{collection}")),
                    ("resource_line", format!("resource = \"{resource}\"")),
                    ("claimed_prefix", format!("\"read:{resource}@")),
                    ("app", app.to_string()),
                    ("resource", resource.clone()),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
                out.push(values);
            }
        }
    }
    out
}

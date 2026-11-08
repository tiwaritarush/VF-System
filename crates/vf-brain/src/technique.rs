//! The Technique Library (PLAN §4.3): reusable test programs in the DSL, owned by the app, that run with no
//! model at all. A technique starts as a candidate (distilled from a verified test, or proposed by a
//! model) and is **promoted only once it has verified on at least two distinct apps and fired zero times on
//! a fixed twin**. A twin fire retires it at once; a promoted technique that stops verifying (three misses
//! in a row) is retired too (drift).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Candidate,
    Promoted,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Technique {
    pub id: String,
    pub name: String,
    /// A `vf.test/1` template (TOML).
    pub template: String,
    /// Where it came from: `distilled:<test id>`, `model:<name>`.
    pub source: String,
    pub verified_on: BTreeSet<String>,
    pub twin_fires: u32,
    pub misses: u32,
    pub state: State,
    pub retired_because: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Library {
    pub techniques: BTreeMap<String, Technique>,
}

/// One run of a technique on an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trial {
    /// The gates passed (a finding).
    pub verified: bool,
    /// The app was a fixed twin (where nothing should ever be found).
    pub fixed_twin: bool,
}

impl Library {
    pub fn add(&mut self, name: &str, template: &str, source: &str) -> String {
        let id = hex::encode(Sha256::digest(template.as_bytes()))[..12].to_string();
        self.techniques.entry(id.clone()).or_insert(Technique {
            id: id.clone(),
            name: name.into(),
            template: template.into(),
            source: source.into(),
            verified_on: BTreeSet::new(),
            twin_fires: 0,
            misses: 0,
            state: State::Candidate,
            retired_because: None,
        });
        id
    }

    pub fn record(&mut self, id: &str, app: &str, t: Trial) {
        let Some(x) = self.techniques.get_mut(id) else { return };
        if x.state == State::Retired {
            return;
        }
        if t.fixed_twin {
            if t.verified {
                x.twin_fires += 1;
                x.state = State::Retired;
                x.retired_because = Some(format!("fired on the fixed twin of {app}"));
            }
            return;
        }
        if t.verified {
            x.verified_on.insert(app.to_string());
            x.misses = 0;
        } else {
            x.misses += 1;
            if x.state == State::Promoted && x.misses >= 3 {
                x.state = State::Retired;
                x.retired_because = Some("stopped verifying (3 misses in a row)".into());
            }
        }
    }

    /// Promote every candidate that verified on ≥ 2 distinct apps with no twin fire. Returns the promoted ids.
    pub fn promote_ready(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        for x in self.techniques.values_mut() {
            if x.state == State::Candidate && x.verified_on.len() >= 2 && x.twin_fires == 0 {
                x.state = State::Promoted;
                out.push(x.id.clone());
            }
        }
        out
    }

    pub fn promoted(&self) -> impl Iterator<Item = &Technique> {
        self.techniques.values().filter(|t| t.state == State::Promoted)
    }
}

/// Distillation's first step: replace the concrete values in a verified test (ids, paths, names) with typed
/// parameters, so it can be bound to another app. `concrete` maps a literal to the parameter that replaces
/// it (`"/api/v1/invoices"` → `"collection"`).
pub fn generalize(template: &str, concrete: &BTreeMap<String, String>) -> String {
    let mut keys: Vec<(&String, &String)> = concrete.iter().collect();
    keys.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
    let mut out = template.to_string();
    for (lit, param) in keys {
        out = out.replace(lit.as_str(), &format!("{{{param}}}"));
    }
    out
}

/// Distill a verified cross-principal test into a template (PLAN §4.3, step 1): its principals and doors,
/// its resource, its collection path, its creation body and the canaried field become slots
/// (`@@name@@`), bound per app later. Returns the template and its slots.
pub fn distill(test_toml: &str, name: &str) -> Result<(String, Vec<String>), String> {
    let t: toml::Table = toml::from_str(test_toml).map_err(|e| e.to_string())?;
    // Comments describe the original app; a template carries none.
    let mut out: String =
        test_toml.lines().filter(|l| !l.trim_start().starts_with('#')).map(|l| format!("{l}\n")).collect();
    let mut slots = Vec::new();
    let put = |out: &mut String, lit: &str, slot: &str, slots: &mut Vec<String>| {
        if !lit.is_empty() && out.contains(lit) {
            *out = out.replace(lit, &format!("@@{slot}@@"));
            if !slots.iter().any(|s| s == slot) {
                slots.push(slot.to_string());
            }
        }
    };
    // Principals and doors: the [params] values.
    if let Some(params) = t.get("params").and_then(|p| p.as_table()) {
        for (k, v) in params {
            if let Some(val) = v.get("value").and_then(|x| x.as_str()) {
                put(&mut out, &format!("\"{val}\""), &format!("{k}_quoted"), &mut slots);
                slots.retain(|s| s != &format!("{k}_quoted"));
                out = out.replace(&format!("@@{k}_quoted@@"), &format!("\"@@{k}@@\""));
                slots.push(k.clone());
            }
        }
    }
    let steps = t.get("step").and_then(|s| s.as_array()).cloned().unwrap_or_default();
    let setup = steps
        .iter()
        .find(|s| s.get("role").and_then(|r| r.as_str()) == Some("setup"))
        .ok_or("no setup step to generalize")?;
    let collection = setup.get("path").and_then(|p| p.as_str()).ok_or("setup has no path")?.to_string();
    // What setup captures is the planted object, whatever the original called it.
    for k in setup
        .get("capture")
        .and_then(|c| c.as_table())
        .map(|c| c.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default()
    {
        out = out.replace(&format!("{{{k}}}"), "{object_id}").replace(&format!("{{ {k} ="), "{ object_id =");
    }
    // The creation body, as written.
    let body_line = out
        .lines()
        .find(|l| l.trim_start().starts_with("json ="))
        .map(str::to_string)
        .ok_or("setup has no json body")?;
    put(&mut out, &body_line, "create_body_line", &mut slots);
    let resource = t
        .get("test")
        .and_then(|x| x.get("asset"))
        .and_then(|a| a.get("resource"))
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();
    // The canaried field, then the resource and the collection (longest first).
    let field = t
        .get("canaries")
        .and_then(|c| c.as_table())
        .and_then(|c| c.values().next())
        .and_then(|c| c.get("field"))
        .and_then(|f| f.as_str())
        .unwrap_or("")
        .to_string();
    put(&mut out, &format!("field = \"{field}\""), "canary_field_line", &mut slots);
    put(&mut out, &format!("\"{collection}"), "collection_quoted", &mut slots);
    put(&mut out, &format!("resource = \"{resource}\""), "resource_line", &mut slots);
    put(&mut out, &format!("\"read:{resource}@"), "claimed_prefix", &mut slots);
    // A generic id and claim.
    let id = t.get("test").and_then(|x| x.get("id")).and_then(|i| i.as_str()).unwrap_or("").to_string();
    out = out.replace(&format!("id = \"{id}\""), &format!("id = \"tech.{name}.@@app@@\""));
    if let Some(title) = out.lines().find(|l| l.trim_start().starts_with("title =")).map(str::to_string) {
        out = out.replace(&title, "title = \"Another tenant's member reads a @@resource@@ by id\"");
    }
    let claim = out.lines().find(|l| l.trim_start().starts_with("claim =")).map(str::to_string);
    if let Some(c) = claim {
        out = out.replace(&c, "claim = \"{attacker} (another tenant) reads {owner}'s @@resource@@ by id through a door that doesn't check the tenant\"");
    }
    slots.push("app".into());
    slots.push("resource".into());
    Ok((out, slots))
}

/// Fill a template's slots. Every slot must be bound.
pub fn bind(template: &str, values: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = template.to_string();
    for (k, v) in values {
        out = out.replace(&format!("@@{k}@@"), v);
    }
    match out.find("@@") {
        Some(i) => Err(format!("unbound slot near {:?}", &out[i..(i + 30).min(out.len())])),
        None => Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotion_needs_two_apps_and_no_twin_fire() {
        let mut l = Library::default();
        let a = l.add("cross-tenant read by id", "[test]\nid = \"t.bola\"", "distilled:lab.h1");
        let b = l.add("model idea", "[test]\nid = \"t.bad\"", "model:x");
        l.record(&a, "twinlab", Trial { verified: true, fixed_twin: false });
        assert!(l.promote_ready().is_empty(), "one app isn't enough");
        l.record(&a, "twinlab", Trial { verified: false, fixed_twin: true });
        l.record(&a, "notes-lab", Trial { verified: true, fixed_twin: false });
        assert_eq!(l.promote_ready(), std::slice::from_ref(&a));
        l.record(&b, "twinlab", Trial { verified: true, fixed_twin: false });
        l.record(&b, "twinlab", Trial { verified: true, fixed_twin: true });
        l.record(&b, "notes-lab", Trial { verified: true, fixed_twin: false });
        assert!(l.promote_ready().is_empty(), "a twin fire retires it for good");
        assert_eq!(l.techniques[&b].state, State::Retired);
        for _ in 0..3 {
            l.record(&a, "third-app", Trial { verified: false, fixed_twin: false });
        }
        assert_eq!(l.techniques[&a].state, State::Retired, "drift retires a promoted technique");
        let g = generalize(
            "path = \"/api/v1/invoices/{id}\"\nas = \"B_member\"",
            &[("/api/v1/invoices".to_string(), "collection".to_string()), ("B_member".into(), "attacker".into())]
                .into(),
        );
        assert_eq!(g, "path = \"{collection}/{id}\"\nas = \"{attacker}\"");
    }
}

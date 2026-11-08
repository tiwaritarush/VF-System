//! Generated tests: each contradiction becomes an ordinary `vf.test/1` test, plus an ID-source sub-test when
//! the flow graph shows where the attacker can learn the object's id. They run through the same executor
//! and gates as hand-written tests; nothing here decides a finding.

use std::collections::BTreeMap;

use serde_json::Value;
use vf_core::dsl::{
    AssetDecl, AttackerDecl, CanaryDecl, DeclaredImpact, DeclaredLevel, Expect, FiredCondition, Method, Param,
    ParamType, Replay, Require, Step, StepRole, SubtestSection, TestFile, TestHeader, TestKind,
};
use vf_core::evidence::{AttackerKind, Cia, Effect, Limitation, SubTestKind};
use vf_core::scope::ScopeFile;

use crate::analyze::{Candidate, Kind};
use crate::usage::{PLANT, UsageFile};
use crate::{Door, Model};

/// Placeholder name of the object's id in generated tests.
const ID: &str = "obj_id";

fn ident(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect()
}

fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect()
}

/// The DSL's longest test id.
const MAX_ID: usize = 96;

/// A test id within the DSL's limit: a long one (deep paths, literal values in them) keeps its first part and
/// ends in a short hash of the whole, so two long ids stay distinct.
fn fit_id(id: String) -> String {
    use sha2::{Digest, Sha256};
    if id.len() <= MAX_ID {
        return id;
    }
    let hash = hex::encode(&Sha256::digest(id.as_bytes())[..4]);
    let keep = id[..MAX_ID - hash.len() - 1].trim_end_matches(['.', '-']);
    format!("{keep}.{hash}")
}

/// An object's record as an oracle: `null` stands for its id, string values are literal. An empty record
/// (the door showed only a distinctive id) is the id as a whole token.
fn record_expect(want: Option<&BTreeMap<String, Value>>) -> Expect {
    let id = format!("{{{ID}}}");
    match want.filter(|w| !w.is_empty()) {
        Some(w) => Expect::RecordPresent {
            fields: w
                .iter()
                .map(|(k, v)| match v {
                    Value::Null => (k.clone(), Value::String(id.clone())),
                    Value::String(s) => (k.clone(), Value::String(s.replace('{', "{{").replace('}', "}}"))),
                    other => (k.clone(), other.clone()),
                })
                .collect(),
        },
        None => Expect::ValuePresent { value: id },
    }
}

/// How a claim names the attacker: the `{attacker}` parameter, or, for an anonymous attacker (who has no
/// parameter), in words.
fn attacker_in_claim(attacker: &str) -> &'static str {
    if attacker == "anonymous" { "An anonymous visitor" } else { "{attacker}" }
}

struct Builder<'a> {
    params: BTreeMap<String, Param>,
    principals: BTreeMap<String, String>,
    object: &'a str,
}

impl<'a> Builder<'a> {
    fn new(object: &'a str, c: &Candidate) -> Self {
        let mut b = Self { params: BTreeMap::new(), principals: BTreeMap::new(), object };
        b.principal(&c.owner, "owner");
        b.principal(&c.attacker, "attacker");
        b.principal(&c.negative, "negative");
        b
    }

    fn principal(&mut self, name: &str, as_param: &str) -> String {
        if name == "anonymous" {
            return "anonymous".into();
        }
        if let Some(p) = self.principals.get(name) {
            return format!("{{{p}}}");
        }
        let param =
            if self.params.contains_key(as_param) { format!("p_{}", ident(name)) } else { as_param.to_string() };
        self.params.insert(param.clone(), Param { ty: ParamType::Principal, value: Some(Value::String(name.into())) });
        self.principals.insert(name.into(), param.clone());
        format!("{{{param}}}")
    }

    fn door(&mut self, id: &str) -> String {
        let param = format!("d_{}", ident(id));
        self.params.insert(param.clone(), Param { ty: ParamType::Door, value: Some(Value::String(id.into())) });
        format!("{{{param}}}")
    }

    fn path(&self, p: &str) -> String {
        p.replace(&format!("{{{}}}", self.object), &format!("{{{ID}}}"))
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        id: &str,
        role: StepRole,
        who: &str,
        door: &Door,
        json: Option<Value>,
        expect: Option<Expect>,
    ) -> Step {
        let as_principal = self.principal(who, &format!("p_{}", ident(who)));
        let door_ref = self.door(&door.door);
        Step {
            id: id.into(),
            role,
            as_principal,
            door: door_ref,
            method: door.method,
            path: self.path(&door.path),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            json,
            write: door.method.changes_state(),
            capture: BTreeMap::new(),
            require: None,
            expect,
            sign: None,
            rotates: None,
            ok_if: None,
            via: None,
            retry: 0,
        }
    }
}

/// The planted fields of `v` become `{canary:f_<field>}`.
fn with_canaries(v: &Value, at: &str) -> Value {
    match v {
        Value::String(s) if s == PLANT => Value::String(format!("{{canary:f_{}}}", ident(at.trim_start_matches('.')))),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| (k.clone(), with_canaries(x, &format!("{at}.{k}")))).collect())
        }
        other => other.clone(),
    }
}

/// The test (and its ID-source sub-test, if the flow graph shows one) for a candidate.
pub fn generate(c: &Candidate, m: &Model, u: &UsageFile, scope: &ScopeFile) -> Option<(TestFile, Option<TestFile>)> {
    let o = m.objects.get(&c.object)?;
    let creator = match o.creator {
        Some(i) => Some(&u.action[i]),
        // An object the app already had (`existing` in the usage): only reading it can be tested. The test
        // creates nothing and writes nothing, so there's nothing to clean up.
        None if o.updates.is_empty() && matches!(c.kind, Kind::ReadRecord { .. }) => None,
        None => return None,
    };
    let mut b = Builder::new(&c.object, c);
    let mut steps = Vec::new();

    if let Some(creator) = creator {
        // Generated tests stand alone: the object's creation and updates can't depend on other usage objects.
        let actions = std::iter::once(creator).chain(o.updates.iter().map(|&i| &u.action[i]));
        if actions.clone().any(|a| a.refs().iter().any(|r| r != &c.object)) {
            return None;
        }
        // Setup: create the object (and plant its other fields) as in the usage, with canaries.
        let mut create = b.step(
            "create",
            StepRole::Setup,
            &creator.as_principal,
            &Door::from(creator),
            creator.json.as_ref().map(|j| with_canaries(j, "")),
            None,
        );
        create.capture.insert(ID.into(), creator.creates.as_ref()?.id.clone());
        steps.push(create);
        for (n, &i) in o.updates.iter().enumerate() {
            let a = &u.action[i];
            steps.push(b.step(
                &format!("update-{n}"),
                StepRole::Setup,
                &a.as_principal,
                &Door::from(a),
                a.json.as_ref().map(|j| with_canaries(j, "")),
                None,
            ));
        }
    } else {
        b.params.insert(ID.into(), Param { ty: ParamType::String, value: Some(Value::String(o.id.clone())) });
    }
    let mut canaries = BTreeMap::new();
    for f in o.canaries.keys() {
        canaries.insert(
            format!("f_{}", ident(f)),
            CanaryDecl { owner: "{owner}".into(), field: format!("{}.{f}", o.resource), credential: false },
        );
    }
    let read_door = |name: &str| {
        u.action.iter().find(|a| a.method == Method::Get && a.refs() == [name.to_string()]).map(Door::from)
    };
    let (oracle_class, vuln_type, claimed, title, claim, impact);
    match &c.kind {
        Kind::Read { field } => {
            let label = format!("f_{}", ident(field));
            let expect = || Some(Expect::CanaryPresent { canary: label.clone() });
            steps.push(b.step("owner-reads", StepRole::Baseline, &c.owner, &c.door, None, expect()));
            steps.push(b.step("attacker-reads", StepRole::Crossing, &c.attacker, &c.door, None, expect()));
            let negative_door = c.negative_door.as_ref().unwrap_or(&c.door);
            steps.push(b.step("negative-reads", StepRole::NegativeControl, &c.negative, negative_door, None, expect()));
            for (n, d) in c.intent.iter().enumerate() {
                steps.push(b.step(&format!("stricter-door-{n}"), StepRole::IntentDoor, &c.attacker, d, None, expect()));
            }
            // Field-level if the attacker sees the object through the stricter door, just not this field.
            let field_level = c.intent.iter().any(|d| {
                m.cells
                    .iter()
                    .any(|x| x.principal == c.attacker && x.object == c.object && x.door == *d && !x.fields.is_empty())
            });
            oracle_class = "canary_cross_principal";
            vuln_type = if field_level { "broken_access_control" } else { "bola" };
            claimed = format!("read:{}@{{owner}}", o.resource);
            title = format!("Discovered: {} {field} readable through {}", o.resource, c.door.describe(scope));
            let hides: Vec<String> = c.intent.iter().map(|d| d.describe(scope)).collect();
            claim = format!(
                "{} reads {{owner}}'s {} {field} through {}, while {} doesn't show it to them",
                attacker_in_claim(&c.attacker),
                o.resource,
                b.path(&c.door.describe(scope)).replace(&format!("{{{ID}}}"), "{{id}}"),
                hides.join(" and ").replace(&format!("{{{}}}", c.object), "{{id}}"),
            );
            impact = DeclaredImpact {
                level: DeclaredLevel::Observed,
                confidentiality: Effect::Low,
                integrity: Effect::None,
                availability: Effect::None,
                subsequent: Cia { confidentiality: Effect::None, integrity: Effect::None, availability: Effect::None },
            };
        }
        Kind::ReadRecord { id_field, fields, intent_want, .. } => {
            // The owner's record, exactly: its id (a placeholder) and the fields both principals got the same.
            let mut want: BTreeMap<String, Value> = fields
                .iter()
                .map(|(k, v)| {
                    let v = match v {
                        // Braces in a value are literal, not placeholders.
                        Value::String(s) => Value::String(s.replace('{', "{{").replace('}', "}}")),
                        other => other.clone(),
                    };
                    (k.clone(), v)
                })
                .collect();
            want.insert(id_field.clone(), Value::String(format!("{{{ID}}}")));
            let expect = || Some(Expect::RecordPresent { fields: want.clone() });
            steps.push(b.step("owner-reads", StepRole::Baseline, &c.owner, &c.door, None, expect()));
            steps.push(b.step("attacker-reads", StepRole::Crossing, &c.attacker, &c.door, None, expect()));
            let negative_door = c.negative_door.as_ref().unwrap_or(&c.door);
            steps.push(b.step("negative-reads", StepRole::NegativeControl, &c.negative, negative_door, None, expect()));
            for (n, d) in c.intent.iter().enumerate() {
                // Does the stricter door show the attacker this object at all: its record there, or its id.
                let e = record_expect(intent_want.get(n));
                steps.push(b.step(&format!("stricter-door-{n}"), StepRole::IntentDoor, &c.attacker, d, None, Some(e)));
            }
            let shown: Vec<&str> = fields.keys().map(String::as_str).collect();
            oracle_class = "canary_cross_principal";
            vuln_type = "bola";
            claimed = format!("read:{}@{{owner}}", o.resource);
            title = format!("Discovered: {} record readable through {}", o.resource, c.door.describe(scope));
            let hides: Vec<String> = c.intent.iter().map(|d| d.describe(scope)).collect();
            claim = format!(
                "{} reads {{owner}}'s {} ({}) through {}, while {} doesn't show it to them",
                attacker_in_claim(&c.attacker),
                o.resource,
                shown.join(", "),
                b.path(&c.door.describe(scope)).replace(&format!("{{{ID}}}"), "{{id}}"),
                hides.join(" and ").replace(&format!("{{{}}}", c.object), "{{id}}"),
            );
            impact = DeclaredImpact {
                level: DeclaredLevel::Observed,
                confidentiality: Effect::Low,
                integrity: Effect::None,
                availability: Effect::None,
                subsequent: Cia { confidentiality: Effect::None, integrity: Effect::None, availability: Effect::None },
            };
        }
        Kind::Delete => {
            let rd = read_door(&c.object)?;
            let f = o.canaries.keys().next()?;
            let label = format!("f_{}", ident(f));
            let present = Some(Expect::CanaryPresent { canary: label.clone() });
            let gone = || Some(Expect::CanaryAbsent { canary: label.clone() });
            steps.push(b.step("owner-sees-it", StepRole::Baseline, &c.owner, &rd, None, present));
            let strict = &c.intent[0];
            steps.push(b.step("attacker-tries-the-stricter-door", StepRole::Setup, &c.attacker, strict, None, None));
            let mut check =
                b.step("did-the-stricter-door-delete-it", StepRole::IntentDoor, &c.owner, &rd, None, gone());
            check.via = Some(b.door(&strict.door));
            steps.push(check);
            let negative_door = c.negative_door.as_ref().unwrap_or(&c.door);
            steps.push(b.step("negative-deletes", StepRole::NegativeAttack, &c.negative, negative_door, None, None));
            steps.push(b.step("still-there", StepRole::NegativeControl, &c.owner, &rd, None, gone()));
            steps.push(b.step("attacker-deletes", StepRole::Attack, &c.attacker, &c.door, None, None));
            steps.push(b.step("gone", StepRole::Crossing, &c.owner, &rd, None, gone()));
            oracle_class = "state_cross_principal";
            vuln_type = if c.attacker_kind == AttackerKind::OtherTenant { "bola" } else { "bfla" };
            claimed = format!("write:{}@{{owner}}", o.resource);
            title = format!("Discovered: {} deletable through {}", o.resource, c.door.describe(scope));
            claim = format!(
                "{} deletes {{owner}}'s {} through {}, which {} refuses them",
                attacker_in_claim(&c.attacker),
                o.resource,
                c.door.describe(scope).replace(&format!("{{{}}}", c.object), "{{id}}"),
                strict.describe(scope).replace(&format!("{{{}}}", c.object), "{{id}}"),
            );
            impact = DeclaredImpact {
                level: DeclaredLevel::Observed,
                confidentiality: Effect::None,
                integrity: Effect::Low,
                availability: Effect::Low,
                subsequent: Cia { confidentiality: Effect::None, integrity: Effect::None, availability: Effect::None },
            };
        }
    }
    // Cleanup: the owner's own delete from the usage.
    if let Some(del) = u.action.iter().find(|a| a.method == Method::Delete && a.refs() == [c.object.clone()]) {
        let mut s = b.step("remove", StepRole::Cleanup, &del.as_principal, &Door::from(del), None, None);
        s.require = Some(Require { status: vec![200, 202, 204, 404, 410] });
        steps.push(s);
    }
    let kind = match c.kind {
        Kind::Read { ref field } => format!("read-{}", slug(field)),
        Kind::Delete => "delete".into(),
        Kind::ReadRecord { .. } => "read-record".into(),
    };
    // The door and the static part of its path: /invoices/{inv_a} on api-v1 is `api-v1.invoices`.
    let at: Vec<String> = c.door.path.split('/').filter(|p| !p.is_empty() && !p.contains('{')).map(slug).collect();
    let id = fit_id(format!(
        "disc.{}.{kind}.{}.{}.{}",
        slug(&o.resource),
        slug(&c.door.door),
        at.join("-"),
        slug(&format!("{:?}", c.attacker_kind))
    ));
    let test = TestFile {
        format: vf_core::dsl::FORMAT.into(),
        test: TestHeader {
            id: id.clone(),
            kind: TestKind::Test,
            title,
            oracle_class: oracle_class.into(),
            vuln_type: vuln_type.into(),
            claim,
            attacker: AttackerDecl { kind: c.attacker_kind, principal: b.principal(&c.attacker, "attacker") },
            victim: Some("{owner}".into()),
            asset: AssetDecl { resource: o.resource.clone(), owner: "{owner}".into() },
            control: None,
            preconditions: None,
            claimed,
        },
        params: b.params.clone(),
        canaries,
        step: steps,
        impact: Some(impact),
        replay: Replay { clean_sessions: 2, attempts: 1, timing_window_required: false },
        subtest: None,
        receiver: Vec::new(),
    };
    // The ID source: a collection that showed the attacker (or anyone) the object's id.
    let sub = c.door.path.contains(&format!("{{{}}}", c.object)).then(|| c.id_sources.first()).flatten().map(
        |(door, who)| {
            let mut sb = Builder { params: BTreeMap::new(), principals: BTreeMap::new(), object: &c.object };
            sb.params.insert("owner".into(), Param { ty: ParamType::Principal, value: None });
            // An anonymous attacker is the built-in principal: there's no parameter to bind from the parent.
            let anonymous = c.attacker == "anonymous";
            if !anonymous {
                sb.params.insert("attacker".into(), Param { ty: ParamType::Principal, value: None });
            }
            sb.params.insert(ID.into(), Param { ty: ParamType::String, value: None });
            let door_ref = sb.door(&door.door);
            TestFile {
                format: vf_core::dsl::FORMAT.into(),
                test: TestHeader {
                    id: format!("disc.id-source.{}.{}", slug(&o.resource), slug(&door.door)),
                    kind: TestKind::Subtest,
                    title: format!("{} ids are listed by {}", o.resource, door.describe(scope)),
                    oracle_class: oracle_class.into(),
                    vuln_type: vuln_type.into(),
                    claim: format!("the {} id is listed by {}", o.resource, door.describe(scope)),
                    attacker: AttackerDecl {
                        kind: c.attacker_kind,
                        principal: if anonymous { "anonymous".into() } else { "{attacker}".into() },
                    },
                    victim: None,
                    asset: AssetDecl { resource: o.resource.clone(), owner: "{owner}".into() },
                    control: None,
                    preconditions: None,
                    claimed: format!("read:{}@{{owner}}", o.resource),
                },
                params: sb.params.clone(),
                canaries: BTreeMap::new(),
                step: vec![Step {
                    id: "list".into(),
                    role: StepRole::Probe,
                    as_principal: if who == "anonymous" || anonymous {
                        "anonymous".into()
                    } else {
                        "{attacker}".into()
                    },
                    door: door_ref,
                    method: door.method,
                    path: door.path.clone(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::new(),
                    json: None,
                    write: false,
                    capture: BTreeMap::new(),
                    require: None,
                    expect: Some(match &c.kind {
                        Kind::ReadRecord { source_want, .. } => record_expect(Some(source_want)),
                        _ => Expect::ValuePresent { value: format!("{{{ID}}}") },
                    }),
                    sign: None,
                    rotates: None,
                    ok_if: None,
                    via: None,
                    retry: 0,
                }],
                impact: None,
                replay: Replay { clean_sessions: 1, attempts: 1, timing_window_required: false },
                subtest: Some(SubtestSection {
                    limitation: Limitation::IdSourceUnknown,
                    kind: SubTestKind::PreconditionProbe,
                    confirmed_if: Some(FiredCondition::NotFired),
                    lookup: None,
                }),
                receiver: Vec::new(),
            }
        },
    );
    Some((test, sub))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_ids_fit_the_dsl_and_stay_distinct() {
        let short = "disc.invoice.read-note.api-v1.invoices.othertenant".to_string();
        assert_eq!(fit_id(short.clone()), short);
        let long = |vin: &str| {
            format!(
                "disc.mechanic-report.read-problem-details.api.workshop-api-merchant-service-requests-{vin}.anonymous"
            )
        };
        let (a, b) = (fit_id(long("4b94xx8ba5fn5r4ye")), fit_id(long("ax17158452764p27v")));
        for id in [&a, &b] {
            assert!(id.len() <= MAX_ID, "{id}");
            assert!(id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'), "{id}");
        }
        assert_ne!(a, b);
    }

    #[test]
    fn an_anonymous_attacker_is_named_in_words() {
        assert_eq!(attacker_in_claim("anonymous"), "An anonymous visitor");
        assert_eq!(attacker_in_claim("B_member"), "{attacker}");
    }
}

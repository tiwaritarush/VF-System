//! Policy Learning (PLAN §1, Engine 3): authorization as a learned model.
//!
//! - **Facts**: principals (tenant, role rank) and objects (owner, tenant, public), from the scope and from
//!   setup (vf created the objects, so it knows who owns what).
//! - **Observations**: `allowed(principal, object)` / `denied(…)` through one door, from a canary oracle.
//! - **Hypotheses**: Datalog-style rules over the relations, `can(P,O) :- t1 ; t2.` with each term a
//!   conjunction of at most two atoms (`owns(P,O)`, `same_tenant(P,O)`, `public(O)`, `admin(P)`,
//!   `signed_in(P)`), plus `nobody`.
//! - **Active learning**: keep every hypothesis consistent with the observations (the version space) and
//!   ask the cell that splits it most evenly, until every remaining hypothesis predicts the same thing for
//!   every cell. That's far fewer requests than the full principal × object matrix.
//! - The simplest consistent hypothesis is the **learned policy**, in plain words.
//! - A **contradiction** between doors (one allows what the policy learned on the stricter door denies) is a
//!   candidate for the gates.

use std::collections::BTreeMap;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    pub name: String,
    pub tenant: String,
    /// 0 = highest role (scope `roles.order`).
    pub rank: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Object {
    pub id: String,
    pub owner: String,
    pub tenant: String,
    pub public: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Atom {
    Owns,
    SameTenant,
    Public,
    /// The principal's role is at least the scope's second rank (admin).
    Admin,
    SignedIn,
}

const ATOMS: &[Atom] = &[Atom::Owns, Atom::SameTenant, Atom::Public, Atom::Admin, Atom::SignedIn];

impl Atom {
    fn holds(self, p: &Principal, o: &Object) -> bool {
        match self {
            Atom::Owns => p.name == o.owner,
            Atom::SameTenant => p.tenant == o.tenant,
            Atom::Public => o.public,
            Atom::Admin => p.rank <= 1,
            Atom::SignedIn => true,
        }
    }
    fn datalog(self) -> &'static str {
        match self {
            Atom::Owns => "owns(P,O)",
            Atom::SameTenant => "same_tenant(P,O)",
            Atom::Public => "public(O)",
            Atom::Admin => "admin(P)",
            Atom::SignedIn => "signed_in(P)",
        }
    }
    fn words(self) -> &'static str {
        match self {
            Atom::Owns => "it created the object",
            Atom::SameTenant => "the object is in its tenant",
            Atom::Public => "the object is public",
            Atom::Admin => "it's an admin or owner",
            Atom::SignedIn => "it's signed in",
        }
    }
}

/// A conjunction of atoms.
pub type Term = Vec<Atom>;

/// `can(P,O)` when any term holds; no terms means nobody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hypothesis(pub Vec<Term>);

impl Hypothesis {
    pub fn allows(&self, p: &Principal, o: &Object) -> bool {
        self.0.iter().any(|t| t.iter().all(|a| a.holds(p, o)))
    }
    fn size(&self) -> usize {
        self.0.iter().map(Vec::len).sum::<usize>() + self.0.len()
    }
    pub fn datalog(&self, action: &str) -> String {
        if self.0.is_empty() {
            return format!("% nobody may {action}");
        }
        self.0
            .iter()
            .map(|t| format!("can_{action}(P,O) :- {}.", t.iter().map(|a| a.datalog()).collect::<Vec<_>>().join(", ")))
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn words(&self, action: &str, resource: &str) -> String {
        let article = if resource.starts_with(['a', 'e', 'i', 'o', 'u']) { "an" } else { "a" };
        if self.0.is_empty() {
            return format!("No one can {action} {article} {resource}.");
        }
        let terms: Vec<String> =
            self.0.iter().map(|t| t.iter().map(|a| a.words()).collect::<Vec<_>>().join(" and ")).collect();
        format!("A principal can {action} {article} {resource} when {}.", terms.join(", or when "))
    }
}

/// Every hypothesis: up to two terms, each up to two distinct atoms; and `nobody`.
pub fn space() -> Vec<Hypothesis> {
    let mut terms: Vec<Term> = ATOMS.iter().map(|a| vec![*a]).collect();
    for (i, a) in ATOMS.iter().enumerate() {
        for b in &ATOMS[i + 1..] {
            terms.push(vec![*a, *b]);
        }
    }
    let mut out = vec![Hypothesis(vec![])];
    for (i, t) in terms.iter().enumerate() {
        out.push(Hypothesis(vec![t.clone()]));
        for u in &terms[i + 1..] {
            out.push(Hypothesis(vec![t.clone(), u.clone()]));
        }
    }
    out
}

pub struct Learner {
    pub principals: Vec<Principal>,
    pub objects: Vec<Object>,
    /// (principal index, object index) → allowed.
    pub observed: BTreeMap<(usize, usize), bool>,
    version_space: Vec<Hypothesis>,
}

impl Learner {
    pub fn new(principals: Vec<Principal>, objects: Vec<Object>) -> Self {
        Self { principals, objects, observed: BTreeMap::new(), version_space: space() }
    }

    fn cells(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        (0..self.principals.len()).flat_map(move |p| (0..self.objects.len()).map(move |o| (p, o)))
    }

    /// The cell that splits the version space most evenly, or `None` once it agrees everywhere.
    pub fn next_query(&self) -> Option<(usize, usize)> {
        let mut best: Option<((usize, usize), usize)> = None;
        for c in self.cells().filter(|c| !self.observed.contains_key(c)) {
            let (p, o) = (&self.principals[c.0], &self.objects[c.1]);
            let yes = self.version_space.iter().filter(|h| h.allows(p, o)).count();
            let split = yes.min(self.version_space.len() - yes);
            if split > 0 && best.is_none_or(|(_, s)| split > s) {
                best = Some((c, split));
            }
        }
        best.map(|(c, _)| c)
    }

    pub fn observe(&mut self, cell: (usize, usize), allowed: bool) {
        self.observed.insert(cell, allowed);
        let (p, o) = (self.principals[cell.0].clone(), self.objects[cell.1].clone());
        self.version_space.retain(|h| h.allows(&p, &o) == allowed);
    }

    /// The simplest hypothesis consistent with everything observed (`None` if no rule in the space fits:
    /// itself a sign the door has no coherent policy).
    pub fn policy(&self) -> Option<&Hypothesis> {
        self.version_space.iter().min_by_key(|h| h.size())
    }

    /// What the learned policy predicts for every cell.
    pub fn predict(&self) -> BTreeMap<(usize, usize), bool> {
        let Some(h) = self.policy() else { return BTreeMap::new() };
        self.cells().map(|c| (c, h.allows(&self.principals[c.0], &self.objects[c.1]))).collect()
    }

    pub fn exhaustive(&self) -> usize {
        self.principals.len() * self.objects.len()
    }
}

/// Cells a weaker door allows that the policy learned on the stricter door denies: candidates.
pub fn contradictions(strict: &Learner, weak: &Learner) -> Vec<(String, String)> {
    let (s, w) = (strict.predict(), weak.predict());
    w.iter()
        .filter(|(c, allowed)| **allowed && s.get(c) == Some(&false))
        .map(|((p, o), _)| (weak.principals[*p].name.clone(), weak.objects[*o].id.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn world() -> (Vec<Principal>, Vec<Object>) {
        let p = |n: &str, t: &str, r: usize| Principal { name: n.into(), tenant: t.into(), rank: r };
        let o = |id: &str, owner: &str, t: &str, public: bool| Object {
            id: id.into(),
            owner: owner.into(),
            tenant: t.into(),
            public,
        };
        (
            vec![
                p("A_owner", "A", 0),
                p("A_admin", "A", 1),
                p("A_member", "A", 2),
                p("A_member2", "A", 2),
                p("B_owner", "B", 0),
                p("B_member", "B", 2),
            ],
            vec![
                o("a1", "A_member", "A", false),
                o("a2", "A_owner", "A", false),
                o("b1", "B_member", "B", false),
                o("b2", "B_owner", "B", true),
            ],
        )
    }

    fn learn(rule: impl Fn(&Principal, &Object) -> bool) -> Learner {
        let (ps, os) = world();
        let mut l = Learner::new(ps, os);
        while let Some(c) = l.next_query() {
            let allowed = rule(&l.principals[c.0], &l.objects[c.1]);
            l.observe(c, allowed);
        }
        l
    }

    #[test]
    fn it_learns_readable_rules_with_fewer_requests_than_the_matrix() {
        let tenant = learn(|p, o| p.tenant == o.tenant || o.public);
        let h = tenant.policy().unwrap();
        assert_eq!(
            h.words("read", "project"),
            "A principal can read a project when the object is in its tenant, or when the object is public."
        );
        assert!(tenant.observed.len() < tenant.exhaustive(), "{} of {}", tenant.observed.len(), tenant.exhaustive());
        let own = learn(|p, o| p.name == o.owner || (p.rank <= 1 && p.tenant == o.tenant));
        assert_eq!(
            own.policy().unwrap().datalog("delete"),
            "can_delete(P,O) :- owns(P,O).\ncan_delete(P,O) :- same_tenant(P,O), admin(P)."
        );
        // A broken door: anyone signed in; the contradiction is every cross-tenant private read.
        let broken = learn(|_, _| true);
        let mut c = contradictions(&tenant, &broken);
        c.sort();
        assert_eq!(c.len(), 2 * 2 + 4, "{c:?}");
        assert!(c.contains(&("B_member".into(), "a1".into())));
        assert_eq!(space().len(), 1 + 15 + 15 * 14 / 2);
    }
}

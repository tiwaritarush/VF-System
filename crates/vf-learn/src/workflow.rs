//! Workflow Model Learning (PLAN §1, Engine 4): multi-step flows as Mealy machines, learned with L#.
//!
//! - **Alphabet**, deterministic, from captured traffic: each request becomes an abstract action
//!   `method + route template + principal`, with ids replaced by named parameters (`/orders/{order}/pay`).
//!   A POST to a collection that returns an `id` *binds* that parameter, so later actions in the same word
//!   act on the object it made. That's how data-dependent flows fit a finite alphabet.
//! - **Multi-user**: every state-changing action is also tried as each of the other principals the caller
//!   names. Published L# work leaves multi-user web logic open; this is vf's take on it.
//! - **Reads stay** unless an experiment shows their answer never changes along the captured flows.
//! - **Outputs** are abstracted to the status code plus the response's `status`/`state` and boolean
//!   fields, so ids and timestamps don't make every answer unique.
//! - **L#** (Vaandrager et al., TACAS 2022): an observation tree, a basis of pairwise-apart states and their
//!   frontier; promotion, extension and separation; counterexamples found by conformance testing and
//!   processed by binary search. Every query starts from a clean slate: the objects a query made are deleted
//!   after it.
//! - **Invariants** (declared, `vf.invariants/1`) are checked on the learned model by search; the shortest
//!   violating word is replayed on the live app and turned into an ordinary vf test, so the gates decide.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_http::Client;
use vf_ledger::{Kind, Ledger};
use vf_policy::{Approval, Approver, Denied, Kernel, RequestIntent};

pub const NOT_SENT: &str = "-";

fn verb(m: Method) -> String {
    format!("{m:?}").to_ascii_uppercase()
}

/// One abstract action.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Action {
    pub method: Method,
    /// Relative to the door: `/orders/{order}/confirm`.
    pub template: String,
    pub principal: String,
    /// The captured JSON body, as canonical text.
    pub json: Option<String>,
    /// The parameter this action's response binds (a POST to a collection that returns an `id`).
    pub binds: Option<String>,
}

impl Action {
    /// `POST /orders/{order}/confirm`: what invariants name.
    pub fn key(&self) -> String {
        format!("{} {}", verb(self.method), self.template)
    }
    pub fn name(&self) -> String {
        format!("{} as {}", self.key(), self.principal)
    }
    pub fn params(&self) -> Vec<String> {
        self.template
            .split('/')
            .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .map(str::to_string)
            .collect()
    }
    pub fn is_read(&self) -> bool {
        !self.method.changes_state()
    }
    fn path(&self, bound: &BTreeMap<String, String>) -> Option<String> {
        let mut out = String::new();
        for seg in self.template.split('/').filter(|s| !s.is_empty()) {
            out.push('/');
            match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(p) => out.push_str(bound.get(p)?),
                None => out.push_str(seg),
            }
        }
        Some(out)
    }
}

fn singular(s: &str) -> &str {
    s.strip_suffix('s').unwrap_or(s)
}

/// `/orders/ord_7/confirm` → `/orders/{order}/confirm`.
pub fn template(path: &str) -> String {
    let mut prev = "";
    let mut out = Vec::new();
    for seg in path.split('?').next().unwrap_or("").split('/').filter(|s| !s.is_empty()) {
        if vf_intent::is_value(seg) {
            out.push(format!("{{{}}}", singular(prev)));
        } else {
            out.push(seg.to_string());
        }
        prev = seg;
    }
    format!("/{}", out.join("/"))
}

/// One captured exchange (from the Traffic Bus, a HAR, or a walkthrough vf drove).
#[derive(Debug, Clone)]
pub struct Captured {
    pub principal: String,
    pub method: Method,
    /// Relative to the door.
    pub path: String,
    pub json: Option<Value>,
    pub status: u16,
    pub body: String,
}

#[derive(Debug, Clone, Default)]
pub struct Alphabet {
    pub inputs: Vec<Action>,
    /// DELETEs: how a query's objects are removed afterwards. Not part of the learned flow.
    pub cleanup: Vec<Action>,
    /// Each captured walkthrough as a word over `inputs`.
    pub walks: Vec<Vec<usize>>,
}

impl Alphabet {
    pub fn names(&self) -> Vec<String> {
        self.inputs.iter().map(Action::name).collect()
    }
    /// Keep only these inputs (walks are re-indexed; steps on dropped inputs are left out).
    pub fn keep(&self, keep: &[usize]) -> Alphabet {
        let map: BTreeMap<usize, usize> = keep.iter().enumerate().map(|(new, old)| (*old, new)).collect();
        Alphabet {
            inputs: keep.iter().map(|i| self.inputs[*i].clone()).collect(),
            cleanup: self.cleanup.clone(),
            walks: self.walks.iter().map(|w| w.iter().filter_map(|i| map.get(i).copied()).collect()).collect(),
        }
    }
}

/// Cluster captured walkthroughs into an alphabet; state-changing actions are also tried as `others`.
pub fn alphabet(walkthroughs: &[Vec<Captured>], others: &[&str]) -> Alphabet {
    let mut a = Alphabet::default();
    for walk in walkthroughs {
        let mut word = Vec::new();
        for c in walk {
            let template = template(&c.path);
            let last = template.rsplit('/').next().unwrap_or("");
            let id = serde_json::from_str::<Value>(&c.body).ok().and_then(|v| v.get("id").cloned());
            let binds =
                (c.method == Method::Post && (200..300).contains(&c.status) && id.is_some() && !last.starts_with('{'))
                    .then(|| singular(last).to_string());
            let act = Action {
                method: c.method,
                template,
                principal: c.principal.clone(),
                json: c.json.as_ref().map(Value::to_string),
                binds,
            };
            if c.method == Method::Delete {
                if !a.cleanup.contains(&act) {
                    a.cleanup.push(act);
                }
                continue;
            }
            let i = match a.inputs.iter().position(|x| x == &act) {
                Some(i) => i,
                None => {
                    a.inputs.push(act);
                    a.inputs.len() - 1
                }
            };
            word.push(i);
        }
        a.walks.push(word);
    }
    let base = a.inputs.clone();
    for act in base.iter().filter(|x| !x.is_read() && x.binds.is_none()) {
        for p in others.iter().filter(|p| **p != act.principal) {
            let v = Action { principal: p.to_string(), ..act.clone() };
            if !a.inputs.contains(&v) {
                a.inputs.push(v);
            }
        }
    }
    a
}

/// Status code plus the response's `status`/`state` and boolean top-level fields: `200 paid=true status=paid`.
pub fn abstract_output(status: u16, body: &str) -> String {
    let mut out = status.to_string();
    if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(body) {
        let fields: BTreeMap<&String, String> = o
            .iter()
            .filter_map(|(k, v)| match v {
                Value::Bool(b) => Some((k, b.to_string())),
                Value::String(s) if k == "status" || k == "state" => Some((k, s.clone())),
                _ => None,
            })
            .collect();
        for (k, v) in fields {
            out.push_str(&format!(" {k}={v}"));
        }
    }
    out
}

/// The fields of an abstract output, typed (`true`/`false` as booleans).
pub fn output_fields(out: &str) -> BTreeMap<String, Value> {
    out.split(' ')
        .skip(1)
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| {
            let v = match v {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                s => Value::String(s.to_string()),
            };
            (k.to_string(), v)
        })
        .collect()
}

fn success(out: &str) -> bool {
    out.starts_with('2')
}

// ---------------------------------------------------------------------------------------------------------
// The system under learning

/// Runs one word from a clean slate and returns one abstract output per symbol.
pub trait Sul {
    fn run(&mut self, word: &[usize]) -> impl std::future::Future<Output = Result<Vec<String>, String>>;
}

/// The live app, through the kernel: every request scoped, budgeted, approved and ledgered.
pub struct HttpSul<'a> {
    pub kernel: &'a mut Kernel,
    pub client: &'a mut Client,
    pub ledger: &'a mut Ledger,
    pub approver: &'a mut dyn Approver,
    /// The door's base URL (`http://host/api`).
    pub base: String,
    pub alphabet: Alphabet,
    pub requests: u64,
    pub runs: u64,
}

impl HttpSul<'_> {
    async fn send(&mut self, a: &Action, bound: &BTreeMap<String, String>) -> Result<Option<(u16, String)>, String> {
        let Some(path) = a.path(bound) else { return Ok(None) };
        let url = Url::parse(&format!("{}{path}", self.base.trim_end_matches('/'))).map_err(|e| e.to_string())?;
        let mut i = RequestIntent::new(a.method, url, a.principal.as_str(), CapabilityClass::C2);
        if let Some(j) = &a.json {
            i.body = Some(j.clone().into_bytes());
            i.headers.push(("content-type".into(), "application/json".into()));
        }
        let armed = match self.kernel.authorize(i.clone(), chrono::Utc::now(), None) {
            Ok(x) => x,
            Err(Denied::NeedsApproval(digest)) => {
                let by = self.approver.approve(&i, &digest).ok_or("write not approved")?;
                self.ledger
                    .append(
                        Kind::Approval,
                        serde_json::json!({"digest": digest, "approved_by": by, "source": "workflow"}),
                    )
                    .map_err(|e| e.to_string())?;
                self.kernel
                    .authorize(i.clone(), chrono::Utc::now(), Some(&Approval::for_digest(digest, by)))
                    .map_err(|e| format!("kernel: {e}"))?
            }
            Err(e) => return Err(format!("kernel: {e}")),
        };
        self.ledger
            .append(
                Kind::Request,
                serde_json::json!({"source": "workflow", "method": verb(a.method), "url": i.url.as_str(), "principal": a.principal}),
            )
            .map_err(|e| e.to_string())?;
        let x = self.client.send(&armed).await.map_err(|e| e.to_string())?;
        self.requests += 1;
        self.ledger
            .append(Kind::Response, serde_json::json!({"source": "workflow", "status": x.status}))
            .map_err(|e| e.to_string())?;
        Ok(Some((x.status, x.body)))
    }
}

impl Sul for HttpSul<'_> {
    async fn run(&mut self, word: &[usize]) -> Result<Vec<String>, String> {
        let mut bound = BTreeMap::new();
        let mut made: Vec<(String, String)> = Vec::new();
        let mut outs = Vec::with_capacity(word.len());
        for &i in word {
            let a = self.alphabet.inputs[i].clone();
            match self.send(&a, &bound).await? {
                None => outs.push(NOT_SENT.to_string()),
                Some((status, body)) => {
                    if let Some(p) = &a.binds
                        && (200..300).contains(&status)
                        && let Some(id) = serde_json::from_str::<Value>(&body)
                            .ok()
                            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                    {
                        bound.insert(p.clone(), id.clone());
                        made.push((p.clone(), id));
                    }
                    outs.push(abstract_output(status, &body));
                }
            }
        }
        // A clean slate for the next query: delete what this one made.
        for (p, id) in made.into_iter().rev() {
            if let Some(c) = self.alphabet.cleanup.iter().find(|c| c.params() == [p.clone()]).cloned() {
                self.send(&c, &BTreeMap::from([(p, id)])).await?;
            }
        }
        self.runs += 1;
        Ok(outs)
    }
}

/// Reads whose answer is the same after every prefix of every captured walkthrough: by experiment, they
/// don't tell states apart, so they leave the alphabet.
pub async fn constant_reads<S: Sul>(sul: &mut S, a: &Alphabet) -> Result<Vec<usize>, String> {
    let mut drop = Vec::new();
    for r in (0..a.inputs.len()).filter(|i| a.inputs[*i].is_read()) {
        let mut seen = BTreeSet::new();
        for w in &a.walks {
            for k in 0..=w.len() {
                let mut q = w[..k].to_vec();
                q.push(r);
                let out = sul.run(&q).await?;
                seen.insert(out.last().cloned().unwrap_or_default());
            }
        }
        if seen.len() <= 1 {
            drop.push(r);
        }
    }
    Ok(drop)
}

// ---------------------------------------------------------------------------------------------------------
// The learned model

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Mealy {
    pub inputs: Vec<String>,
    pub delta: Vec<Vec<usize>>,
    pub out: Vec<Vec<String>>,
    /// The shortest word reaching each state.
    pub access: Vec<Vec<usize>>,
}

impl Mealy {
    pub fn states(&self) -> usize {
        self.delta.len()
    }
    /// The state reached and the outputs, starting from `from`.
    pub fn run(&self, from: usize, word: &[usize]) -> (usize, Vec<String>) {
        let mut q = from;
        let mut outs = Vec::with_capacity(word.len());
        for &i in word {
            outs.push(self.out[q][i].clone());
            q = self.delta[q][i];
        }
        (q, outs)
    }
    /// Transitions that change state or answer with a success, for reading: `q0 --pay as alice/200--> q3`.
    pub fn describe(&self) -> String {
        let mut s = String::new();
        for q in 0..self.states() {
            for (i, name) in self.inputs.iter().enumerate() {
                let (to, out) = (self.delta[q][i], &self.out[q][i]);
                if to != q || success(out) {
                    s.push_str(&format!("q{q} --{name} / {out}--> q{to}\n"));
                }
            }
        }
        s
    }
}

struct Node {
    next: BTreeMap<usize, (String, usize)>,
    parent: Option<(usize, usize)>,
}

/// L# over a [`Sul`]. The observation tree caches every answer.
pub struct Lsharp<'s, S: Sul> {
    sul: &'s mut S,
    inputs: Vec<String>,
    nodes: Vec<Node>,
    basis: Vec<usize>,
    /// Queries actually sent to the system (cache misses), and their symbols.
    pub queries: u64,
    pub symbols: u64,
    pub equivalence_rounds: u32,
}

impl<'s, S: Sul> Lsharp<'s, S> {
    pub fn new(sul: &'s mut S, inputs: Vec<String>) -> Self {
        Self {
            sul,
            inputs,
            nodes: vec![Node { next: BTreeMap::new(), parent: None }],
            basis: vec![0],
            queries: 0,
            symbols: 0,
            equivalence_rounds: 0,
        }
    }

    fn n(&self) -> usize {
        self.inputs.len()
    }
    fn child(&self, n: usize, i: usize) -> Option<usize> {
        self.nodes[n].next.get(&i).map(|(_, c)| *c)
    }
    fn access(&self, mut n: usize) -> Vec<usize> {
        let mut w = Vec::new();
        while let Some((p, i)) = self.nodes[n].parent {
            w.push(i);
            n = p;
        }
        w.reverse();
        w
    }
    fn cached(&self, word: &[usize]) -> Option<Vec<String>> {
        let mut n = 0;
        let mut outs = Vec::with_capacity(word.len());
        for &i in word {
            let (o, c) = self.nodes[n].next.get(&i)?;
            outs.push(o.clone());
            n = *c;
        }
        Some(outs)
    }
    fn insert(&mut self, word: &[usize], outs: &[String]) {
        let mut n = 0;
        for (&i, o) in word.iter().zip(outs) {
            n = match self.nodes[n].next.get(&i) {
                Some((_, c)) => *c,
                None => {
                    self.nodes.push(Node { next: BTreeMap::new(), parent: Some((n, i)) });
                    let c = self.nodes.len() - 1;
                    self.nodes[n].next.insert(i, (o.clone(), c));
                    c
                }
            };
        }
    }

    pub async fn query(&mut self, word: &[usize]) -> Result<Vec<String>, String> {
        if let Some(o) = self.cached(word) {
            return Ok(o);
        }
        let o = self.sul.run(word).await?;
        self.queries += 1;
        self.symbols += word.len() as u64;
        self.insert(word, &o);
        Ok(o)
    }

    /// A word on which the subtrees at `a` and `b` answer differently, if the tree has one.
    fn apart(&self, a: usize, b: usize) -> Option<Vec<usize>> {
        let mut todo = VecDeque::from([(a, b, Vec::new())]);
        while let Some((x, y, w)) = todo.pop_front() {
            for (i, (ox, cx)) in &self.nodes[x].next {
                let Some((oy, cy)) = self.nodes[y].next.get(i) else { continue };
                let mut w2 = w.clone();
                w2.push(*i);
                if ox != oy {
                    return Some(w2);
                }
                todo.push_back((*cx, *cy, w2));
            }
        }
        None
    }

    fn frontier(&self) -> Vec<usize> {
        let mut f = Vec::new();
        for &b in &self.basis {
            for i in 0..self.n() {
                if let Some(c) = self.child(b, i)
                    && !self.basis.contains(&c)
                {
                    f.push(c);
                }
            }
        }
        f
    }

    fn candidates(&self, f: usize) -> Vec<usize> {
        self.basis.iter().copied().filter(|b| self.apart(f, *b).is_none()).collect()
    }

    fn hypothesis(&self) -> Mealy {
        let idx = |n: usize| self.basis.iter().position(|b| *b == n);
        let mut delta = Vec::new();
        let mut out = Vec::new();
        for &b in &self.basis {
            let mut d = Vec::new();
            let mut o = Vec::new();
            for i in 0..self.n() {
                let c = self.child(b, i).expect("extension ran");
                d.push(idx(c).unwrap_or_else(|| idx(self.candidates(c)[0]).expect("a basis node")));
                o.push(self.nodes[b].next[&i].0.clone());
            }
            delta.push(d);
            out.push(o);
        }
        Mealy { inputs: self.inputs.clone(), delta, out, access: self.basis.iter().map(|b| self.access(*b)).collect() }
    }

    /// A word in the tree the hypothesis gets wrong.
    fn inconsistency(&self, h: &Mealy) -> Option<Vec<usize>> {
        let mut todo = vec![(0usize, 0usize, Vec::new())];
        while let Some((n, q, w)) = todo.pop() {
            for (i, (o, c)) in &self.nodes[n].next {
                let mut w2 = w.clone();
                w2.push(*i);
                if &h.out[q][*i] != o {
                    return Some(w2);
                }
                todo.push((*c, h.delta[q][*i], w2));
            }
        }
        None
    }

    /// Rivest–Schapire style: find the split where the hypothesis' state stops explaining the answers, so a
    /// frontier node becomes apart from the basis state it was mapped to.
    async fn process(&mut self, h: &Mealy, ce: &[usize]) -> Result<(), String> {
        let (mut lo, mut hi) = (0usize, ce.len());
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            let (q, _) = h.run(0, &ce[..mid]);
            let mut w = h.access[q].clone();
            let skip = w.len();
            w.extend_from_slice(&ce[mid..]);
            let real = self.query(&w).await?;
            let (_, predicted) = h.run(q, &ce[mid..]);
            if real[skip..] != predicted[..] {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        Ok(())
    }

    /// Conformance testing: from every state, every input (and nothing), then every separating word and
    /// every single input.
    async fn equivalence(&mut self, h: &Mealy) -> Result<Option<Vec<usize>>, String> {
        self.equivalence_rounds += 1;
        let mut suffixes: BTreeSet<Vec<usize>> = (0..self.n()).map(|i| vec![i]).collect();
        for (k, a) in self.basis.iter().enumerate() {
            for b in &self.basis[k + 1..] {
                if let Some(w) = self.apart(*a, *b) {
                    suffixes.insert(w);
                }
            }
        }
        let mids: Vec<Vec<usize>> = std::iter::once(vec![]).chain((0..self.n()).map(|i| vec![i])).collect();
        for acc in &h.access {
            for m in &mids {
                for s in &suffixes {
                    let mut w = acc.clone();
                    w.extend(m);
                    w.extend(s);
                    let real = self.query(&w).await?;
                    if real != h.run(0, &w).1 {
                        return Ok(Some(w));
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn learn(&mut self) -> Result<Mealy, String> {
        for _ in 0..10_000 {
            // Extension: every basis state answers every input.
            for b in self.basis.clone() {
                for i in 0..self.n() {
                    if self.child(b, i).is_none() {
                        let mut w = self.access(b);
                        w.push(i);
                        self.query(&w).await?;
                    }
                }
            }
            // Promotion: a frontier state apart from every basis state is a new state.
            if let Some(f) = self.frontier().into_iter().find(|f| self.candidates(*f).is_empty()) {
                self.basis.push(f);
                continue;
            }
            // Separation: a frontier state that could still be two basis states.
            let mut separated = false;
            for f in self.frontier() {
                let c = self.candidates(f);
                if c.len() >= 2 {
                    let w = self.apart(c[0], c[1]).expect("basis states are pairwise apart");
                    let mut q = self.access(f);
                    q.extend(w);
                    self.query(&q).await?;
                    separated = true;
                    break;
                }
            }
            if separated {
                continue;
            }
            let h = self.hypothesis();
            if let Some(ce) = self.inconsistency(&h) {
                self.process(&h, &ce).await?;
                continue;
            }
            match self.equivalence(&h).await? {
                Some(ce) => self.process(&h, &ce).await?,
                None => return Ok(h),
            }
        }
        Err("L# made no progress".into())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Invariants

pub const INVARIANTS_FORMAT: &str = "vf.invariants/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantKind {
    /// `action` succeeds only once `after` has succeeded on the same object.
    Requires,
    /// `action` never succeeds once `after` has succeeded on the same object.
    NeverAfter,
    /// `action` succeeds at most once per object.
    AtMostOnce,
    /// `action` succeeds only as one of `principals`.
    OnlyAs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    pub id: String,
    pub kind: InvariantKind,
    pub action: String,
    pub after: Option<String>,
    #[serde(default)]
    pub principals: Vec<String>,
    /// The parameter naming "the same object": a new binding starts the invariant over.
    pub per: String,
    /// The ASVS requirement it comes from, if any.
    pub asvs: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvariantFile {
    format: String,
    invariant: Vec<Invariant>,
}

pub fn load_invariants(text: &str) -> Result<Vec<Invariant>, String> {
    let f: InvariantFile = toml::from_str(text).map_err(|e| e.to_string())?;
    if f.format != INVARIANTS_FORMAT {
        return Err(format!("format must be {INVARIANTS_FORMAT}"));
    }
    for i in &f.invariant {
        let needs_after = matches!(i.kind, InvariantKind::Requires | InvariantKind::NeverAfter);
        if needs_after != i.after.is_some() {
            return Err(format!("{}: `after` goes with requires and never_after only", i.id));
        }
        if (i.kind == InvariantKind::OnlyAs) == i.principals.is_empty() {
            return Err(format!("{}: `principals` goes with only_as only", i.id));
        }
    }
    Ok(f.invariant)
}

/// The shortest word on the learned model that breaks an invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub invariant: String,
    pub word: Vec<usize>,
    pub outputs: Vec<String>,
}

impl Violation {
    pub fn render(&self, a: &Alphabet) -> String {
        self.word
            .iter()
            .zip(&self.outputs)
            .map(|(i, o)| format!("{} → {o}", a.inputs[*i].name()))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Breadth-first search over (model state, invariant monitor).
pub fn check(h: &Mealy, a: &Alphabet, inv: &Invariant) -> Option<Violation> {
    type Key = (usize, bool, bool);
    let start: Key = (0, false, false);
    let mut parent: BTreeMap<Key, Option<(Key, usize)>> = BTreeMap::from([(start, None)]);
    let mut todo = VecDeque::from([start]);
    let word_to = |parent: &BTreeMap<Key, Option<(Key, usize)>>, mut k: Key| {
        let mut w = Vec::new();
        while let Some(Some((p, i))) = parent.get(&k) {
            w.push(*i);
            k = *p;
        }
        w.reverse();
        w
    };
    while let Some(k @ (q, seen, once)) = todo.pop_front() {
        for (i, act) in a.inputs.iter().enumerate() {
            let out = &h.out[q][i];
            let ok = success(out);
            let is_action = act.key() == inv.action;
            let is_after = inv.after.as_deref() == Some(act.key().as_str());
            let broken = ok
                && is_action
                && match inv.kind {
                    InvariantKind::Requires => !seen,
                    InvariantKind::NeverAfter => seen,
                    InvariantKind::AtMostOnce => once,
                    InvariantKind::OnlyAs => !inv.principals.contains(&act.principal),
                };
            if broken {
                let mut word = word_to(&parent, k);
                word.push(i);
                let outputs = h.run(0, &word).1;
                return Some(Violation { invariant: inv.id.clone(), word, outputs });
            }
            let next: Key = if ok && act.binds.as_deref() == Some(inv.per.as_str()) {
                (h.delta[q][i], false, false)
            } else {
                (h.delta[q][i], seen || (ok && is_after), once || (ok && is_action))
            };
            if let std::collections::btree_map::Entry::Vacant(e) = parent.entry(next) {
                e.insert(Some((k, i)));
                todo.push_back(next);
            }
        }
    }
    None
}

/// Replay the violating word on the live app, from a clean slate each time: it must answer exactly as the
/// model said, every time.
pub async fn replay<S: Sul>(sul: &mut S, v: &Violation, times: usize) -> Result<bool, String> {
    for _ in 0..times {
        if sul.run(&v.word).await? != v.outputs {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------------------------------------
// Violations as vf tests

fn toml_value(v: &Value) -> String {
    match v {
        Value::Object(o) => {
            let parts: Vec<String> = o.iter().map(|(k, v)| format!("{} = {}", toml_key(k), toml_value(v))).collect();
            format!("{{ {} }}", parts.join(", "))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(toml_value).collect::<Vec<_>>().join(", ")),
        Value::String(s) => toml_string(s),
        Value::Null => "\"\"".into(),
        other => other.to_string(),
    }
}

fn toml_key(k: &str) -> String {
    if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        k.to_string()
    } else {
        toml_string(k)
    }
}

fn toml_string(s: &str) -> String {
    Value::String(s.to_string()).to_string()
}

/// Text inside a DSL string: braces that aren't placeholders are doubled.
fn literal(s: &str) -> String {
    s.replace('{', "{{").replace('}', "}}")
}

fn attacker_kind(scope: &ScopeFile, who: &str) -> String {
    use vf_core::scope::AttackerRole;
    let roles = scope.principal(who).map(|p| p.attacker_roles.clone()).unwrap_or_default();
    match roles.into_iter().find(|r| *r != AttackerRole::Victim) {
        Some(AttackerRole::Anonymous) => "anonymous",
        Some(AttackerRole::OtherTenant) => "other_tenant",
        _ => "low_privilege_member",
    }
    .to_string()
}

/// Turn a violation into an ordinary vf test: the path up to it as setup, the violating step as the attack,
/// and a read by another principal whose answer the step changes as baseline, negative control and
/// crossing. Cleanup deletes what setup made. `None` when no other principal's read shows the effect.
pub fn to_test(
    v: &Violation,
    h: &Mealy,
    a: &Alphabet,
    inv: &Invariant,
    scope: &ScopeFile,
    door: &str,
) -> Option<String> {
    let (&attack_i, prefix) = v.word.split_last()?;
    let attack = &a.inputs[attack_i];
    let (before, _) = h.run(0, prefix);
    let after = h.delta[before][attack_i];
    let mut bound: Vec<String> = Vec::new();
    for (i, o) in prefix.iter().zip(&v.outputs) {
        if let Some(p) = &a.inputs[*i].binds
            && success(o)
            && !bound.contains(p)
        {
            bound.push(p.clone());
        }
    }
    let read = (0..a.inputs.len()).find(|r| {
        let x = &a.inputs[*r];
        x.is_read()
            && x.principal != attack.principal
            && x.params().iter().all(|p| bound.contains(p))
            && success(&h.out[before][*r])
            && success(&h.out[after][*r])
            && h.out[before][*r] != h.out[after][*r]
            && !output_fields(&h.out[after][*r]).is_empty()
    })?;
    let watch = &a.inputs[read];
    let fields = |out: &str| toml_value(&Value::Object(output_fields(out).into_iter().collect()));
    let (was, now) = (fields(&h.out[before][read]), fields(&h.out[after][read]));
    let victim = watch.principal.clone();
    let mut t = String::new();
    t.push_str("format = \"vf.test/1\"\n\n[test]\n");
    t.push_str(&format!("id = {}\n", toml_string(&format!("learn.workflow.{}", inv.id))));
    t.push_str("kind = \"test\"\n");
    t.push_str(&format!(
        "title = {}\n",
        toml_string(&format!("Workflow invariant {} broken on the learned model", inv.id))
    ));
    t.push_str("oracle_class = \"state_cross_principal\"\nvuln_type = \"business_logic\"\n");
    let claim = format!(
        "{{attacker}} can {} where the flow forbids it ({}), and {{victim}} sees the result",
        literal(&attack.key()),
        inv.id
    );
    t.push_str(&format!("claim = {}\n", toml_string(&claim)));
    t.push_str(&format!(
        "attacker = {{ kind = {}, principal = \"{{attacker}}\" }}\n",
        toml_string(&attacker_kind(scope, &attack.principal))
    ));
    t.push_str("victim = \"{victim}\"\n");
    t.push_str(&format!("asset = {{ resource = {}, owner = \"{{victim}}\" }}\n", toml_string(&inv.per)));
    t.push_str(&format!("claimed = {}\n\n", toml_string(&format!("write:{}@{{victim}}", inv.per))));
    t.push_str("[params]\n");
    t.push_str(&format!("attacker = {{ type = \"principal\", value = {} }}\n", toml_string(&attack.principal)));
    t.push_str(&format!("victim = {{ type = \"principal\", value = {} }}\n", toml_string(&victim)));
    t.push_str(&format!("api = {{ type = \"door\", value = {} }}\n", toml_string(door)));
    // Every other principal on the path is a parameter too (the DSL names principals only through them).
    let mut others: BTreeSet<String> = BTreeSet::new();
    for i in prefix {
        others.insert(a.inputs[*i].principal.clone());
    }
    for p in &bound {
        if let Some(c) = a.cleanup.iter().find(|c| c.params() == [p.clone()]) {
            others.insert(c.principal.clone());
        }
    }
    for o in others.iter().filter(|o| **o != attack.principal && **o != victim && o.as_str() != "anonymous") {
        t.push_str(&format!("actor_{} = {{ type = \"principal\", value = {} }}\n", toml_key(o), toml_string(o)));
    }
    let who = |name: &str| -> String {
        if name == attack.principal {
            "{attacker}".into()
        } else if name == victim {
            "{victim}".into()
        } else if name == "anonymous" {
            "anonymous".into()
        } else {
            format!("{{actor_{name}}}")
        }
    };
    let step = |t: &mut String, id: &str, role: &str, who: &str, x: &Action, extra: &str| {
        t.push_str(&format!(
            "\n[[step]]\nid = {}\nrole = \"{role}\"\nas = {}\ndoor = \"{{api}}\"\n",
            toml_string(id),
            toml_string(who)
        ));
        t.push_str(&format!("method = \"{}\"\npath = {}\n", verb(x.method), toml_string(&x.template)));
        if let Some(j) = &x.json
            && let Ok(v) = serde_json::from_str::<Value>(j)
        {
            t.push_str(&format!("json = {}\n", toml_value(&v)));
        }
        if x.method.changes_state() {
            t.push_str("write = true\n");
        }
        t.push_str(extra);
    };
    for (k, (i, o)) in prefix.iter().zip(&v.outputs).enumerate() {
        let x = &a.inputs[*i];
        let mut extra = String::new();
        if let Some(p) = &x.binds {
            extra.push_str(&format!("capture = {{ {} = \"$.id\" }}\n", toml_key(p)));
        }
        if let Some(code) = o.split(' ').next().and_then(|s| s.parse::<u16>().ok()) {
            extra.push_str(&format!("require = {{ status = [{code}] }}\n"));
        }
        step(&mut t, &format!("path-{k}"), "setup", &who(&x.principal), x, &extra);
    }
    step(
        &mut t,
        "victim-sees-normal",
        "baseline",
        "{victim}",
        watch,
        &format!("expect = {{ oracle = \"record_present\", fields = {was} }}\n"),
    );
    step(&mut t, "anonymous-step", "negative_attack", "anonymous", attack, "");
    step(
        &mut t,
        "not-before",
        "negative_control",
        "{victim}",
        watch,
        &format!("expect = {{ oracle = \"record_present\", fields = {now} }}\n"),
    );
    step(&mut t, "forbidden-step", "attack", "{attacker}", attack, "");
    step(
        &mut t,
        "victim-sees-it",
        "crossing",
        "{victim}",
        watch,
        &format!("expect = {{ oracle = \"record_present\", fields = {now} }}\n"),
    );
    for p in bound.iter().rev() {
        if let Some(c) = a.cleanup.iter().find(|c| c.params() == [p.clone()]) {
            step(
                &mut t,
                &format!("remove-{p}"),
                "cleanup",
                &who(&c.principal),
                c,
                "require = { status = [200, 204] }\n",
            );
        }
    }
    t.push_str(
        "\n[impact]\nlevel = \"observed\"\nconfidentiality = \"none\"\nintegrity = \"low\"\navailability = \"none\"\n",
    );
    t.push_str("subsequent = { confidentiality = \"none\", integrity = \"none\", availability = \"none\" }\n");
    t.push_str("\n[replay]\nclean_sessions = 2\nattempts = 1\n");
    Some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A toy checkout as a Sul: create (binds), add, pay, confirm (the vulnerable one confirms unpaid carts).
    struct Toy {
        vulnerable: bool,
    }

    impl Sul for Toy {
        async fn run(&mut self, word: &[usize]) -> Result<Vec<String>, String> {
            // state: None (no order) | cart(items) | paid | confirmed
            let mut s: Option<&str> = None;
            let mut items = false;
            let mut out = Vec::new();
            for &i in word {
                let o = match (i, s) {
                    (0, _) => {
                        s = Some("cart");
                        items = false;
                        "201 status=cart"
                    }
                    (_, None) => NOT_SENT,
                    (1, Some("cart")) => {
                        items = true;
                        "200 status=cart"
                    }
                    (2, Some("cart")) if items => {
                        s = Some("paid");
                        "200 status=paid"
                    }
                    (3, Some("paid")) => {
                        s = Some("confirmed");
                        "200 status=confirmed"
                    }
                    (3, Some("cart")) if items && self.vulnerable => {
                        s = Some("confirmed");
                        "200 status=confirmed"
                    }
                    _ => "409",
                };
                out.push(o.to_string());
            }
            Ok(out)
        }
    }

    fn act(m: Method, t: &str, binds: Option<&str>) -> Action {
        Action {
            method: m,
            template: t.into(),
            principal: "alice".into(),
            json: None,
            binds: binds.map(str::to_string),
        }
    }

    fn toy_alphabet() -> Alphabet {
        Alphabet {
            inputs: vec![
                act(Method::Post, "/orders", Some("order")),
                act(Method::Post, "/orders/{order}/items", None),
                act(Method::Post, "/orders/{order}/pay", None),
                act(Method::Post, "/orders/{order}/confirm", None),
            ],
            ..Default::default()
        }
    }

    const INV: &str = r#"format = "vf.invariants/1"
[[invariant]]
id = "confirm-requires-payment"
kind = "requires"
action = "POST /orders/{order}/confirm"
after = "POST /orders/{order}/pay"
per = "order"
"#;

    #[tokio::test]
    async fn lsharp_learns_the_flow_and_the_invariant_finds_only_the_planted_skip() {
        let a = toy_alphabet();
        let inv = &load_invariants(INV).unwrap()[0];
        for vulnerable in [false, true] {
            let mut sul = Toy { vulnerable };
            let mut l = Lsharp::new(&mut sul, a.names());
            let h = l.learn().await.unwrap();
            // no order, empty cart, cart with items, paid, confirmed
            assert_eq!(h.states(), 5, "{}", h.describe());
            let v = check(&h, &a, inv);
            if vulnerable {
                let v = v.expect("the skip is found");
                assert_eq!(v.word, vec![0, 1, 3], "create, add, confirm: the shortest skip");
                assert!(replay(&mut Toy { vulnerable }, &v, 2).await.unwrap());
            } else {
                assert!(v.is_none(), "{v:?}");
            }
        }
    }

    #[test]
    fn templates_name_their_ids() {
        assert_eq!(template("/orders/ord_7/confirm"), "/orders/{order}/confirm");
        assert_eq!(template("/teams/tm_3/invites"), "/teams/{team}/invites");
        assert_eq!(
            abstract_output(200, r#"{"id":"ord_1","status":"paid","paid":true,"n":3}"#),
            "200 paid=true status=paid"
        );
        assert_eq!(output_fields("200 paid=true status=paid")["paid"], Value::Bool(true));
    }
}

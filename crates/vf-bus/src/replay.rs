//! Engine primitives on history: what a person does in a repeater, done through the kernel.
//!
//! `replay(as=B)`, `strip_auth` (replay as anonymous) and `mutate` (change a query or JSON body field).
//! Every replay is authorized by the kernel (writes need approval), sent by `vf-http` with the new
//! principal's credentials, written to the ledger (redacted) and stored in history with its parent.
//!
//! A comparison is a **lead**, never a finding: findings need a vf test with oracles and the gates.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_http::Client;
use vf_ledger::{Kind, Ledger};
use vf_policy::{Approval, Approver, Denied, Kernel, RequestIntent};

use crate::history::{Exchange, History, NewExchange, Source};

#[derive(Debug, Clone, PartialEq)]
pub enum Mutation {
    /// Set (or add) a query parameter.
    Query { name: String, value: String },
    /// Set a top-level field of a JSON body.
    Body { name: String, value: Value },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    pub same_status: bool,
    pub same_body: bool,
    pub original_len: usize,
    pub replay_len: usize,
    /// Leaf values (≥ 4 characters) from the original JSON response that also appear in the replay's.
    pub shared_values: Vec<String>,
}

impl Comparison {
    /// A one-line lead description. Never a verdict.
    pub fn lead(&self) -> &'static str {
        match (self.same_status, self.same_body, self.shared_values.is_empty()) {
            (_, true, _) => "identical response: the other principal got exactly what the original did",
            (_, false, false) => "different response, but it repeats values from the original",
            (true, false, true) => "same status, different body, no shared values",
            (false, false, true) => "different status and body",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Replay {
    pub original: Exchange,
    pub replayed: Exchange,
    pub comparison: Comparison,
}

#[derive(Debug, thiserror::Error)]
pub enum BusError {
    #[error("{0}")]
    History(#[from] crate::history::HistoryError),
    #[error("ledger: {0}")]
    Ledger(#[from] vf_ledger::LedgerError),
    #[error("kernel: {0}")]
    Denied(#[from] Denied),
    #[error("write not approved")]
    NotApproved,
    #[error("http: {0}")]
    Http(#[from] vf_http::HttpError),
    #[error("{0}")]
    Invalid(String),
}

/// Headers never replayed: credentials (already absent from history), hop-by-hop, and encoding
/// negotiation (vf-http reads bodies as-is, so it never asks for compression).
const DROP_ON_REPLAY: &[&str] =
    &["host", "content-length", "connection", "transfer-encoding", "accept-encoding", "authorization", "cookie"];

fn method(m: &str) -> Result<Method, BusError> {
    Ok(match m {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "PATCH" => Method::Patch,
        "DELETE" => Method::Delete,
        other => return Err(BusError::Invalid(format!("method {other} can't be replayed"))),
    })
}

fn leaves(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.len() >= 4 => {
            out.insert(s.clone());
        }
        Value::Number(n) if n.to_string().len() >= 4 => {
            out.insert(n.to_string());
        }
        Value::Array(a) => a.iter().for_each(|x| leaves(x, out)),
        Value::Object(o) => o.values().for_each(|x| leaves(x, out)),
        _ => {}
    }
}

pub fn compare(a: &Exchange, b: &Exchange) -> Comparison {
    let mut shared = Vec::new();
    if let Ok(orig) = serde_json::from_slice::<Value>(&a.resp_body) {
        let mut vals = BTreeSet::new();
        leaves(&orig, &mut vals);
        let replay = String::from_utf8_lossy(&b.resp_body);
        shared = vals.into_iter().filter(|v| replay.contains(v.as_str())).take(20).collect();
    }
    Comparison {
        same_status: a.status == b.status,
        same_body: a.resp_sha256 == b.resp_sha256,
        original_len: a.resp_body.len(),
        replay_len: b.resp_body.len(),
        shared_values: shared,
    }
}

pub struct Replayer<'a> {
    pub kernel: &'a mut Kernel,
    pub client: &'a mut Client,
    pub ledger: &'a mut Ledger,
    pub history: &'a mut History,
    pub scope: &'a ScopeFile,
}

impl Replayer<'_> {
    /// Replay exchange `id` as `principal`, with optional mutations.
    pub async fn replay(
        &mut self,
        id: i64,
        principal: &str,
        mutations: &[Mutation],
        approver: &mut dyn Approver,
    ) -> Result<Replay, BusError> {
        let original = self.history.get(id)?;
        let mut url = Url::parse(&original.url).map_err(|e| BusError::Invalid(e.to_string()))?;
        let mut body = original.req_body.clone();
        for m in mutations {
            match m {
                Mutation::Query { name, value } => {
                    let pairs: Vec<(String, String)> = url
                        .query_pairs()
                        .filter(|(k, _)| k != name)
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    let mut q = url.query_pairs_mut();
                    q.clear();
                    for (k, v) in &pairs {
                        q.append_pair(k, v);
                    }
                    q.append_pair(name, value);
                }
                Mutation::Body { name, value } => {
                    let mut doc: Value = match &body {
                        Some(b) => serde_json::from_slice(b)
                            .map_err(|_| BusError::Invalid("body mutation needs a JSON body".into()))?,
                        None => json!({}),
                    };
                    let Some(o) = doc.as_object_mut() else {
                        return Err(BusError::Invalid("body mutation needs a JSON object body".into()));
                    };
                    o.insert(name.clone(), value.clone());
                    body = Some(doc.to_string().into_bytes());
                }
            }
        }
        let mut intent = RequestIntent::new(method(&original.method)?, url, principal, CapabilityClass::C2);
        intent.headers = original
            .req_headers
            .iter()
            .filter(|(k, _)| !DROP_ON_REPLAY.contains(&k.to_ascii_lowercase().as_str()))
            .cloned()
            .collect();
        intent.body = body;

        // A principal that logs in gets a live session first (Session Keeper).
        vf_session::ensure(self.kernel, self.client, self.ledger, approver, principal)
            .await
            .map_err(|e| BusError::Invalid(e.to_string()))?;
        let armed = match self.kernel.authorize(intent.clone(), chrono::Utc::now(), None) {
            Ok(a) => a,
            Err(Denied::NeedsApproval(digest)) => {
                let by = approver.approve(&intent, &digest).ok_or(BusError::NotApproved)?;
                self.ledger.append(Kind::Approval, json!({"digest": digest, "approved_by": by, "source": "bus"}))?;
                self.kernel.authorize(intent, chrono::Utc::now(), Some(&Approval::for_digest(digest, by)))?
            }
            Err(e) => return Err(e.into()),
        };
        let i = armed.intent();
        let req_body = i.body.clone();
        self.ledger.append(
            Kind::Request,
            json!({
                "source": "bus", "op": if mutations.is_empty() { "replay" } else { "mutate" }, "parent": id,
                "method": original.method, "url": i.url.as_str(), "principal": i.principal,
                "body_sha256": hex::encode(Sha256::digest(req_body.as_deref().unwrap_or_default())),
            }),
        )?;
        let x = self.client.send(&armed).await?;
        self.ledger.append(
            Kind::Response,
            json!({"source": "bus", "status": x.status, "length": x.body.len(), "sha256": hex::encode(Sha256::digest(x.body.as_bytes()))}),
        )?;
        let new_id = self.history.insert(
            self.scope,
            NewExchange {
                source: Source::Replay,
                principal: Some(principal.to_string()),
                method: original.method.clone(),
                url: i.url.clone(),
                req_headers: i.headers.clone(),
                req_body,
                status: x.status,
                resp_headers: x.headers.clone(),
                resp_body: x.body.into_bytes(),
                parent: Some(id),
            },
        )?;
        let replayed = self.history.get(new_id)?;
        let comparison = compare(&original, &replayed);
        Ok(Replay { original, replayed, comparison })
    }

    /// Replay as anonymous: does the endpoint need authentication at all?
    pub async fn strip_auth(&mut self, id: i64, approver: &mut dyn Approver) -> Result<Replay, BusError> {
        self.replay(id, "anonymous", &[], approver).await
    }
}

//! In-process client for the twin lab: no sockets, deterministic.

#![allow(dead_code)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;
use twinlab::{Variant, router};

pub struct Lab {
    app: Router,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resp {
    pub status: u16,
    pub body: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
    pub fn contains(&self, needle: &str) -> bool {
        self.body.contains(needle)
    }
}

impl Lab {
    pub fn new(v: Variant) -> Self {
        Self { app: router(v) }
    }

    /// `token` is a principal name (sent as `lab-<name>`), a raw token (`vfk_…`, `sess_…`), or None.
    pub async fn call(&self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> Resp {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            let bearer =
                if t.starts_with("vfk_") || t.starts_with("sess_") { t.to_string() } else { format!("lab-{t}") };
            req = req.header("authorization", format!("Bearer {bearer}"));
        }
        let req = match body {
            Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        Resp { status, body: String::from_utf8_lossy(&bytes).into_owned() }
    }

    pub async fn get(&self, path: &str, token: Option<&str>) -> Resp {
        self.call("GET", path, token, None).await
    }
}

pub const BOTH: [Variant; 2] = [Variant::Vulnerable, Variant::Fixed];

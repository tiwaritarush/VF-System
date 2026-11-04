//! The Proof-Carrying Finding manifest (`vf.pcf/1`). Spec: `docs/specs/pcf.md`.
//!
//! The bundle writer, bundle signing and `vf replay` are Phase 2. This module fixes the manifest.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::evidence::AttackerKind;
use crate::scope::Environment;
use crate::validate::{Issues, LoadError, is_hex64};

pub const FORMAT: &str = "vf.pcf/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub finding_id: String,
    pub created_at: DateTime<Utc>,
    pub environment: Environment,
    pub scope: ScopeRef,
    pub claim: String,
    pub claim_type: ClaimType,
    pub exact_principal: ExactPrincipal,
    pub caveats: Vec<String>,
    pub cvss4_vector: String,
    pub principals_required: Vec<RequiredPrincipal>,
    /// Doors the test uses, by id: the re-runner's scope must define doors with these ids.
    #[serde(default)]
    pub doors_required: Vec<RequiredDoor>,
    pub assumptions: Vec<String>,
    pub files: BTreeMap<String, String>,
    pub ledger: LedgerRange,
    pub kb_snapshot: Option<String>,
    pub runtime: Runtime,
    pub cleanup: CleanupSummary,
    pub signer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeRef {
    pub id: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimType {
    AccessViolation,
    ControlBypass,
    ValidationIssue,
    DelegatedAuthority,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactPrincipal {
    pub role: String,
    pub attacker_kind: AttackerKind,
    pub lineage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredPrincipal {
    pub param: String,
    pub role: String,
    /// `any`, `same_as:<param>` or `different_from:<param>`.
    pub tenant: String,
    pub attacker_role: String,
    /// `any`, `self` (the principal's own credential), or `created_by:<param>` (a credential that other
    /// principal created, e.g. an owner-minted key). Keeps the re-run's lineage framing the same.
    #[serde(default = "any")]
    pub lineage: String,
    /// Feature states this principal's account must have, e.g. `{ scoped_keys = "disabled" }` for a test
    /// about a control on a plan without it. Recorded for the asset owner when the test names a control.
    #[serde(default)]
    pub features: BTreeMap<String, crate::scope::FeatureState>,
}

fn any() -> String {
    "any".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredDoor {
    pub id: String,
    pub resource: String,
    pub kind: crate::scope::DoorKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerRange {
    pub first_seq: u64,
    pub last_seq: u64,
    pub root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub vf_version: String,
    pub tools: Vec<ToolVersion>,
    pub fallbacks_used: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolVersion {
    pub name: String,
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupSummary {
    pub verified: bool,
    pub credentials_rotated: bool,
}

/// Files every bundle must list in `files` (the signature covers them through the manifest).
pub const REQUIRED_FILES: &[&str] = &["test.vft.json", "evidence.json", "ledger.jsonl"];

impl Manifest {
    pub fn load(text: &str) -> Result<Self, LoadError> {
        let m: Manifest = serde_json::from_str(text).map_err(|e| LoadError::Parse(e.to_string()))?;
        m.validate().map_err(LoadError::Invalid)?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), Issues> {
        let mut is = Issues::default();
        if self.format != FORMAT {
            is.push("format", format!("expected \"{FORMAT}\", got \"{}\"", self.format));
        }
        if !is_hex64(&self.scope.sha256) {
            is.push("scope.sha256", "must be 64 lowercase hex characters");
        }
        if !self.cvss4_vector.starts_with("CVSS:4.0/") {
            is.push("cvss4_vector", "must start with \"CVSS:4.0/\"");
        }
        for f in REQUIRED_FILES {
            if !self.files.contains_key(*f) {
                is.push("files", format!("missing \"{f}\""));
            }
        }
        for (path, hash) in &self.files {
            if path == "manifest.json" || path == "signature" {
                is.push(format!("files.{path}"), "the manifest and signature are not listed in files");
            }
            if path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
                is.push(format!("files.{path}"), "paths must be relative and stay inside the bundle");
            }
            if !is_hex64(hash) {
                is.push(format!("files.{path}"), "must be a 64-hex SHA-256");
            }
        }
        if self.ledger.first_seq > self.ledger.last_seq {
            is.push("ledger", "first_seq can't be after last_seq");
        }
        if !is_hex64(&self.ledger.root) {
            is.push("ledger.root", "must be a 64-hex hash");
        }
        if self.kb_snapshot.as_deref().is_some_and(|h| !is_hex64(h)) {
            is.push("kb_snapshot", "must be a 64-hex hash or null");
        }
        for (n, p) in self.principals_required.iter().enumerate() {
            let t = p.tenant.as_str();
            let ok = t == "any"
                || t.strip_prefix("same_as:")
                    .or_else(|| t.strip_prefix("different_from:"))
                    .is_some_and(|r| self.principals_required.iter().any(|q| q.param == r && q.param != p.param));
            if !ok {
                is.push(
                    format!("principals_required[{n}].tenant"),
                    "expected any, same_as:<param> or different_from:<param>",
                );
            }
        }
        if !(self.signer.len() == 64 && is_hex64(&self.signer)) {
            is.push("signer", "must be a 64-hex Ed25519 public key");
        }
        is.into_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../docs/specs/examples/pcf-manifest.json");

    #[test]
    fn spec_example_validates() {
        let m = Manifest::load(EXAMPLE).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.environment, Environment::Lab);
    }

    #[test]
    fn bundle_paths_cannot_escape() {
        let bad = EXAMPLE.replacen("\"evidence.json\"", "\"../evidence.json\"", 1);
        let Err(LoadError::Invalid(is)) = Manifest::load(&bad) else { panic!("must fail") };
        assert!(is.has_path("files.../evidence.json"), "{is}");
    }
}

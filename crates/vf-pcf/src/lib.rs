//! Proof-Carrying Findings (`vf.pcf/1`). Spec: `docs/specs/pcf.md`.
//!
//! - [`build`]: a deterministic, signed tar per finding: manifest, the test as a template (principals
//!   unbound, roles kept), its sub-tests, the EvidenceSet and the exact ledger segment of the run.
//! - [`open`]: verify a bundle: the signature over the manifest, every file hash, the ledger segment's
//!   hash chain, and that the signer is trusted.
//! - [`bind`] + [`replay`]: re-run the finding with the re-runner's **own** principals, chosen from their
//!   own signed scope by role and tenant relationship. Nothing from the original run is reused: new run
//!   ID, new canaries, their kernel, their limits, their approvals.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};
use vf_core::dsl::{ParamType, TestFile};
use vf_core::evidence::EvidenceSet;
use vf_core::pcf::{
    CleanupSummary, ExactPrincipal, LedgerRange, Manifest, RequiredDoor, RequiredPrincipal, Runtime, ScopeRef,
};
use vf_core::scope::ScopeFile;
use vf_exec::{Approver, Executor, RunConfig, RunReport};
use vf_ledger::Entry;
use vf_policy::signing;
use vf_verify::Finding;

pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "signature";

#[derive(Debug, thiserror::Error)]
pub enum PcfError {
    #[error("bundle: {0}")]
    Invalid(String),
    #[error("signature: {0}")]
    Signature(#[from] signing::SignError),
    #[error("ledger: {0}")]
    Ledger(#[from] vf_ledger::LedgerError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Exec(#[from] vf_exec::ExecError),
}

fn bad<T>(m: impl Into<String>) -> Result<T, PcfError> {
    Err(PcfError::Invalid(m.into()))
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn canonical(v: &Value) -> Result<Vec<u8>, PcfError> {
    Ok(vf_ledger::canonical(v)?.into_bytes())
}

/// Everything a bundle is built from.
pub struct BundleInput<'a> {
    pub test: &'a TestFile,
    pub subtests: &'a [TestFile],
    pub evidence: &'a EvidenceSet,
    pub finding: &'a Finding,
    pub scope: &'a ScopeFile,
    /// SHA-256 of the signed scope file's bytes.
    pub scope_sha256: String,
    pub ledger: Vec<Entry>,
    /// Hex Ed25519 signing key of the operator.
    pub signing_key: &'a str,
    /// The knowledge-base snapshot the finding was classified with, and that classification
    /// (`classification.json`, signed with the rest). Both absent without a KB.
    pub kb: Option<(String, serde_json::Value)>,
}

/// The test as a template: principal parameters unbound. Returns it with what a re-runner must supply.
pub fn templatize(test: &TestFile, scope: &ScopeFile) -> (TestFile, Vec<RequiredPrincipal>, Vec<RequiredDoor>) {
    let mut t = test.clone();
    let strip = |s: &str| s.trim_matches(['{', '}']).to_string();
    let attacker = strip(&test.test.attacker.principal);
    let owner = strip(&test.test.asset.owner);
    let victim = test.test.victim.as_deref().map(strip);
    let principal_of = |p: &str| -> Option<String> {
        test.params.get(p).and_then(|x| x.value.as_ref()).and_then(|v| v.as_str()).map(String::from)
    };
    let tenant_of = |name: &str| scope.principal(name).map(|p| p.tenant.clone());
    // Tenant relationships are expressed relative to the asset owner.
    let anchor_tenant = principal_of(&owner).and_then(|n| tenant_of(&n));
    let mut required = Vec::new();
    let mut doors = Vec::new();
    for (name, p) in t.params.iter_mut() {
        match p.ty {
            ParamType::Principal => {
                let Some(actual) = p.value.take().and_then(|v| v.as_str().map(String::from)) else { continue };
                let sp = scope.principal(&actual);
                let tenant = if *name == owner {
                    "any".to_string()
                } else {
                    match (sp.map(|x| x.tenant.clone()), &anchor_tenant) {
                        (Some(t), Some(a)) if &t == a => format!("same_as:{owner}"),
                        (Some(_), Some(_)) => format!("different_from:{owner}"),
                        _ => "any".to_string(),
                    }
                };
                let attacker_role = if *name == attacker {
                    serde_json::to_value(test.test.attacker.kind).ok().and_then(|v| v.as_str().map(String::from))
                } else if Some(name.as_str()) == victim.as_deref() || *name == owner {
                    Some("victim".into())
                } else {
                    None
                }
                .unwrap_or_else(|| "any".into());
                // Lineage: was this credential created by another principal parameter (e.g. owner-minted)?
                let lineage = match sp.and_then(|x| x.lineage.creator()) {
                    Some(creator) => test
                        .params
                        .iter()
                        .find(|(_, q)| q.value.as_ref().and_then(|v| v.as_str()) == Some(creator))
                        .map(|(k, _)| format!("created_by:{k}"))
                        .unwrap_or_else(|| "any".into()),
                    None => "self".into(),
                };
                // Feature state of the control under test, on the asset owner's account.
                let mut features = BTreeMap::new();
                if *name == owner
                    && let (Some(control), Some(acct)) = (&test.test.control, sp.and_then(|x| scope.account(&x.tenant)))
                {
                    features.insert(
                        control.clone(),
                        acct.features.get(control).copied().unwrap_or(vf_core::scope::FeatureState::Unknown),
                    );
                }
                required.push(RequiredPrincipal {
                    param: name.clone(),
                    role: sp.map(|x| x.role.clone()).unwrap_or_default(),
                    tenant,
                    attacker_role,
                    lineage,
                    features,
                });
            }
            ParamType::Door => {
                if let Some(d) = p.value.as_ref().and_then(|v| v.as_str()).and_then(|id| scope.door(id)) {
                    doors.push(RequiredDoor { id: d.id.clone(), resource: d.resource.clone(), kind: d.kind });
                }
            }
            _ => {}
        }
    }
    t.test.kind = vf_core::dsl::TestKind::Template;
    (t, required, doors)
}

/// Build a signed bundle. Returns the tar bytes.
pub fn build(i: &BundleInput<'_>) -> Result<Vec<u8>, PcfError> {
    let (template, principals_required, doors_required) = templatize(i.test, i.scope);
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("test.vft.json".into(), canonical(&serde_json::to_value(&template).expect("serializes"))?);
    for (n, s) in i.subtests.iter().enumerate() {
        files.insert(format!("subtests/{n:02}.vft.json"), canonical(&serde_json::to_value(s).expect("serializes"))?);
    }
    files.insert("evidence.json".into(), canonical(&serde_json::to_value(i.evidence).expect("serializes"))?);
    let verified = vf_ledger::verify_segment(&i.ledger)?;
    let mut ledger = Vec::new();
    for e in &i.ledger {
        ledger.extend(serde_json::to_vec(e).expect("serializes"));
        ledger.push(b'\n');
    }
    files.insert("ledger.jsonl".into(), ledger);
    if let Some((_, classification)) = &i.kb {
        files.insert("classification.json".into(), canonical(classification)?);
    }

    let f = i.finding;
    let r = f.rating();
    let attacker = i.scope.principal(f.attacker_principal());
    let manifest = Manifest {
        format: vf_core::pcf::FORMAT.into(),
        finding_id: f.candidate_id().into(),
        created_at: chrono::Utc::now(),
        environment: i.scope.scope.environment,
        scope: ScopeRef { id: i.scope.scope.id.clone(), sha256: i.scope_sha256.clone() },
        claim: f.claim().into(),
        claim_type: f.claim_type(),
        exact_principal: ExactPrincipal {
            role: attacker.map(|p| p.role.clone()).unwrap_or_else(|| "anonymous".into()),
            attacker_kind: i.evidence.candidate.attacker.kind,
            lineage: attacker.map(|p| p.lineage.created_by.clone()).unwrap_or_else(|| "none".into()),
        },
        caveats: r.caveats.iter().map(|c| c.to_string()).collect(),
        cvss4_vector: r.vector(),
        principals_required,
        doors_required,
        assumptions: Vec::new(),
        files: files.iter().map(|(k, v)| (k.clone(), sha(v))).collect(),
        ledger: LedgerRange {
            first_seq: i.ledger.first().map(|e| e.seq).unwrap_or(0),
            last_seq: i.ledger.last().map(|e| e.seq).unwrap_or(0),
            root: verified.root,
        },
        kb_snapshot: i.kb.as_ref().map(|(s, _)| s.clone()),
        runtime: Runtime { vf_version: env!("CARGO_PKG_VERSION").into(), tools: vec![], fallbacks_used: vec![] },
        cleanup: CleanupSummary {
            verified: i.evidence.cleanup.verified,
            credentials_rotated: i.evidence.cleanup.credentials_rotated,
        },
        signer: signing::public_key(i.signing_key)?,
    };
    manifest.validate().map_err(|e| PcfError::Invalid(e.to_string()))?;
    let manifest_bytes = canonical(&serde_json::to_value(&manifest).expect("serializes"))?;
    let signature = format!("{}\n", signing::sign(&manifest_bytes, i.signing_key)?);
    files.insert(MANIFEST.into(), manifest_bytes);
    files.insert(SIGNATURE.into(), signature.into_bytes());

    // Deterministic tar: sorted paths, mtime 0, uid/gid 0, mode 0644.
    let mut out = tar::Builder::new(Vec::new());
    out.mode(tar::HeaderMode::Deterministic);
    for (path, data) in &files {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_uid(0);
        h.set_gid(0);
        h.set_cksum();
        out.append_data(&mut h, path, data.as_slice())?;
    }
    Ok(out.into_inner()?)
}

/// A verified bundle.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub manifest: Manifest,
    pub template: TestFile,
    pub subtests: Vec<TestFile>,
    pub evidence: EvidenceSet,
    pub ledger: Vec<Entry>,
    /// The signer was in the trust list (false only with `allow_untrusted`).
    pub signer_trusted: bool,
    /// How the finding was classified, against `manifest.kb_snapshot` (absent without a KB).
    pub classification: Option<serde_json::Value>,
}

/// Verify and load a bundle.
pub fn open(bytes: &[u8], trusted: &[String], allow_untrusted: bool) -> Result<Bundle, PcfError> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut a = tar::Archive::new(bytes);
    for entry in a.entries()? {
        let mut e = entry?;
        let path = e.path()?.to_string_lossy().into_owned();
        if path.starts_with('/') || path.split('/').any(|s| s == "..") {
            return bad(format!("unsafe path in bundle: {path}"));
        }
        let mut data = Vec::new();
        e.read_to_end(&mut data)?;
        if files.insert(path.clone(), data).is_some() {
            return bad(format!("duplicate entry {path}"));
        }
    }
    let Some(manifest_bytes) = files.get(MANIFEST) else { return bad("no manifest.json") };
    let Some(sig) = files.get(SIGNATURE) else { return bad("no signature") };
    let manifest =
        Manifest::load(&String::from_utf8_lossy(manifest_bytes)).map_err(|e| PcfError::Invalid(e.to_string()))?;
    // The signature must verify with the key the manifest names, and that key must be trusted.
    signing::verify(manifest_bytes, &String::from_utf8_lossy(sig), std::slice::from_ref(&manifest.signer))?;
    let signer_trusted = trusted.iter().any(|t| t.trim() == manifest.signer);
    if !signer_trusted && !allow_untrusted {
        return bad(format!("signer {} is not in your trust file", manifest.signer));
    }
    for (path, want) in &manifest.files {
        let Some(data) = files.get(path) else { return bad(format!("missing {path}")) };
        if &sha(data) != want {
            return bad(format!("{path} doesn't match its hash in the manifest"));
        }
    }
    for path in files.keys() {
        if path != MANIFEST && path != SIGNATURE && !manifest.files.contains_key(path) {
            return bad(format!("{path} isn't covered by the manifest"));
        }
    }
    let text = |p: &str| String::from_utf8_lossy(&files[p]).into_owned();
    let template = TestFile::load_json(&text("test.vft.json")).map_err(|e| PcfError::Invalid(format!("test: {e}")))?;
    let mut subtests = Vec::new();
    for p in files.keys().filter(|p| p.starts_with("subtests/")) {
        subtests.push(TestFile::load_json(&text(p)).map_err(|e| PcfError::Invalid(format!("{p}: {e}")))?);
    }
    let evidence =
        EvidenceSet::load(&text("evidence.json")).map_err(|e| PcfError::Invalid(format!("evidence: {e}")))?;
    let ledger: Vec<Entry> = text("ledger.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).map_err(|e| PcfError::Invalid(format!("ledger line: {e}"))))
        .collect::<Result<_, _>>()?;
    let v = vf_ledger::verify_segment(&ledger)?;
    let (first, last) = (ledger.first().map(|e| e.seq), ledger.last().map(|e| e.seq));
    if first != Some(manifest.ledger.first_seq)
        || last != Some(manifest.ledger.last_seq)
        || v.root != manifest.ledger.root
    {
        return bad("the ledger segment doesn't match the manifest's range and root");
    }
    let classification = match files.get("classification.json") {
        Some(b) => {
            if manifest.kb_snapshot.is_none() {
                return bad("classification.json without a kb_snapshot");
            }
            Some(serde_json::from_slice(b).map_err(|e| PcfError::Invalid(format!("classification: {e}")))?)
        }
        None => None,
    };
    Ok(Bundle { manifest, template, subtests, evidence, ledger, signer_trusted, classification })
}

/// Choose the re-runner's principals for each required parameter: explicit `binds` first, otherwise the
/// first principal in their scope with the same role, a usable attacker role and the right tenant
/// relationships. Returns parameter → principal name.
pub fn bind(
    required: &[RequiredPrincipal],
    scope: &ScopeFile,
    binds: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, PcfError> {
    fn attacker_ok(p: &vf_core::scope::Principal, want: &str) -> bool {
        want == "any"
            || p.attacker_roles.iter().any(|r| {
                serde_json::to_value(r).ok().and_then(|v| v.as_str().map(String::from)).as_deref() == Some(want)
            })
            // An anonymous-kind attacker is the built-in anonymous principal; a victim is any account.
            || want == "victim"
    }
    fn search(
        i: usize,
        req: &[RequiredPrincipal],
        scope: &ScopeFile,
        binds: &BTreeMap<String, String>,
        chosen: &mut BTreeMap<String, String>,
    ) -> bool {
        let Some(r) = req.get(i) else { return true };
        let lineage_ok = |p: &vf_core::scope::Principal, chosen: &BTreeMap<String, String>| match r.lineage.as_str() {
            "self" => p.lineage.creator().is_none(),
            l => match l.strip_prefix("created_by:").and_then(|other| chosen.get(other)) {
                Some(creator) => p.lineage.creator() == Some(creator.as_str()),
                None => !l.starts_with("created_by:"),
            },
        };
        let features_ok = |p: &vf_core::scope::Principal| {
            r.features.iter().all(|(f, want)| {
                scope
                    .account(&p.tenant)
                    .and_then(|a| a.features.get(f))
                    .copied()
                    .unwrap_or(vf_core::scope::FeatureState::Unknown)
                    == *want
            })
        };
        let tenant_ok = |p: &vf_core::scope::Principal, chosen: &BTreeMap<String, String>| {
            let rel = |prefix: &str| r.tenant.strip_prefix(prefix).and_then(|other| chosen.get(other));
            let tenant_of = |n: &str| scope.principal(n).map(|x| x.tenant.clone());
            match (rel("same_as:"), rel("different_from:")) {
                (Some(o), _) => tenant_of(o) == Some(p.tenant.clone()),
                (_, Some(o)) => tenant_of(o) != Some(p.tenant.clone()),
                _ => true,
            }
        };
        let candidates: Vec<&vf_core::scope::Principal> = match binds.get(&r.param) {
            Some(n) => scope.principal(n).into_iter().collect(),
            None => scope
                .principal
                .iter()
                .filter(|p| p.role == r.role && p.name != "anonymous" && attacker_ok(p, &r.attacker_role))
                .filter(|p| !chosen.values().any(|c| c == &p.name))
                .collect(),
        };
        for p in candidates {
            if tenant_ok(p, chosen) && lineage_ok(p, chosen) && features_ok(p) {
                chosen.insert(r.param.clone(), p.name.clone());
                if search(i + 1, req, scope, binds, chosen) {
                    return true;
                }
                chosen.remove(&r.param);
            }
        }
        false
    }
    // Bind the anchor (tenant "any") first, and creators before what they created, so relations resolve.
    let mut req: Vec<RequiredPrincipal> = required.to_vec();
    req.sort_by_key(|r| (r.tenant != "any", r.lineage.starts_with("created_by:")));
    let mut chosen = BTreeMap::new();
    if search(0, &req, scope, binds, &mut chosen) {
        Ok(chosen)
    } else {
        let wants: Vec<String> =
            req.iter().map(|r| format!("{} (role {}, tenant {})", r.param, r.role, r.tenant)).collect();
        bad(format!("your scope has no principals that satisfy: {}", wants.join(", ")))
    }
}

/// The re-run's verdict (PCF spec §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Baseline fired, the crossing fired, the negative control didn't, in at least two clean sessions.
    Reproduced,
    /// The preconditions held but the crossing didn't fire.
    NotReproduced,
    /// A precondition failed, the run stopped, or the evidence is otherwise incomplete.
    Inconclusive(String),
}

#[derive(Debug)]
pub struct ReplayResult {
    pub verdict: Verdict,
    pub bound: BTreeMap<String, String>,
    pub report: RunReport,
}

/// Re-run a verified bundle on `exec` (the re-runner's own kernel, client, ledger and scope).
pub async fn replay(
    bundle: &Bundle,
    exec: &mut Executor<'_>,
    binds: &BTreeMap<String, String>,
    approver: &mut dyn Approver,
    campaign_key: [u8; 32],
    run_nonce: &str,
) -> Result<ReplayResult, PcfError> {
    let scope = exec.scope().clone();
    for d in &bundle.manifest.doors_required {
        if scope.door(&d.id).is_none() {
            return bad(format!("your scope has no door \"{}\" ({:?} {})", d.id, d.kind, d.resource));
        }
    }
    let bound = bind(&bundle.manifest.principals_required, &scope, binds)?;
    let mut test = bundle.template.clone();
    test.test.kind = vf_core::dsl::TestKind::Test;
    for (param, principal) in &bound {
        if let Some(p) = test.params.get_mut(param) {
            p.value = Some(Value::String(principal.clone()));
        }
    }
    let mut cfg = RunConfig { campaign_key, run_nonce: run_nonce.into(), approver, lab_intent: None, ui: None };
    exec.set_choice("replay", vec![test.test.id.clone()]);
    let report = exec.run(&test, &bundle.subtests, &mut cfg).await?;
    let verdict = match &report {
        RunReport::Gated { evidence, .. } => {
            let o = &evidence.oracles;
            if !o.baseline.fired {
                Verdict::Inconclusive("baseline didn't fire: the re-runner's setup differs".into())
            } else if !o.crossing.fired {
                Verdict::NotReproduced
            } else if o.negative_control.fired {
                Verdict::Inconclusive("negative control also fired".into())
            } else if evidence.replay.clean_session_runs < 2 {
                Verdict::Inconclusive("reproduced in fewer than two clean sessions".into())
            } else {
                Verdict::Reproduced
            }
        }
        RunReport::Preflight { outcome } => Verdict::Inconclusive(format!("void by preflight: {outcome:?}")),
        RunReport::Stopped { reason } => Verdict::Inconclusive(reason.clone()),
    };
    Ok(ReplayResult { verdict, bound, report })
}

/// Read a bundle file and verify it.
pub fn open_file(path: &Path, trusted: &[String], allow_untrusted: bool) -> Result<Bundle, PcfError> {
    open(&std::fs::read(path)?, trusted, allow_untrusted)
}

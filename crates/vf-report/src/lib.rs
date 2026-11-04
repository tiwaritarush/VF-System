//! Caveat-first reports (PLAN §0c "Caveat-first report").
//!
//! Every finding opens with four lines, in this order: **claim**, **exact principal** (with credential
//! lineage), **caveat** (the strongest limitation), **decision needed**. Severity, the VRT category,
//! evidence, steps and how to replay it follow. Weak findings are framed by their caveats, never argued
//! for: the decision line says what has to happen before anyone submits.

use std::fmt::Write;

use vf_core::dsl::StepRole;
use vf_core::pcf::ClaimType;
use vf_core::scope::Environment;
use vf_pcf::Bundle;

/// The VRT release the mapping below was written against.
pub const VRT_VERSION: &str = "2026-07-08 (bugcrowd/vulnerability-rating-taxonomy @ 75f888a)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vrt {
    pub id: &'static str,
    pub name: &'static str,
    /// The VRT's baseline priority; `None` where the VRT says it varies.
    pub priority: Option<u8>,
}

const fn vrt(id: &'static str, name: &'static str, priority: Option<u8>) -> Vrt {
    Vrt { id, name, priority }
}

/// Was the object ID in the attacker's request iterable (all digits)? Read from the ledger segment.
fn iterable_object_id(b: &Bundle) -> bool {
    b.ledger.iter().any(|e| {
        e.kind == vf_ledger::Kind::Request
            && e.body.get("role").and_then(|r| r.as_str()) == Some("crossing")
            && e.body.get("url").and_then(|u| u.as_str()).and_then(|u| u.split('?').next()).is_some_and(|u| {
                u.rsplit('/').next().is_some_and(|seg| !seg.is_empty() && seg.bytes().all(|c| c.is_ascii_digit()))
            })
    })
}

/// The VRT category for a finding. **vf-authored**: the VRT publishes categories, not this mapping.
pub fn vrt_for(b: &Bundle) -> Option<Vrt> {
    let t = &b.template.test;
    let writes = b.template.step.iter().any(|s| s.role == StepRole::Attack);
    let iterable = iterable_object_id(b);
    Some(match t.vuln_type.as_str() {
        "bola" | "idor" => match (writes, iterable) {
            (false, true) => vrt(
                "broken_access_control.idor.view_sensitive_information_iterable_object_identifiers",
                "IDOR: View Sensitive Information (Iterable Object Identifiers)",
                Some(3),
            ),
            (true, true) => vrt(
                "broken_access_control.idor.modify_sensitive_information_iterable_object_identifiers",
                "IDOR: Modify Sensitive Information (Iterable Object Identifiers)",
                Some(2),
            ),
            (_, false) => vrt(
                "broken_access_control.idor.modify_view_sensitive_information_guid",
                "IDOR: Modify/View Sensitive Information (Complex Object Identifiers GUID/UUID)",
                Some(4),
            ),
        },
        "bfla" | "mass_assignment" | "privilege_escalation" | "broken_access_control" => {
            vrt("broken_access_control.privilege_escalation", "Broken Access Control: Privilege Escalation", None)
        }
        "sensitive_data_exposure" => vrt(
            "sensitive_data_exposure.disclosure_of_secrets.for_internal_asset",
            "Sensitive Data Exposure: Disclosure of Secrets (For Internal Asset)",
            Some(3),
        ),
        _ => return None,
    })
}

/// The strongest caveat, in plain words ("none" if there isn't one).
pub fn strongest_caveat(b: &Bundle) -> String {
    b.manifest.caveats.first().cloned().unwrap_or_else(|| "none".into())
}

/// What has to happen before this goes anywhere. A lab finding is never for submission; its line also
/// says what the decision would be on an authorized target, so the lab exercises the same rules.
pub fn decision(b: &Bundle) -> String {
    let d = target_decision(b);
    if b.manifest.environment == Environment::Lab {
        return format!("Lab finding: not for submission. On an authorized target: {d}");
    }
    d
}

/// The decision ignoring the environment.
fn target_decision(b: &Bundle) -> String {
    let m = &b.manifest;
    let has = |needle: &str| m.caveats.iter().any(|c| c.contains(needle));
    if m.claim_type == ClaimType::ValidationIssue {
        return "Downgrade or drop: the control isn't confirmed enabled. Confirm the feature on a plan that has it, then re-run; otherwise report only as silent acceptance.".into();
    }
    if m.claim_type == ClaimType::DelegatedAuthority {
        return "Decide the framing: report as delegated-authority behavior naming the credential's creator, or drop if the program treats owner-minted credentials as intended.".into();
    }
    if has("Impact is inferred") {
        return "Get more proof: exercise the consequence (e.g. a forged delivery accepted) to report observed impact, or submit as inferred with the capped severity.".into();
    }
    if has("object ID") {
        return "Get more proof: show how the attacker learns the object ID, or submit with attack complexity high."
            .into();
    }
    if has("lab ground truth") {
        return "Confirm intent: the lab's ground truth stood in for the app's own intent signal. Show the app denies this elsewhere (a stricter door, docs, a UI that hides it) before submitting.".into();
    }
    if !m.cleanup.verified {
        return "Hold: cleanup wasn't verified. Restore the target state first.".into();
    }
    "Submit.".into()
}

/// The decision's first clause, for the summary table.
fn decision_short(b: &Bundle) -> String {
    let d = target_decision(b);
    let head = d.split(':').next().unwrap_or(&d).trim_end_matches('.').to_string();
    if b.manifest.environment == Environment::Lab { format!("Lab only; then {}", head.to_lowercase()) } else { head }
}

/// A value's wire name (`access_violation`, not `AccessViolation`), as the specs and the ledger spell it.
fn label<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

fn short(h: &str) -> &str {
    &h[..h.len().min(12)]
}

/// One finding, caveat first, as Markdown.
pub fn finding_markdown(b: &Bundle, pcf_name: &str) -> String {
    let m = &b.manifest;
    let e = &b.evidence;
    let score = vf_verify::cvss4::score(&m.cvss4_vector);
    let mut s = String::new();
    let _ = writeln!(s, "## {}\n", m.claim);
    if m.environment == Environment::Lab {
        let _ = writeln!(s, "> **Lab finding: not for submission.**\n");
    }
    if !b.signer_trusted {
        let _ = writeln!(
            s,
            "> **Signer `{}` is not in your trust file.** The bundle is intact, but who made it is unverified.\n",
            short(&m.signer)
        );
    }
    let lineage = if m.exact_principal.lineage.starts_with("principal:") {
        format!("credential created by {}", &m.exact_principal.lineage["principal:".len()..])
    } else {
        format!("own credential ({})", m.exact_principal.lineage)
    };
    let _ = writeln!(s, "**Claim:** {}  ", m.claim);
    let _ = writeln!(
        s,
        "**Exact principal:** {} as {}, {lineage}  ",
        m.exact_principal.role,
        label(&m.exact_principal.attacker_kind)
    );
    let _ = writeln!(s, "**Caveat:** {}  ", strongest_caveat(b));
    let _ = writeln!(s, "**Decision needed:** {}\n", decision(b));

    let _ = writeln!(s, "| | |\n|---|---|");
    match score {
        Some(sc) => {
            let _ = writeln!(s, "| Severity | **{sc} {}**, `{}` |", sc.rating(), m.cvss4_vector);
        }
        None => {
            let _ = writeln!(s, "| Severity | `{}` |", m.cvss4_vector);
        }
    }
    let _ = writeln!(s, "| Claim type | {} |", label(&m.claim_type));
    match vrt_for(b) {
        Some(v) => {
            let p = v.priority.map(|p| format!("P{p}")).unwrap_or_else(|| "priority varies".into());
            let _ = writeln!(s, "| VRT | `{}`: {} ({p}); vf-authored mapping, VRT {VRT_VERSION} |", v.id, v.name);
        }
        None => {
            let _ = writeln!(s, "| VRT | no vf mapping for `{}` |", b.template.test.vuln_type);
        }
    }
    if let Some(c) =
        b.classification.as_ref().and_then(|c| serde_json::from_value::<vf_kb::Classification>(c.clone()).ok())
    {
        s.push_str(&c.markdown());
        let _ = writeln!(s, "| Knowledge base | snapshot `{}`, mapping {} |", short(&c.snapshot), c.mapping);
    }
    let _ = writeln!(s, "| Finding | `{}` |", m.finding_id);
    let _ = writeln!(
        s,
        "| Reproduce | `vf replay {pcf_name} --scope <your.scope.toml> --trusted <trust> --vault <vault>` |\n"
    );

    let _ = writeln!(s, "**Evidence** (every line is a ledger entry; hashes abbreviated)\n");
    let o = &e.oracles;
    let _ = writeln!(
        s,
        "- Baseline: the owner sees it ({} fired, `{}`)",
        label(&o.baseline.kind),
        short(&o.baseline.ledger_ref)
    );
    let _ = writeln!(
        s,
        "- Crossing: fired in {} clean sessions, {} of {} attempts (`{}`)",
        e.replay.clean_session_runs,
        e.replay.successes,
        e.replay.attempts,
        short(&o.crossing.ledger_ref)
    );
    let _ = writeln!(
        s,
        "- Negative control: {} (`{}`)",
        if o.negative_control.fired { "ALSO FIRED" } else { "denied" },
        short(&o.negative_control.ledger_ref)
    );
    for i in &e.intent {
        let _ = writeln!(s, "- Intent: {}", serde_json::to_string(i).unwrap_or_default());
    }
    for st in &e.subtests {
        let status = match &st.status {
            vf_core::evidence::SubTestStatus::Executed { result, .. } => label(result),
            vf_core::evidence::SubTestStatus::NotRun { reason } => format!("not run ({reason})"),
            vf_core::evidence::SubTestStatus::Rejected { reason } => format!("rejected ({reason})"),
        };
        let _ = writeln!(s, "- Sub-test `{}` ({}): {status}", st.id, label(&st.limitation));
    }
    let _ = writeln!(
        s,
        "- Impact: {}; cleanup {}",
        label(&e.impact.level),
        if e.cleanup.verified { "verified" } else { "NOT verified" }
    );

    let _ = writeln!(s, "\n**Steps** (principals by test parameter; bind your own with `vf replay`)\n");
    for (n, st) in b.template.step.iter().enumerate() {
        let role = label(&st.role);
        let method = format!("{:?}", st.method).to_uppercase();
        let _ = writeln!(s, "{}. {role} as `{}`: `{method} {}` via `{}`", n + 1, st.as_principal, st.path, st.door);
    }
    if m.caveats.len() > 1 {
        let _ = writeln!(s, "\n**All caveats**\n");
        for c in &m.caveats {
            let _ = writeln!(s, "- {c}");
        }
    }
    let _ = writeln!(
        s,
        "\n**Proof:** `{pcf_name}`, ledger entries {}..={} (root `{}`), signed by `{}`.\n",
        m.ledger.first_seq,
        m.ledger.last_seq,
        short(&m.ledger.root),
        short(&m.signer)
    );
    s
}

/// A whole report: a summary table first, then every finding, highest score first.
pub fn report_markdown(title: &str, bundles: &[(String, Bundle)]) -> String {
    let mut sorted: Vec<&(String, Bundle)> = bundles.iter().collect();
    let score_of = |b: &Bundle| vf_verify::cvss4::score(&b.manifest.cvss4_vector).map(|s| s.tenths).unwrap_or(0);
    sorted.sort_by_key(|(_, b)| std::cmp::Reverse(score_of(b)));
    let mut s = format!("# {title}\n\n");
    let lab = bundles.iter().filter(|(_, b)| b.manifest.environment == Environment::Lab).count();
    if lab > 0 {
        let _ = writeln!(s, "> {lab} of {} findings are lab findings: not for submission.\n", bundles.len());
    }
    let _ = writeln!(s, "| Score | Claim type | Decision | Finding |\n|---|---|---|---|");
    for (_, b) in &sorted {
        let sc = vf_verify::cvss4::score(&b.manifest.cvss4_vector)
            .map(|x| format!("{x} {}", x.rating()))
            .unwrap_or_default();
        let d = decision_short(b);
        let _ = writeln!(s, "| {sc} | {} | {d} | {} |", label(&b.manifest.claim_type), b.manifest.claim);
    }
    s.push('\n');
    for (name, b) in sorted {
        s.push_str(&finding_markdown(b, name));
    }
    s
}

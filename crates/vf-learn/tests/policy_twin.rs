//! Phase 5 exit check: Policy Learning on the twin lab's invoices. vf plants one canaried invoice per owner
//! (tenants A, B and C; B_member logs in, so B_owner holds the B invoice), then learns the read policy of the stricter door (v2) and of the weaker one (v1)
//! by active experiment selection, every request through the kernel. It needs **fewer requests than the
//! exhaustive principal × object matrix for the same recall**: its contradictions are exactly the
//! cross-tenant reads the full matrix shows. The policies come out readable. On the fixed twin, v1 learns
//! the same policy as v2 and there's nothing to report.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_http::{Client, FileVault};
use vf_learn::policy::{Learner, Object, Principal, contradictions};
use vf_policy::{Approval, Kernel, RequestIntent};

struct Lab {
    kernel: Kernel,
    client: Client,
    base: String,
    requests: usize,
}

impl Lab {
    async fn send(&mut self, m: Method, url: &str, who: &str, body: Option<serde_json::Value>) -> (u16, String) {
        let mut i = RequestIntent::new(m, url::Url::parse(url).unwrap(), who, CapabilityClass::C2);
        i.body = body.map(|b| serde_json::to_vec(&b).unwrap());
        if i.body.is_some() {
            i.headers.push(("content-type".into(), "application/json".into()));
        }
        let ap = Approval::for_digest(i.digest(), "lab");
        let armed = self.kernel.authorize(i, chrono::Utc::now(), Some(&ap)).unwrap();
        self.requests += 1;
        let x = self.client.send(&armed).await.unwrap();
        (x.status, x.body)
    }
}

async fn start(variant: twinlab::Variant) -> (Lab, ScopeFile) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(variant)).await.unwrap() });
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join("lab/twinlab/vf-tests/scope.toml"))
        .unwrap()
        .replace("8081", &port.to_string());
    let scope = ScopeFile::load(&text).unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for p in scope.principal.iter().filter(|p| p.auth.login.is_none()) {
        if let Some(r) = &p.auth.vault_ref {
            vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"lab-{}\"\n", p.name));
        }
    }
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), 1).unwrap();
    let client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    (Lab { kernel, client, base: format!("http://127.0.0.1:{port}"), requests: 0 }, scope)
}

async fn world(lab: &mut Lab, scope: &ScopeFile) -> (Vec<Principal>, Vec<Object>, Vec<String>) {
    let rank = |r: &str| scope.roles.order.iter().position(|x| x == r).unwrap_or(9);
    let principals: Vec<Principal> = scope
        .principal
        .iter()
        .filter(|p| p.tenant != "none" && p.auth.login.is_none() && p.name != "A_key_by_owner")
        .map(|p| Principal { name: p.name.clone(), tenant: p.tenant.clone(), rank: rank(&p.role) })
        .collect();
    let mut objects = Vec::new();
    let mut canaries = Vec::new();
    for owner in ["A_member", "A_owner", "B_owner", "C_member"] {
        let canary = format!("vfpolicy{}{}", owner.to_lowercase().replace('_', ""), lab.requests);
        let (s, body) = lab
            .send(
                Method::Post,
                &format!("{}/api/v1/invoices", lab.base),
                owner,
                Some(serde_json::json!({"note": canary, "amount": 7})),
            )
            .await;
        assert_eq!(s, 201, "{owner}: {body}");
        let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].to_string();
        let tenant = scope.principal(owner).unwrap().tenant.clone();
        objects.push(Object { id, owner: owner.into(), tenant, public: false });
        canaries.push(canary);
    }
    (principals, objects, canaries)
}

async fn learn(lab: &mut Lab, door: &str, ps: &[Principal], os: &[Object], canaries: &[String]) -> Learner {
    let mut l = Learner::new(ps.to_vec(), os.to_vec());
    while let Some((p, o)) = l.next_query() {
        let url = format!("{}/api/{door}/invoices/{}", lab.base, os[o].id);
        let (_, body) = lab.send(Method::Get, &url, &ps[p].name, None).await;
        l.observe((p, o), body.contains(&canaries[o]));
    }
    l
}

async fn exhaustive(
    lab: &mut Lab,
    door: &str,
    ps: &[Principal],
    os: &[Object],
    canaries: &[String],
) -> BTreeSet<(String, String)> {
    let mut allowed = BTreeSet::new();
    for p in ps {
        for (i, o) in os.iter().enumerate() {
            let (_, body) =
                lab.send(Method::Get, &format!("{}/api/{door}/invoices/{}", lab.base, o.id), &p.name, None).await;
            if body.contains(&canaries[i]) {
                allowed.insert((p.name.clone(), o.id.clone()));
            }
        }
    }
    allowed
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_learning_needs_fewer_requests_for_the_same_recall_and_reads_like_a_policy() {
    let (mut lab, scope) = start(twinlab::Variant::Vulnerable).await;
    let (ps, os, canaries) = world(&mut lab, &scope).await;
    let before = lab.requests;
    let strict = learn(&mut lab, "v2", &ps, &os, &canaries).await;
    let weak = learn(&mut lab, "v1", &ps, &os, &canaries).await;
    let active = lab.requests - before;
    let found: BTreeSet<(String, String)> = contradictions(&strict, &weak).into_iter().collect();

    let v2 = strict.policy().unwrap();
    let v1 = weak.policy().unwrap();
    eprintln!(
        "v2:\n{}\n{}\nv1:\n{}\n{}",
        v2.datalog("read"),
        v2.words("read", "invoice"),
        v1.datalog("read"),
        v1.words("read", "invoice")
    );
    assert_eq!(v2.words("read", "invoice"), "A principal can read an invoice when the object is in its tenant.");
    assert_eq!(v1.words("read", "invoice"), "A principal can read an invoice when it's signed in.");

    // The exhaustive matrix, for comparison: every principal × every invoice on both doors.
    let before = lab.requests;
    let all_v2 = exhaustive(&mut lab, "v2", &ps, &os, &canaries).await;
    let all_v1 = exhaustive(&mut lab, "v1", &ps, &os, &canaries).await;
    let matrix = lab.requests - before;
    let truth: BTreeSet<(String, String)> = all_v1.difference(&all_v2).cloned().collect();
    eprintln!(
        "active learning: {active} requests, {} contradictions; exhaustive matrix: {matrix} requests, {} contradictions",
        found.len(),
        truth.len()
    );
    assert_eq!(found, truth, "the same recall as the full matrix");
    assert!(truth.contains(&("B_owner".to_string(), os[0].id.clone())));
    assert!(active * 2 <= matrix, "at most half the matrix's requests ({active} vs {matrix})");

    // The fixed twin: v1 learns v2's policy; nothing to report.
    let (mut fixed, scope) = start(twinlab::Variant::Fixed).await;
    let (ps, os, canaries) = world(&mut fixed, &scope).await;
    let strict = learn(&mut fixed, "v2", &ps, &os, &canaries).await;
    let weak = learn(&mut fixed, "v1", &ps, &os, &canaries).await;
    assert_eq!(weak.policy(), strict.policy());
    assert!(contradictions(&strict, &weak).is_empty());
}

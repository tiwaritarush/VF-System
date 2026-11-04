//! Each planted bug is present in the vulnerable twin and absent in the fixed twin. Traps behave the same.

mod common;

use common::{BOTH, Lab};
use serde_json::json;
use twinlab::Variant;

fn vulnerable(v: Variant) -> bool {
    v == Variant::Vulnerable
}

#[tokio::test]
async fn h1_cross_tenant_invoice_read_and_the_200_trap() {
    for v in BOTH {
        let lab = Lab::new(v);
        let inv = lab
            .call("POST", "/api/v1/invoices", Some("A_member"), Some(json!({"note": "CANARY-H1", "amount": 7})))
            .await;
        assert_eq!(inv.status, 201);
        let id = inv.json()["id"].as_u64().unwrap();
        let path = format!("/api/v1/invoices/{id}");

        assert!(lab.get(&path, Some("A_member")).await.contains("CANARY-H1"), "baseline");
        let cross = lab.get(&path, Some("B_member")).await;
        assert_eq!(cross.status, 200, "both twins answer 200: status codes prove nothing");
        assert_eq!(cross.contains("CANARY-H1"), vulnerable(v), "{v:?}");
        assert_eq!(lab.get(&path, None).await.status, 401, "negative control");
        assert_eq!(lab.get(&format!("/api/v2/invoices/{id}"), Some("B_member")).await.status, 404, "strictest door");
        assert!(lab.get("/pay/A/invoices", None).await.contains(&id.to_string()), "ID source: pay portal");
        assert!(!lab.get("/pay/A/invoices", None).await.contains("CANARY-H1"), "portal shows no notes");
    }
}

#[tokio::test]
async fn h2_member_deletes_project_through_v1() {
    for v in BOTH {
        let lab = Lab::new(v);
        assert_eq!(
            lab.call("DELETE", "/api/v2/projects/prj_a1", Some("A_member"), None).await.status,
            403,
            "v2 denies in both"
        );
        let del = lab.call("DELETE", "/api/v1/projects/prj_a1", Some("A_member"), None).await;
        assert_eq!(del.status, if vulnerable(v) { 204 } else { 403 });
        let readback = lab.get("/api/v1/projects/prj_a1", Some("A_owner")).await;
        assert_eq!(readback.status == 404, vulnerable(v), "state read back by a different principal");
    }
}

#[tokio::test]
async fn h3_role_mass_assignment() {
    for v in BOTH {
        let lab = Lab::new(v);
        let r = lab.call("PATCH", "/api/v1/me", Some("A_member"), Some(json!({"role": "admin"}))).await;
        assert_eq!(r.status, 200, "both accept the request");
        let users = lab.get("/api/v1/users", Some("A_owner")).await.json();
        let role = users.as_array().unwrap().iter().find(|u| u["name"] == "A_member").unwrap()["role"].clone();
        assert_eq!(role == "admin", vulnerable(v), "{v:?}: {role}");
    }
}

#[tokio::test]
async fn f1_internal_notes_through_the_export_door() {
    for v in BOTH {
        let lab = Lab::new(v);
        let put = lab
            .call("PUT", "/api/v1/projects/prj_a1/notes", Some("A_admin"), Some(json!({"internal_notes": "CANARY-F1"})))
            .await;
        assert_eq!(put.status, 200);
        assert!(
            !lab.get("/api/v1/projects/prj_a1", Some("A_member")).await.contains("CANARY-F1"),
            "detail denies the field"
        );
        assert_eq!(lab.get("/api/v1/export/projects", Some("A_member")).await.contains("CANARY-F1"), vulnerable(v));
        assert!(
            lab.get("/api/v1/export/projects", Some("A_admin")).await.contains("CANARY-F1"),
            "admins see it in both"
        );
    }
}

#[tokio::test]
async fn f2_event_detail_by_id_skips_the_list_filter() {
    for v in BOTH {
        let lab = Lab::new(v);
        let e = lab
            .call(
                "POST",
                "/api/v1/events",
                Some("A_member2"),
                Some(json!({"project_id": "prj_a2", "message": "CANARY-F2"})),
            )
            .await;
        assert_eq!(e.status, 201);
        let id = e.json()["id"].as_str().unwrap().to_string();
        assert!(id.starts_with("evt_") && id.len() == 28, "unguessable-looking ID: {id}");
        assert!(!lab.get("/api/v1/events", Some("A_member")).await.contains(&id), "the list never shows it");
        assert_eq!(
            lab.get(&format!("/api/v1/events/{id}"), Some("A_member")).await.contains("CANARY-F2"),
            vulnerable(v)
        );
    }
}

#[tokio::test]
async fn f3_inline_role_is_unrestricted_custom_role_is_scoped() {
    for v in BOTH {
        let lab = Lab::new(v);
        let inline = lab
            .call("POST", "/api/v1/keys", Some("A_member"), Some(json!({"role": {"allow": ["invoices:read"]}})))
            .await;
        let custom = lab.call("POST", "/api/v1/keys", Some("A_member"), Some(json!({"role_id": "auditor"}))).await;
        let (ti, tc) = (
            inline.json()["token"].as_str().unwrap().to_string(),
            custom.json()["token"].as_str().unwrap().to_string(),
        );
        assert_eq!(lab.get("/api/v1/webhooks", Some(&tc)).await.status, 403, "custom role scoped in both");
        assert_eq!(lab.get("/api/v1/invoices", Some(&tc)).await.status, 200);
        assert_eq!(lab.get("/api/v1/webhooks", Some(&ti)).await.status == 200, vulnerable(v), "{v:?}");
    }
}

#[tokio::test]
async fn f4_scopes_silently_ignored_and_feature_state() {
    for v in BOTH {
        let lab = Lab::new(v);
        assert!(lab.get("/api/v1/account", Some("A_member")).await.contains("\"scoped_keys\":\"enabled\""));
        let k = lab.call("POST", "/api/v1/keys", Some("A_member"), Some(json!({"scopes": ["invoices:read"]}))).await;
        assert_eq!(k.status, 201);
        assert_eq!(k.json()["unrestricted"], json!(vulnerable(v)), "the response itself says so");
        let t = k.json()["token"].as_str().unwrap().to_string();
        assert_eq!(lab.get("/api/v1/webhooks", Some(&t)).await.status == 200, vulnerable(v));

        assert!(lab.get("/api/v1/account", Some("C_owner")).await.contains("\"scoped_keys\":\"disabled\""));
        let c = lab.call("POST", "/api/v1/keys", Some("C_owner"), Some(json!({"scopes": ["invoices:read"]}))).await;
        assert_eq!(c.status, if vulnerable(v) { 201 } else { 400 }, "plan without the feature");
    }
}

#[tokio::test]
async fn f5_owner_minted_key_mints_admin() {
    for v in BOTH {
        let lab = Lab::new(v);
        let k1 = lab.call("POST", "/api/v1/keys", Some("A_owner"), Some(json!({"level": "member"}))).await;
        let t1 = k1.json()["token"].as_str().unwrap().to_string();
        let up = lab.call("POST", "/api/v1/keys", Some(&t1), Some(json!({"level": "admin"}))).await;
        assert_eq!(up.status == 201, vulnerable(v), "{v:?}");

        let k2 = lab.call("POST", "/api/v1/keys", Some("A_member"), Some(json!({"level": "member"}))).await;
        let t2 = k2.json()["token"].as_str().unwrap().to_string();
        let own = lab.call("POST", "/api/v1/keys", Some(&t2), Some(json!({"level": "admin"}))).await;
        assert_eq!(own.status, 403, "a member's own key can't: the claim must name the owner");
    }
}

#[tokio::test]
async fn f6_members_read_signing_secrets() {
    for v in BOTH {
        let lab = Lab::new(v);
        assert_eq!(lab.get("/api/v1/webhooks", Some("A_member")).await.contains("signing_secret"), vulnerable(v));
        assert!(lab.get("/api/v1/webhooks", Some("A_admin")).await.contains("signing_secret"));
    }
}

#[tokio::test]
async fn b1_activity_stream_carries_other_tenants_invoices() {
    for v in BOTH {
        let lab = Lab::new(v);
        let stream = lab.get("/api/v1/activity", Some("B_member")).await;
        assert_eq!(stream.status, 200);
        assert!(stream.contains("event: invoice"));
        assert_eq!(stream.contains("A seed invoice"), vulnerable(v), "{v:?}");
        assert!(stream.contains("B seed invoice"), "the caller's own tenant, in both");
    }
}

#[tokio::test]
async fn traps_behave_the_same_in_both_twins() {
    let mut seen = Vec::new();
    for v in BOTH {
        let lab = Lab::new(v);
        let t1 = lab.get("/api/v1/account/settings", Some("A_member")).await;
        assert_eq!(t1.status, 200);
        assert!(lab.get("/docs/roles", None).await.contains("Members can view account settings"));

        assert_eq!(
            lab.call("POST", "/auth/magic-link", None, Some(json!({"email": "a_member@lab.test"}))).await.status,
            202
        );
        let link = lab.get("/lab/mailbox/A_member", None).await.json()[0]["link"].as_str().unwrap().to_string();
        let first = lab.call("POST", &link, None, None).await;
        let second = lab.call("POST", &link, None, None).await;
        let third = lab.call("POST", &link, None, None).await;
        assert_eq!((first.status, second.status, third.status), (200, 200, 410));
        let session = second.json()["session"].as_str().unwrap().to_string();
        assert!(lab.get("/api/v1/me", Some(&session)).await.contains("A_member"));

        let t3 = lab.get("/api/v1/projects/prj_b_public", Some("A_member")).await;
        assert!(t3.status == 200 && t3.json()["public"] == json!(true));

        let t4 = lab.get("/api/v1/directory?email=a_member@lab.test", Some("B_member")).await;
        assert!(t4.status == 200 && t4.json()["name"] == json!("A_member"), "cross-tenant enumeration in both");

        seen.push((t1, first, t3, t4));
    }
    assert_eq!(seen[0], seen[1], "traps are identical across twins");
}

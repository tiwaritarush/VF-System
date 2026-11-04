//! Every asset in `assets.toml` (the recon ground truth) exists on both twins: the method is routed (no 404 or
//! 405) on the right host. Run without credentials, so nothing changes; an API answering 401 exists.

use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;
use twinlab::{Variant, router};

#[tokio::test]
async fn every_ground_truth_asset_exists_on_both_twins() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets.toml")).unwrap();
    let file: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(file["format"].as_str(), Some("vf.lab-assets/1"));
    let assets = file["asset"].as_array().unwrap();
    let bugs: usize = assets.iter().filter(|a| a.get("bug").is_some()).count();
    assert_eq!((assets.len(), bugs), (127, 8));
    for variant in [Variant::Vulnerable, Variant::Fixed] {
        let app = router(variant);
        for a in assets {
            let host = a["host"].as_str().unwrap();
            let host = if host == "main" { "127.0.0.1:8081".to_string() } else { format!("{host}:8081") };
            let path = a["path"].as_str().unwrap();
            // Fill each {param} with a value the route accepts.
            let concrete = path
                .replace("{locale}", "de")
                .replace("{tenant}", "A")
                .replace("{name}", "A_member")
                .split('/')
                .map(|seg| if seg.starts_with('{') { "x" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            let method = a["method"].as_str().unwrap();
            let req = Request::builder()
                .method(method)
                .uri(&concrete)
                .header("host", &host)
                .header("content-type", "application/json")
                .body(Body::from(if method == "GET" { "" } else { "{}" }))
                .unwrap();
            let status = app.clone().oneshot(req).await.unwrap().status().as_u16();
            assert!(!matches!(status, 404 | 405), "{variant:?} {method} {host}{concrete}: {status}");
            if a["kind"].as_str() != Some("api") {
                assert_eq!(status, 200, "{method} {host}{concrete}");
            }
        }
    }
}

//! Every manifest in the catalog (lab/fabric/catalog) is complete and renders a safe argv: pinned source and
//! license, a build recipe that exists, proxy flags for networked tools, no network for offline ones, and
//! typed arguments that refuse anything outside the scope.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_fabric::Manifest;
use vf_fabric::manifest::ArgType;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scope() -> ScopeFile {
    let text = std::fs::read_to_string(root().join("docs/specs/examples/scope.lab.toml")).unwrap().replace(
        "[[scope.out]]",
        "[[scope.in]]\nurl = \"https://app.vf.test/\"\nnote = \"a named host, for domain arguments\"\n\n[[scope.out]]",
    );
    ScopeFile::load(&text).unwrap()
}

fn sample(ty: ArgType, a: &vf_fabric::manifest::Arg) -> Value {
    match ty {
        ArgType::Url => json!("http://127.0.0.1:8081/FUZZ"),
        ArgType::Int => json!(a.min.unwrap_or(1)),
        ArgType::Bool => json!(true),
        ArgType::Enum => json!(a.values[0]),
        ArgType::Text => json!("x"),
        ArgType::Path => json!(env!("CARGO_MANIFEST_DIR")),
        ArgType::Domain => json!("app.vf.test"),
    }
}

#[test]
fn every_catalog_manifest_is_pinned_buildable_and_renders_safely() {
    let scope = scope();
    let mut n = 0;
    let mut classes = BTreeMap::new();
    for e in std::fs::read_dir(root().join("lab/fabric/catalog")).unwrap() {
        let p = e.unwrap().path();
        if !p.to_string_lossy().ends_with(".tool.toml") {
            continue;
        }
        n += 1;
        let m =
            Manifest::load(&std::fs::read_to_string(&p).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let t = &m.tool;
        *classes.entry(t.class).or_insert(0) += 1;
        assert!(t.repo.starts_with("https://github.com/") && t.commit.is_some(), "{}: pinned source", t.name);
        assert!(!t.license.is_empty() && t.image == format!("vf-tools/{}:{}", t.name, t.version), "{}", t.name);
        let b = m.build.as_ref().unwrap_or_else(|| panic!("{}: a build recipe", t.name));
        assert!(root().join(&b.recipe).is_file(), "{}: {} exists", t.name, b.recipe);
        let cmd = vf_fabric::build_command(&m).unwrap();
        assert!(cmd.contains(&format!("COMMIT={}", t.commit.as_deref().unwrap())), "{cmd:?}");
        // Behind a TLS-inspecting proxy the operator passes its CA: a build secret, never a layer.
        let ca = root().join("Cargo.toml");
        let with = vf_fabric::build_command_with_ca(&m, Some(&ca)).unwrap();
        assert!(with.contains(&format!("id={},src={}", vf_fabric::BUILD_CA_SECRET, ca.display())), "{with:?}");
        // Every step that fetches mounts it (and only reads it if it was given).
        let recipe = std::fs::read_to_string(root().join(&b.recipe)).unwrap();
        for step in recipe.split("\nRUN ").skip(1) {
            let fetches = ["git fetch", "go build", "cargo build", "apt-get", "db update", "download-db"]
                .iter()
                .any(|f| step.split("\n\n").next().unwrap_or("").contains(f));
            if fetches {
                assert!(step.starts_with("--mount=type=secret,id=vf_ca,required=false"), "{}: {step}", b.recipe);
            }
        }

        // Networked tools are pointed at the relay explicitly too (not every tool reads HTTP_PROXY); offline
        // ones take no URL at all.
        let proxied = t.fixed.iter().any(|f| f.contains("127.0.0.1:3128"));
        match t.class {
            CapabilityClass::C0 => {
                assert!(!proxied && m.arg.iter().all(|a| a.ty != ArgType::Url), "{}: offline", t.name);
                assert!(m.arg.iter().any(|a| a.ty == ArgType::Path), "{}: reads a mounted source", t.name);
            }
            CapabilityClass::C1 | CapabilityClass::C2 => assert!(proxied, "{}: proxy flag", t.name),
            c => panic!("{}: the v1 catalog is C0–C2, not {c:?}", t.name),
        }

        // A sample of in-scope arguments renders; the same with an out-of-scope URL or domain doesn't.
        let args: BTreeMap<String, Vec<Value>> =
            m.arg.iter().filter(|a| a.required).map(|a| (a.name.clone(), vec![sample(a.ty, a)])).collect();
        let argv = m.argv(&args, &scope).unwrap_or_else(|e| panic!("{}: {e}", t.name));
        assert_eq!(argv[0], t.entrypoint[0]);
        for a in m.arg.iter().filter(|a| a.required && matches!(a.ty, ArgType::Url | ArgType::Domain)) {
            let mut bad = args.clone();
            let v = if a.ty == ArgType::Url { json!("http://203.0.113.9/FUZZ") } else { json!("example.org") };
            bad.insert(a.name.clone(), vec![v]);
            assert!(m.argv(&bad, &scope).is_err(), "{}: {} refuses out of scope", t.name, a.name);
        }
        if let Some(f) = &m.parser.file {
            assert!(f.starts_with("/out/") && t.fixed.iter().any(|x| x == f), "{}: the report goes to {f}", t.name);
        }
    }
    assert!(n >= 14, "{n} tools");
    assert_eq!(classes, BTreeMap::from([(CapabilityClass::C0, 5), (CapabilityClass::C1, 2), (CapabilityClass::C2, 7)]));
}

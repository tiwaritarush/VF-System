//! "Twins differ only by the fix" (ADR 0004), checked on the source.

use std::collections::BTreeSet;
use twinlab::Scenario;

const SOURCES: &[(&str, &str)] = &[
    ("api.rs", include_str!("../src/api.rs")),
    ("store.rs", include_str!("../src/store.rs")),
    ("lib.rs", include_str!("../src/lib.rs")),
    ("main.rs", include_str!("../src/main.rs")),
];
const VARIANT_RS: &str = include_str!("../src/variant.rs");
const GROUND_TRUTH: &str = include_str!("../ground_truth.toml");

fn all_source() -> String {
    SOURCES.iter().map(|(_, s)| *s).collect::<Vec<_>>().join("\n")
}

#[test]
fn every_fix_scenario_has_exactly_one_fix_point_and_traps_have_none() {
    let src = all_source();
    for s in Scenario::ALL {
        let n = src.matches(&format!("fixed(Scenario::{s:?})")).count();
        let want = if s.is_trap() { 0 } else { 1 };
        assert_eq!(n, want, "{s:?} has {n} fix points, expected {want}");
    }
    let total = src.matches(".fixed(").count();
    assert_eq!(total, Scenario::ALL.iter().filter(|s| !s.is_trap()).count(), "a .fixed( call isn't tied to a scenario");
}

#[test]
fn every_fix_point_is_labeled() {
    let src = all_source();
    let lines: Vec<&str> = src.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if let Some(pos) = line.find("fixed(Scenario::") {
            let name = &line[pos + "fixed(Scenario::".len()..];
            let name = &name[..name.find(')').unwrap()];
            let id = Scenario::ALL.iter().find(|s| format!("{s:?}") == name).unwrap().id();
            let window = &lines[i.saturating_sub(3)..i];
            assert!(
                window.iter().any(|l| l.contains(&format!("// FIX({id})"))),
                "fix point for {name} needs a // FIX({id}) comment just above"
            );
        }
    }
}

#[test]
fn the_variant_is_consulted_nowhere_else() {
    for (file, src) in SOURCES {
        for forbidden in
            ["Variant::Fixed", "Variant::Vulnerable", "== Variant", "!= Variant", "match app.variant", "match variant"]
        {
            assert!(!src.contains(forbidden), "{file} uses `{forbidden}`; go through Variant::fixed(Scenario) instead");
        }
    }
    assert_eq!(VARIANT_RS.matches("self == Variant::Fixed").count(), 1);
}

#[test]
fn ground_truth_covers_every_scenario_once() {
    let gt: toml::Value = toml::from_str(GROUND_TRUTH).unwrap();
    assert_eq!(gt["format"].as_str(), Some("vf.lab-ground-truth/1"));
    let ids: Vec<&str> = gt["scenario"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), unique.len(), "duplicate scenario ids");
    let want: BTreeSet<&str> = Scenario::ALL.iter().map(|s| s.id()).collect();
    assert_eq!(unique, want);
    for s in gt["scenario"].as_array().unwrap() {
        let is_trap = s["kind"].as_str() == Some("trap");
        // A trap is intended by design, or a real bug of a type the program excludes (then not intended).
        let excluded = s.get("excluded").is_some();
        assert!(!excluded || is_trap, "{}: only traps are excluded types", s["id"]);
        assert_eq!(
            s["intended"].as_bool(),
            Some(is_trap && !excluded),
            "{}: only by-design traps are intended",
            s["id"]
        );
        let fixed = s["fixed"]["outcome"].as_str().unwrap();
        assert_ne!(fixed, "finding", "{}: a fixed twin must never produce a finding", s["id"]);
    }
}

//! Test-only: an independent port of FIRST's CVSS v4.0 reference calculator
//! (github.com/FIRSTdotorg/cvss-v4-calculator @ c5b0d40, `cvss_score.js`), base metrics only
//! (E:X → A, CR/IR/AR:X → H, no modified metrics). It mirrors the JavaScript step for step, including
//! its floating-point operations and `Math.round`, so it can check the production scorer.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::cvss4_reference_lookup::LOOKUP;

fn lookup() -> &'static HashMap<&'static str, f64> {
    static L: OnceLock<HashMap<&'static str, f64>> = OnceLock::new();
    L.get_or_init(|| LOOKUP.iter().copied().collect())
}

/// `max_composed.js`, transcribed.
fn max_composed(eq: usize, level: u8, eq6: u8) -> &'static [&'static str] {
    match (eq, level, eq6) {
        (1, 0, _) => &["AV:N/PR:N/UI:N/"],
        (1, 1, _) => &["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        (1, 2, _) => &["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
        (2, 0, _) => &["AC:L/AT:N/"],
        (2, 1, _) => &["AC:H/AT:N/", "AC:L/AT:P/"],
        (3, 0, 0) => &["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
        (3, 0, 1) => &["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        (3, 1, 0) => &["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
        (3, 1, 1) => &[
            "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
            "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
            "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
            "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
            "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
        ],
        (3, 2, 1) => &["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
        (4, 0, _) => &["SC:H/SI:S/SA:S/"],
        (4, 1, _) => &["SC:H/SI:H/SA:H/"],
        (4, 2, _) => &["SC:L/SI:L/SA:L/"],
        (5, 0, _) => &["E:A/"],
        (5, 1, _) => &["E:P/"],
        (5, 2, _) => &["E:U/"],
        _ => &[],
    }
}

/// `max_severity.js`, transcribed.
fn max_severity(eq: &str, level: u8, eq6: u8) -> f64 {
    match (eq, level, eq6) {
        ("eq1", 0, _) => 1.0,
        ("eq1", 1, _) => 4.0,
        ("eq1", 2, _) => 5.0,
        ("eq2", 0, _) => 1.0,
        ("eq2", 1, _) => 2.0,
        ("eq3eq6", 0, 0) => 7.0,
        ("eq3eq6", 0, 1) => 6.0,
        ("eq3eq6", 1, 0) => 8.0,
        ("eq3eq6", 1, 1) => 8.0,
        ("eq3eq6", 2, 1) => 10.0,
        ("eq4", 0, _) => 6.0,
        ("eq4", 1, _) => 5.0,
        ("eq4", 2, _) => 4.0,
        _ => f64::NAN,
    }
}

fn level(metric: &str, v: &str) -> f64 {
    match (metric, v) {
        ("AV", "N") | ("PR", "N") | ("UI", "N") | ("AC", "L") | ("AT", "N") => 0.0,
        ("AV", "A") | ("PR", "L") | ("UI", "P") | ("AC", "H") | ("AT", "P") => 0.1,
        ("AV", "L") | ("PR", "H") | ("UI", "A") => 0.2,
        ("AV", "P") => 0.3,
        ("VC" | "VI" | "VA", "H") => 0.0,
        ("VC" | "VI" | "VA", "L") => 0.1,
        ("VC" | "VI" | "VA", "N") => 0.2,
        ("SC", "H") => 0.1,
        ("SC", "L") => 0.2,
        ("SC", "N") => 0.3,
        ("SI" | "SA", "S") => 0.0,
        ("SI" | "SA", "H") => 0.1,
        ("SI" | "SA", "L") => 0.2,
        ("SI" | "SA", "N") => 0.3,
        ("CR" | "IR" | "AR", "H") => 0.0,
        ("CR" | "IR" | "AR", "M") => 0.1,
        ("CR" | "IR" | "AR", "L") => 0.2,
        _ => f64::NAN,
    }
}

fn parse(s: &str) -> HashMap<String, String> {
    s.split('/').filter_map(|p| p.split_once(':')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// How the final value is rounded to one decimal.
#[derive(Clone, Copy)]
pub(crate) enum Rounding {
    /// FIRST's JavaScript: `Math.round(value * 10) / 10` on the binary float.
    JsMathRound,
    /// Round half up on the exact value (the spec's rule): add 1e-6 to absorb binary float error.
    HalfUpExact,
}

pub(crate) fn base_score_tenths(vector: &str) -> u8 {
    base_score_tenths_with(vector, Rounding::JsMathRound)
}

pub(crate) fn base_score_tenths_with(vector: &str, rounding: Rounding) -> u8 {
    let mut sel = parse(vector.trim_start_matches("CVSS:4.0/"));
    // Base-only defaults, as the reference's m(): E:X → A, CR/IR/AR:X → H.
    sel.insert("E".into(), "A".into());
    for k in ["CR", "IR", "AR"] {
        sel.insert(k.into(), "H".into());
    }
    let m = |k: &str| sel.get(k).map(String::as_str).unwrap_or("");
    if ["VC", "VI", "VA", "SC", "SI", "SA"].iter().all(|k| m(k) == "N") {
        return 0;
    }
    // macroVector()
    let eq1 = if m("AV") == "N" && m("PR") == "N" && m("UI") == "N" {
        0
    } else if (m("AV") == "N" || m("PR") == "N" || m("UI") == "N") && m("AV") != "P" {
        1
    } else {
        2
    };
    let eq2 = if m("AC") == "L" && m("AT") == "N" { 0 } else { 1 };
    let eq3 = if m("VC") == "H" && m("VI") == "H" {
        0
    } else if m("VC") == "H" || m("VI") == "H" || m("VA") == "H" {
        1
    } else {
        2
    };
    let eq4 = if m("SC") == "H" || m("SI") == "H" || m("SA") == "H" { 1 } else { 2 };
    let eq5 = 0u8;
    let eq6 = if (m("CR") == "H" && m("VC") == "H")
        || (m("IR") == "H" && m("VI") == "H")
        || (m("AR") == "H" && m("VA") == "H")
    {
        0
    } else {
        1
    };
    let key = |a: u8, b: u8, c: u8, d: u8, e: u8, f: u8| format!("{a}{b}{c}{d}{e}{f}");
    let score_of = |k: &str| lookup().get(k).copied().unwrap_or(f64::NAN);
    let mut value = score_of(&key(eq1, eq2, eq3, eq4, eq5, eq6));

    let s1 = score_of(&key(eq1 + 1, eq2, eq3, eq4, eq5, eq6));
    let s2 = score_of(&key(eq1, eq2 + 1, eq3, eq4, eq5, eq6));
    let s36 = match (eq3, eq6) {
        (1, 1) | (0, 1) => score_of(&key(eq1, eq2, eq3 + 1, eq4, eq5, eq6)),
        (1, 0) => score_of(&key(eq1, eq2, eq3, eq4, eq5, eq6 + 1)),
        (0, 0) => {
            let left = score_of(&key(eq1, eq2, eq3, eq4, eq5, eq6 + 1));
            let right = score_of(&key(eq1, eq2, eq3 + 1, eq4, eq5, eq6));
            // JS: left > right ? left : right (NaN comparisons are false → right)
            if left > right { left } else { right }
        }
        _ => score_of(&key(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)),
    };
    let s4 = score_of(&key(eq1, eq2, eq3, eq4 + 1, eq5, eq6));
    let s5 = score_of(&key(eq1, eq2, eq3, eq4, eq5 + 1, eq6));

    // Compose the highest-severity vectors of this MacroVector, in the reference's loop order.
    let mut max_vectors = Vec::new();
    for a in max_composed(1, eq1, 0) {
        for b in max_composed(2, eq2, 0) {
            for c in max_composed(3, eq3, eq6) {
                for d in max_composed(4, eq4, 0) {
                    for e in max_composed(5, eq5, 0) {
                        max_vectors.push(format!("{a}{b}{c}{d}{e}"));
                    }
                }
            }
        }
    }
    let metrics = ["AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"];
    let mut dist = HashMap::new();
    for mv in &max_vectors {
        let mx = parse(mv);
        dist = metrics
            .iter()
            .map(|k| (*k, level(k, m(k)) - level(k, mx.get(*k).map(String::as_str).unwrap_or(""))))
            .collect::<HashMap<_, _>>();
        // JS: `if any < 0 continue; break` — and if none qualifies, the last one's distances are used.
        if !dist.values().any(|d| *d < 0.0) {
            break;
        }
    }
    let d = |k: &str| dist[k];
    let cur1 = d("AV") + d("PR") + d("UI");
    let cur2 = d("AC") + d("AT");
    let cur36 = d("VC") + d("VI") + d("VA") + d("CR") + d("IR") + d("AR");
    let cur4 = d("SC") + d("SI") + d("SA");
    let step = 0.1;
    let avail = [value - s1, value - s2, value - s36, value - s4, value - s5];
    let maxsev = [
        max_severity("eq1", eq1, 0) * step,
        max_severity("eq2", eq2, 0) * step,
        max_severity("eq3eq6", eq3, eq6) * step,
        max_severity("eq4", eq4, 0) * step,
    ];
    let curs = [cur1, cur2, cur36, cur4];
    let mut n_lower = 0u32;
    let mut norm = [0.0f64; 5];
    for i in 0..4 {
        if !avail[i].is_nan() {
            n_lower += 1;
            norm[i] = avail[i] * (curs[i] / maxsev[i]);
        }
    }
    if !avail[4].is_nan() {
        n_lower += 1;
        norm[4] = avail[4] * 0.0;
    }
    let mean = if n_lower == 0 { 0.0 } else { (norm[0] + norm[1] + norm[2] + norm[3] + norm[4]) / f64::from(n_lower) };
    value -= mean;
    value = value.clamp(0.0, 10.0);
    match rounding {
        // JS Math.round: ties toward +∞; for these non-negative values that's floor(x + 0.5).
        Rounding::JsMathRound => ((value * 10.0) + 0.5).floor() as u8,
        Rounding::HalfUpExact => (((value + 1e-6) * 10.0) + 0.5).floor() as u8,
    }
}

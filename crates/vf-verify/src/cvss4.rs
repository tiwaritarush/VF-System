//! CVSS 4.0 base score and qualitative rating for a vector `severity()` produced.
//!
//! The score comes from the RustSec `cvss` crate. Its result is cross-checked in tests against an
//! independent port of FIRST's reference calculator (`cvss4_reference`), over **every** base vector.

use std::str::FromStr;

/// A CVSS 4.0 base score, kept as an integer number of tenths (7.3 → 73) so it can live in the ledger,
/// which allows no floats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct Score4 {
    pub tenths: u8,
}

impl Score4 {
    pub fn rating(self) -> &'static str {
        match self.tenths {
            0 => "None",
            1..=39 => "Low",
            40..=69 => "Medium",
            70..=89 => "High",
            _ => "Critical",
        }
    }
}

impl std::fmt::Display for Score4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.tenths / 10, self.tenths % 10)
    }
}

/// Score a `CVSS:4.0/...` vector. `None` if the vector doesn't parse.
pub fn score(vector: &str) -> Option<Score4> {
    let v = cvss::v4::Vector::from_str(vector).ok()?;
    let value = v.score().value();
    Some(Score4 { tenths: (value * 10.0).round().clamp(0.0, 100.0) as u8 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_and_ratings() {
        // The twin-lab H1 finding: other-tenant read of a low-sensitivity note.
        let h1 = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N").unwrap();
        assert_eq!(h1.rating(), "Medium");
        let worst = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").unwrap();
        assert_eq!((worst.to_string().as_str(), worst.rating()), ("10.0", "Critical"));
        let none = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N").unwrap();
        assert_eq!((none.tenths, none.rating()), (0, "None"));
        assert!(score("CVSS:4.0/AV:X").is_none());
    }

    /// Every one of the 104,976 base vectors: the crate and an independent port of FIRST's algorithm agree
    /// exactly when both round half up on the exact value. FIRST's JavaScript calculator rounds the binary
    /// float instead, so on 522 exact ties (x.x5) it shows 0.1 less; vf reports the exact rounding.
    #[test]
    fn agrees_with_an_independent_port_of_firsts_calculator_on_every_base_vector() {
        let order: [(&str, &str); 11] = [
            ("AV", "NALP"),
            ("AC", "LH"),
            ("AT", "NP"),
            ("PR", "NLH"),
            ("UI", "NPA"),
            ("VC", "HLN"),
            ("VI", "HLN"),
            ("VA", "HLN"),
            ("SC", "HLN"),
            ("SI", "HLN"),
            ("SA", "HLN"),
        ];
        let mut idx = [0usize; 11];
        let (mut n, mut diffs, mut js_ties) = (0u32, Vec::new(), 0u32);
        loop {
            let parts: Vec<String> =
                order.iter().zip(idx).map(|((m, vals), i)| format!("{m}:{}", &vals[i..i + 1])).collect();
            let vector = format!("CVSS:4.0/{}", parts.join("/"));
            let ours = score(&vector).unwrap();
            let exact =
                crate::cvss4_reference::base_score_tenths_with(&vector, crate::cvss4_reference::Rounding::HalfUpExact);
            if ours.tenths != exact {
                diffs.push(format!("{vector}: crate {ours}, FIRST algorithm {}.{}", exact / 10, exact % 10));
            }
            // FIRST's JavaScript rounds the binary float, so on exact ties (x.x5) it can show 0.1 less.
            let js = crate::cvss4_reference::base_score_tenths(&vector);
            assert!(ours.tenths == js || ours.tenths == js + 1, "{vector}: crate {ours}, FIRST JS {js}");
            if ours.tenths != js {
                js_ties += 1;
            }
            n += 1;
            // advance the odometer
            let mut k = order.len();
            loop {
                if k == 0 {
                    assert_eq!(n, 104_976);
                    // Recorded so a change in either implementation is noticed.
                    assert_eq!(js_ties, 522, "vectors where FIRST's JS shows 0.1 less because of float rounding");
                    assert!(
                        diffs.is_empty(),
                        "{} of {n} vectors differ, e.g.:\n{}",
                        diffs.len(),
                        diffs[..diffs.len().min(10)].join("\n")
                    );
                    return;
                }
                k -= 1;
                idx[k] += 1;
                if idx[k] < order[k].1.len() {
                    break;
                }
                idx[k] = 0;
            }
        }
    }
}

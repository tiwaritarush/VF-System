//! Experiment selection (PLAN §4.2): a contextual Thompson-sampling bandit. The context is a bucket of app
//! features the engine computes deterministically (never model embeddings); each arm keeps a Beta
//! posterior of verified (1) vs not (0) outcomes per bucket. Choices are logged with their propensity, the
//! probability the policy gave the arm, so a new policy can be evaluated off-policy on past episodes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A small deterministic generator (xorshift64*), shared by the Brain's samplers.
#[derive(Debug, Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn uniform(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        ((self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64) / ((1u64 << 53) as f64)
    }
    fn normal(&mut self) -> f64 {
        let (u1, u2) = (self.uniform().max(1e-12), self.uniform());
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
    fn gamma(&mut self, k: f64) -> f64 {
        if k < 1.0 {
            let u = self.uniform().max(1e-12);
            return self.gamma(k + 1.0) * u.powf(1.0 / k);
        }
        let d = k - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let x = self.normal();
            let v = (1.0 + c * x).powi(3);
            if v > 0.0 && self.uniform().max(1e-300).ln() < 0.5 * x * x + d - d * v + d * v.ln() {
                return d * v;
            }
        }
    }
    pub fn beta(&mut self, a: f64, b: f64) -> f64 {
        let (x, y) = (self.gamma(a), self.gamma(b));
        x / (x + y)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Beta {
    pub wins: f64,
    pub losses: f64,
}

impl Beta {
    pub fn mean(&self) -> f64 {
        (self.wins + 1.0) / (self.wins + self.losses + 2.0)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Bandit {
    /// context bucket → arm → posterior.
    pub arms: BTreeMap<String, BTreeMap<String, Beta>>,
    /// Older evidence counts less: every update multiplies a bucket's counts by this (drift, PLAN §4.7).
    pub decay: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Choice {
    pub arm: String,
    /// P(this arm | context) under the policy, estimated from repeated draws.
    pub propensity: f64,
}

impl Bandit {
    pub fn new() -> Self {
        Self { arms: BTreeMap::new(), decay: 0.995 }
    }

    fn post(&self, ctx: &str, arm: &str) -> Beta {
        self.arms.get(ctx).and_then(|a| a.get(arm)).copied().unwrap_or_default()
    }

    /// One Thompson draw: the arm with the highest sampled success rate.
    fn draw(&self, ctx: &str, arms: &[String], rng: &mut Rng) -> usize {
        let mut best = (0, f64::MIN);
        for (i, a) in arms.iter().enumerate() {
            let b = self.post(ctx, a);
            let s = rng.beta(b.wins + 1.0, b.losses + 1.0);
            if s > best.1 {
                best = (i, s);
            }
        }
        best.0
    }

    /// Choose an arm for `ctx`, with its propensity (from 200 extra draws on the same posterior).
    pub fn choose(&self, ctx: &str, arms: &[String], seed: u64) -> Option<Choice> {
        if arms.is_empty() {
            return None;
        }
        let mut rng = Rng::new(seed);
        let i = self.draw(ctx, arms, &mut rng);
        let n = 200;
        let hits = (0..n).filter(|_| self.draw(ctx, arms, &mut rng) == i).count();
        Some(Choice { arm: arms[i].clone(), propensity: ((hits as f64 + 0.5) / (n as f64 + 1.0)).clamp(0.001, 1.0) })
    }

    /// P(arm | ctx) under this policy, for off-policy evaluation.
    pub fn propensity(&self, ctx: &str, arms: &[String], arm: &str, seed: u64) -> f64 {
        let mut rng = Rng::new(seed);
        let Some(target) = arms.iter().position(|a| a == arm) else { return 0.0 };
        let n = 400;
        let hits = (0..n).filter(|_| self.draw(ctx, arms, &mut rng) == target).count();
        ((hits as f64 + 0.5) / (n as f64 + 1.0)).clamp(0.001, 1.0)
    }

    /// Fold in a verified (true) or not (false) outcome. Only the verifier's outcomes ever come here.
    pub fn update(&mut self, ctx: &str, arm: &str, verified: bool) {
        let d = self.decay;
        let bucket = self.arms.entry(ctx.to_string()).or_default();
        for b in bucket.values_mut() {
            b.wins *= d;
            b.losses *= d;
        }
        let b = bucket.entry(arm.to_string()).or_default();
        if verified {
            b.wins += 1.0;
        } else {
            b.losses += 1.0;
        }
    }
}

/// The deterministic context bucket for an app: framework, auth style, how many doors and roles, id style,
/// API style. Computed by the engine from the Asset Graph and the scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFeatures {
    pub framework: String,
    pub auth: String,
    pub doors: usize,
    pub roles: usize,
    pub id_style: String,
    pub api_style: String,
}

impl AppFeatures {
    pub fn bucket(&self) -> String {
        let size = |n: usize| match n {
            0..=1 => "1",
            2..=4 => "few",
            _ => "many",
        };
        format!(
            "{}|{}|doors:{}|roles:{}|{}|{}",
            self.framework,
            self.auth,
            size(self.doors),
            size(self.roles),
            self.id_style,
            self.api_style
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bandit_learns_which_arm_verifies_and_logs_propensities() {
        let arms: Vec<String> = ["strictest_door", "id_swap", "header_fuzz"].map(String::from).into();
        let mut b = Bandit::new();
        let c0 = b.choose("saas", &arms, 1).unwrap();
        assert!(c0.propensity > 0.2 && c0.propensity < 0.5, "uniform at first: {c0:?}");
        for i in 0..40 {
            b.update("saas", "strictest_door", i % 4 != 0);
            b.update("saas", "header_fuzz", false);
            b.update("saas", "id_swap", i % 5 == 0);
        }
        let picks = (0..100).filter(|s| b.choose("saas", &arms, *s).unwrap().arm == "strictest_door").count();
        assert!(picks > 85, "{picks}");
        assert!(b.propensity("saas", &arms, "header_fuzz", 3) < 0.05);
        // Another app type starts fresh.
        assert!(b.propensity("blog", &arms, "header_fuzz", 3) > 0.2);
    }
}

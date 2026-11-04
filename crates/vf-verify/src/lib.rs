//! The proof layer's decision logic. Spec: `docs/specs/evidence-and-gates.md`.
//!
//! - [`gates::run`] is the **only** way to obtain a [`Finding`]. `Finding` has private fields, no public
//!   constructor and no `Deserialize`, so a finding can't be built anywhere else.
//! - [`severity::severity`] is a pure function of the EvidenceSet and the signed scope's role order.
//! - [`limits`] implements the one rule for sub-tests that didn't run (ADR 0002).

pub mod cvss4;
#[cfg(test)]
mod cvss4_reference;
#[cfg(test)]
mod cvss4_reference_lookup;
pub mod gates;
pub mod limits;
pub mod severity;

pub use gates::{Finding, GateContext, Outcome, preflight, run};
pub use severity::{Caveat, Rating, severity};

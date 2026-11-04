//! vf file formats and their validation.
//!
//! Each module implements one Phase 0 spec under `docs/specs/`:
//!
//! - [`scope`]: the signed scope file (`vf.scope/1`)
//! - [`dsl`]: the declarative test DSL (`vf.test/1`)
//! - [`evidence`]: the EvidenceSet that the gates and severity read (`vf.evidence/1`)
//! - [`pcf`]: the Proof-Carrying Finding manifest (`vf.pcf/1`)
//!
//! Parsing rejects unknown fields. Validation reports every problem at once, each with a field path.

pub mod dsl;
pub mod evidence;
pub mod jsonpath;
pub mod pcf;
pub mod scope;
pub mod validate;

pub use validate::{Issue, Issues};

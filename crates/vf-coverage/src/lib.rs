//! Coverage and scheduling (PLAN §0c): the Scope Coverage Ledger, one-boundary plays with R2, R1 launch
//! readiness, Tier 1 basic checks, the Lead Investigation loop, and the campaign loop that ties them to recon,
//! ranking and the Supervisor.

pub mod basic;
pub mod campaign;
pub mod investigate;
pub mod ledger;
pub mod play;
pub mod readiness;
pub mod techniques;

pub use ledger::{CoverageLedger, Entry, Tier};
pub use play::{Boundary, Play, PlayState};

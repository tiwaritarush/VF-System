//! Twin lab: one app, two variants, one fix point per scenario. See `lab/README.md` and ADR 0004.

pub mod api;
pub mod site;
pub mod store;
pub mod variant;

pub use api::{Options, router, router_with};
pub use variant::{Scenario, Variant};

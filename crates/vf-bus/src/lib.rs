//! `vf-bus`: the Traffic Bus. **Phase 1 core: HTTP(S) only.** (PLAN §0c)
//!
//! - [`history`]: every in-scope exchange, indexed by principal, door, resource, template and parameter.
//!   Credentials never enter it; the attributed principal is stored instead.
//! - [`har`]: import a HAR from a browser or another proxy, attributing each request to a principal by
//!   matching its credential against the vault.
//! - [`replay`]: `replay(as=B)`, `strip_auth`, `mutate`, all through the kernel. Comparisons are leads,
//!   never findings.
//!
//! - [`proxy`]: the recording proxy for a browser you drive by hand, HTTP and HTTPS.
//! - [`tls`]: the local interception CA (HTTPS for in-scope origins only).
//!
//! Browser capture (Phase 3) and tool egress (Phase 3b) join later.

pub mod har;
pub mod history;
pub mod proxy;
pub mod replay;
pub mod template;
pub mod tls;

//! `vf-http`: the only HTTP client vf engines use. **Phase 1.**
//!
//! It will accept nothing but a `vf_policy::ArmedRequest`, so a request that the kernel didn't authorize
//! can't be expressed. Responsibilities when built:
//!
//! - inject the principal's credentials from the vault (the test and the model never see them);
//! - re-check scope after DNS resolution (`vf_policy::check_resolved_ip`) and on every redirect hop;
//! - enforce the kernel's rate limit and halt on error spikes;
//! - write request and response entries to the ledger (`vf-ledger`), with response bodies redacted.
//!
//! Deliberately empty in Phase 0: the contract it implements is in `docs/specs/`.

//! `vf-bus`: the Traffic Bus. **Phase 1 core: HTTP(S) only.**
//!
//! A MITM proxy (`hudsucker` + `rcgen`) that all traffic passes through, with HTTP history indexed by
//! principal, door, resource and parameter, and the engine primitives `replay`, `mutate`, `swap_object`,
//! `strip_auth` and `change_door`. Phase 1 carries vf's own requests, HAR import and a manually pointed
//! browser. Browser capture (Phase 3) and tool egress (Phase 3b) join later. See `docs/PLAN.md` §0c.
//!
//! Deliberately empty in Phase 0.

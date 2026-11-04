# ADR 0003: The test DSL is declarative data, not a scripting language

- Status: accepted
- Date: 2026-11-04

## Context

Tests are written by people, drafted by models, generalized into Technique Library templates and re-run by triagers from a PCF. The options were an embedded scripting language (Rhai, Lua, a Rust macro DSL) or a declarative data format with a schema.

## Decision

The DSL is data: TOML for people, JSON for models, one schema, parsed into the same Rust types. No loops, conditionals or expressions. Placeholders are the only substitution. Steps carry **roles** (`baseline`, `crossing`, `negative_control`, …) so the gate pipeline can read evidence straight from the test structure.

## Consequences

- A model can't write anything the static checks can't see in full, and it can't build a command, a host or a credential.
- Generalizing a test into a template is mechanical: replace bound values with typed parameters.
- Some tests will be awkward without loops (e.g. "try IDs 1–100"). Those become engine primitives (`replay.attempts`, Access Lattice sweeps), not DSL features.
- Changing the DSL is a schema change with a version bump, never a quiet extension.

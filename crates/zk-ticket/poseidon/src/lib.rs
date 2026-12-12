//! Poseidon-over-BLS12-381 — the single, shared implementation of the
//! permutation `crates/zk-ticket/circuits/poseidon_bls12381.circom` defines,
//! used by both the browser/WASM zk-ticket package
//! (`crates/zk-ticket/wasm`) and native test code that needs
//! to generate a real witness for that circuit (e.g. the
//! `zk_ticket_sign_scenario` Docker e2e test). Factored out into its own
//! crate specifically so there is exactly one of these — see
//! `poseidon`'s own module doc comment for why a second, drifting copy is
//! exactly the failure mode this exists to avoid.
//!
//! Deliberately dependency-light (`jubjub`/`ff` only, no RNG, no `authn`,
//! no Arkworks) so it imposes no constraint on who can depend on it —
//! including a standalone, `wasm32`-targeted crate with its own
//! independent `[workspace]`, which is exactly how `zk-ticket-wasm`
//! depends on this one.

mod poseidon;
mod poseidon_constants;

pub use poseidon::{poseidon_t3, poseidon_t4, scalar_from_be_bytes_mod_order, DOMAIN};

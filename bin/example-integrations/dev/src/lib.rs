//! Library half of `orbis-dev-cluster`: exposes `native_admin` so other
//! example-integrations apps can reuse its chain-admin operations (grant,
//! revoke, register a key derivation, ...) against the same native/Vera
//! cluster, instead of duplicating that logic. See `README.md`'s own doc
//! comment for what the admin keys are and why reproducing them is safe.

pub mod native_admin;

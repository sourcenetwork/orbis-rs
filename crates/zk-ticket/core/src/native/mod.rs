//! Everything in this crate that needs a real async runtime or a
//! tonic-based wire type -- a browser build (`orbis-zk-ticket-wasm`)
//! must never pull any of it in. Gated behind the crate's own `native`
//! feature at the single `mod native;` declaration in `lib.rs`, so every
//! file under this module compiles unconditionally once that one line
//! admits it -- no `#[cfg(feature = "native")]` scattered through the
//! files themselves.
//!
//! - [`spend_cache`]: node-local ticket double-spend tracking (`tokio`).
//! - [`ticket_auth_resolution`]: resolving/re-verifying a registered
//!   `ZkTicketAuth` chain record (`bulletin`).
//! - [`sign_wire`]/[`pre_wire`]: Sign's and PRE's own proto wire
//!   conversions (`proto`).

pub mod pre_wire;
pub mod sign_wire;
pub mod spend_cache;
pub mod ticket_auth_resolution;

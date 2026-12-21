//! Docker Compose orchestration for integration tests: a Vera chain plus
//! orbis-node containers, brought up/down around a test. Compiled only when
//! this crate is pulled in as a `[dev-dependencies]` entry; it is never part
//! of any production build.
//!
//! Prerequisites on `PATH`: `docker` (with the Compose plugin) and `curl` — the
//! health probes shell out to both, and a missing binary surfaces indirectly as
//! a "failed to become healthy" panic rather than a clear error.
//!
//! - [`compose`] — Docker Compose subprocess helpers shared by the two below.
//! - [`vera_go_container`] — [`VeraGoTestContainer`], a standalone Vera chain (Cosmos only).
//! - [`network`] — [`CosmosNetwork`]/[`VeraNetworkAdapter`], each backend's
//!   own chain-plus-orbis-node-instances lifecycle type. Each backend's
//!   `TestEnvironment` implementation constructs its own directly — no
//!   shared runtime-dispatch wrapper; backend selection happens once, at
//!   compile time, via which concrete environment a test registers.
//! - `container` / `vera_network` — native containers with explicit stop, crash
//!   and restart control, enabled with the `native` feature.
//! - [`fixture`] — backend-neutral [`fixture::ScenarioFixture`]/
//!   [`fixture::TestEnvironment`] vocabulary.
//! - [`environment`] (`cosmos` feature) — [`CosmosTestEnvironment`], the
//!   compile-time-selected `fixture::TestEnvironment` for Cosmos. Native's
//!   counterpart lives outside this crate; see that module's doc comment.
//! - [`node_readiness`] — shared `InfoService`-polling helper both
//!   `TestEnvironment` implementations use.

mod compose;
#[cfg(feature = "cosmos")]
mod environment;
pub mod fixture;
mod network;
pub mod node_readiness;

pub use admin::BackendAdmin;
#[cfg(any(feature = "cosmos", feature = "vera"))]
pub use compose::{build_cli_tool_sidecar_image, run_sidecar_container};
#[cfg(feature = "cosmos")]
pub use environment::CosmosTestEnvironment;
#[cfg(feature = "cosmos")]
pub use network::CosmosNetwork;
pub use network::NodeInfo;
#[cfg(all(unix, feature = "vera"))]
pub use network::VeraNetworkAdapter;

#[cfg(feature = "cosmos")]
mod vera_go_container;
#[cfg(feature = "cosmos")]
pub use vera_go_container::VeraGoTestContainer;

pub mod admin;

#[cfg(unix)]
mod container;
#[cfg(unix)]
pub use container::{bind_mount_user, ContainerError, ContainerExit, ContainerNode, VeraImage};

#[cfg(all(unix, feature = "vera"))]
mod vera_network;
#[cfg(all(unix, feature = "vera"))]
pub use vera_network::{VeraTestNetwork, VeraTestNode};
// Free-function Compose primitives for callers outside this crate that hold
// a long-lived handle to one named service (e.g.
// `bin/orbis-node/src/tests/e2e/vera_lifecycle.rs`'s `Node`) — see
// `vera_network::compose_build`'s doc comment.
#[cfg(all(unix, feature = "vera"))]
pub use vera_network::{
    compose_build, compose_discover_endpoint, compose_exit_code, compose_kill, compose_save_logs,
    compose_start, compose_stop, compose_up,
};

#[cfg(all(unix, feature = "vera"))]
mod trust_network;
#[cfg(all(unix, feature = "vera"))]
pub use trust_network::TrustGateway;

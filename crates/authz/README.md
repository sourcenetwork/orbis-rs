# Authz crate

Async **authorization** behind a small trait: given opaque **`permission`** bytes and a **`subject`** (caller identity string), decide whether access is allowed.

The crate default is the Cosmos backend, **`VeraGoAuth`**, exported as **`AuthzImpl`**. The **`vera`** feature is the native Commonware backend, **`VeraAuth`**. **`orbis-node` selects that native backend by default** (`authz-vera` / `select-vera`); it does not use the library crate's `vera-go` default. **`test-helpers`** compiles **`DummyAuthZ`** and **`DenyingAuthZ`** for tests. Those types are not `AuthzImpl`.

## `Authz` trait

Defined in [`src/trait.rs`](src/trait.rs):

```rust
#[async_trait]
pub trait Authz: Send + Sync {
    async fn check(&self, permission: Vec<u8>, subject: &str) -> Result<bool>;
    async fn capture_evidence(&self, permission: Vec<u8>, subject: &str) -> Result<Vec<u8>>;
    async fn verify_evidence(
        &self,
        evidence: &[u8],
        permission: Vec<u8>,
        subject: &str,
    ) -> Result<VerifiedEvidence>;
}
```

`check` is the live request path. Callers serialize their intent into **`permission`**. Both Vera backends decode that as JSON [`AccessCheckRequest`](src/request.rs).

Evidence is not the same shape on both backends. Native `capture_evidence` stores the certified permission response, and `verify_evidence` checks that bundle offline. `VeraGoAuth::capture_evidence` stores only the decimal block height. `verify_evidence` then reads that block's time and runs the ACP check against historical state at that height. If the chain no longer has the block or that historical state, verification returns `ChainError`. Operators using the Cosmos backend must retain access to this history for as long as captured evidence may be checked. It is not an offline proof.

## Native authorization (`feature = "vera"`)

The `vera` feature exposes [`vera::VeraAuth`](src/vera/mod.rs). Connect it with a `vera_client::VeraClient`, an independently provisioned consensus key and deployment root, and an explicit maximum evidence age. Connection verifies the deployment root before serving. Current checks verify permission proofs locally, enforce the age limit (with at most 15 seconds of future clock drift), and reject revision regression.

`capture_evidence` returns the certified permission response. `verify_evidence` checks that bundle offline. It does not substitute a fresh live query.

Requests reject unknown and duplicate fields. Timestamp and validity window must be set together. On the native backend, a timestamp outside the window makes `check` return `false`, while `capture_evidence` returns `RequestOutsideWindow`. Callers must handle that capture error. Tier stays metadata and does not select a different policy evaluator. `orbis-node` selects this implementation at compile time (the `authz-vera` build feature, which turns on `select-vera`). The node's `--services-config` `authz` section supplies the endpoint, deployment root, and consensus key.

Native failures are defined in [`vera::error`](src/vera/error.rs). The shared `AuthZError` wraps that concrete error only when `vera` is enabled.

The focused service fixture requires a built native node:

```bash
VERAD_BINARY=/path/to/verad cargo test -p authz --features vera --test vera_service -- --ignored
```

## Feature flags

| Feature | Default | Purpose |
|---------|---------|---------|
| `vera-go` | **yes** | [`VeraGoAuth`](src/vera_go/mod.rs). Re-exports **`AuthzImpl`** = `VeraGoAuth`. |
| `vera` | no | [`VeraAuth`](src/vera/mod.rs), certified native checks. Does not set `AuthzImpl`. |
| `test-helpers` | no | [`DummyAuthZ`](src/dummy/mod.rs) (always allows) and `DenyingAuthZ` (always denies). Not for production. |
| `startup` | no | `AuthzFactory` / `PreparedAuthz` traits. |
| `select-vera` / `select-vera-go` | no | Which **`AuthzFactoryImpl`** the node constructs. Mutually exclusive. Each implies `startup`. |

`vera` and `vera-go` can be compiled together. Only `select-vera` and `select-vera-go` are mutually exclusive, and only the binary that constructs a factory (`orbis-node`) turns one of them on.

`cli-tool`'s `vera` feature enables `bulletin/vera` and `common/vera`. It does not enable `authz/vera`, so that build has `authz::vera` unavailable. Enable `authz`'s `vera` feature in the same build to compile it next to those two:

```bash
# Library default: Cosmos VeraGoAuth
cargo build -p authz

# Native VeraAuth, without the Cosmos backend
cargo build -p authz --no-default-features --features vera

# cli-tool/vera plus authz/vera (bulletin/vera and common/vera come from cli-tool)
cargo build -p cli-tool -p authz --features vera
```

## Vera implementation (`feature = "vera-go"`)

**`VeraGoAuth`** holds a [`VeraGoClient`](../common) (from the workspace `common` crate) and implements **`check`** by:

1. Deserializing **`permission`** as JSON **`AccessCheckRequest`** (`policy_id`, `resource`, `object_id`, `permission`, optional `tier`, `timestamp`, optional **`ValidWindow`**).
2. Optionally enforcing a **validity window**: if both **`valid_window`** and **`timestamp`** are set, the timestamp must lie in `[start, end]`; if only one of them is set, **`check`** returns **`InvalidRequest`**.
3. Building an **`AccessRequest`** for the chain (actor = **`subject`**, object = resource + id, operation permission) and calling **`acp_verify_access`** for the given **`policy_id`**.

Helper **`get_policy`** loads a policy record by id (for inspection or tooling).

Construction: **`VeraGoAuth::new(ChainConfigBuilder)`** — async, connects the client.

**Name string** (for logging / diagnostics): **`"authz/vera-go"`**.

Integration tests in [`src/vera_go/tests.rs`](src/vera_go/tests.rs) use Docker (the Cosmos Vera test container from **`test-support`**); they are serial to avoid port conflicts.

## Dummy implementation (`feature = "test-helpers"`)

**`DummyAuthZ`** implements **`check`** as **`Ok(true)`** regardless of input. **`DenyingAuthZ`** always returns **`false`**, for tests that need the reject path. Neither replaces **`AuthzImpl`**. Use only in unit tests. See [`src/dummy/README.md`](src/dummy/README.md).

## Errors

[`AuthZError`](src/error.rs): **`Authentication`**, **`InvalidRequest`**, **`ChainError`**, **`NotFound`**.

## Dependencies

- **`async-trait`**, **`serde`** / **`serde_json`**
- **`thiserror`**
- **`common`** (workspace) — chain config, **`VeraGoClient`**, ACP types

## Tests

```bash
# Unit tests that do not need Docker
cargo test -p authz

# Default feature includes vera; Docker-backed tests run with `cargo test` if present
```

Cosmos integration tests require Docker. The container helper is **`VeraGoTestContainer`** in **`test-support`**.

## Re-exports

With **`vera-go`** enabled, the crate root re-exports:

```rust
pub use vera_go::VeraGoAuth as AuthzImpl;
```

`AuthzFactoryImpl` is separate and only exists when `select-vera` or `select-vera-go` is on. The node build uses that factory. Code that constructs a backend directly can use `AuthzImpl` (Cosmos) or `vera::VeraAuth` (native).

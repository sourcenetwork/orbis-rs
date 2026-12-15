# Proto crate

[gRPC](https://grpc.io/) API definitions for Orbis nodes, compiled to Rust with **[tonic](https://github.com/hyperium/tonic)** + **[prost](https://github.com/tokio-rs/prost)**. This crate only holds **`.proto` sources** and **`include_proto!`** modules; servers and clients live in **`bin/orbis-node`** and other workspace crates.

## Generated modules

[`build.rs`](build.rs) runs **`tonic_prost_build::compile_protos`** on each file under [`proto/`](proto/). [`src/lib.rs`](src/lib.rs) exposes one Rust module per package:

| Rust module | Proto package | Service(s) |
|-------------|---------------|------------|
| `v0::dkg` | `orbis.v0.dkg` | `DkgService` |
| `v0::pre` | `orbis.v0.pre` | `PreService` |
| `v0::sign` | `orbis.v0.sign` | `SignService` |
| `v0::store_secret` | `orbis.v0.store_secret` | `StoreSecretService` |
| `v0::governance` | `orbis.v0.governance` | `GovernanceService` |
| `info_service` | `orbis.v0.info_service` | `InfoService` |
| `unsafe_testing` | `orbis.unsafe_testing` | `UnsafeTestingService` (crate feature `unsafe-testing` only) |

Use paths like `proto::v0::dkg::dkg_service_client::DkgServiceClient` and `proto::v0::pre::pre_service_client::PreServiceClient`. The gRPC method path for starting DKG is `/orbis.v0.dkg.DkgService/StartDkg`. Info stays at `proto::info_service` even though its proto package is versioned.

## RPC overview

- **`DkgService::StartDkg`** — Start a ceremony against a pre-created ring.
- **`DkgService::GetDkgSessionStatus`** — Read the status of a DKG session.
- **`PreService::StartPre`** — Re-encrypt a stored document for a reader public key.
- **`SignService::StartSign`** — Threshold-sign a message bound to a bulletin derivation.
- **`StoreSecretService::StoreSecret`** — Store an encrypted document and its encryption proof.
- **`GovernanceService::StartRingUpdate`** — Start a ring update.
- **`InfoService::GetNodeInfo`** — Public address, peer id, and related node metadata.
- **`InfoService::GetRingState`** — Current public polynomial and last PSS timestamp for a ring.
- **`InfoService::GetPetRingState`** — PET checking-key state for a ring.
- **`InfoService::GetDashboard`** — Operator dashboard snapshot.

`UnsafeTestingService` is compiled only with the `unsafe-testing` feature. It is a diagnostic surface for test images, not a production API. Field-level documentation is in the **`.proto`** files.


## Build

Code generation runs in **`build.rs`** whenever you `cargo build` / `cargo test` this package. Editing a `.proto` requires a rebuild to refresh generated Rust types.

## Go Generation

The repository also uses [Buf](https://buf.build/) to generate Go stubs of the API  [`../../gen/go`](../../gen/go).

From the repository root:

```bash
go tool buf generate
```

## Dependencies

- **Runtime:** `tonic`, `tonic-prost`, `prost`
- **Build:** `tonic-build`, `tonic-prost-build`

## Versioning

Keep `.proto` changes backward compatible where possible (add fields, optional fields). Breaking changes to RPCs must be coordinated with all clients and servers in the workspace.

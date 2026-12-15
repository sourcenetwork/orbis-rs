# Orbis

A Rust implementation of threshold cryptography with Distributed Key Generation (DKG), Proxy Re-Encryption (PRE), and Threshold signing protocols.

## Rust toolchain

This workspace tracks the latest stable Rust release rather than declaring a
minimum supported Rust version. Install updates before working on the project:

```bash
rustup update stable
```

The repository's `rust-toolchain.toml` selects the stable channel and installs
the `rustfmt` and `clippy` components. CI and Docker also build against the
latest stable toolchain.

## Overview

Orbis enables secure, distributed encryption where:
- A **ring** of nodes collaboratively generates a shared public key via DKG
- Data encrypted to the ring can only be decrypted by a threshold of ring nodes working together
- **Proxy Re-Encryption** allows the ring to transform ciphertext for a designated reader without exposing the plaintext

### Participants

- **Alice** - Encrypts data using the ring's aggregate public key
- **Bob** - Requests re-encryption and decrypts using his private key
- **Ring Nodes** - Threshold nodes that perform DKG and PRE operations
- **Eve** - Administrator who configures the ring (threshold, node count, cryptographic parameters)

## Architecture

```
orbis-rs/
├── crates/
│   ├── authn/            # JWT + did:key verification
│   ├── authz/            # Policy checks (native Vera and Cosmos ACP)
│   ├── bulletin/         # Bulletin board (native Vera and Cosmos)
│   ├── common/           # Shared wire types, Cosmos client, native Vera client
│   ├── crypto/           # DKG, PSS, PRE, PET, threshold signing
│   ├── integrations/     # WebAuthn and DKIM evidence libraries
│   ├── jubjub-wasm/      # Jubjub FROST verify, compiled to WASM
│   ├── local-storage/    # Encrypted key-value storage
│   ├── network/          # QUIC / iroh P2P abstraction
│   ├── pre-share/        # Defra-backed PRE share envelopes
│   ├── proto/            # gRPC service definitions
│   ├── reporting/        # Canonical fault-report encodings
│   └── test-support/     # Docker Compose integration-test harness
└── bin/
    ├── cli-tool/         # CLI client and vera-admin
    ├── example-integrations/  # Reference apps (passkey, email, Defra JWT, …)
    ├── orbis-bench/      # Ceremony benchmarks
    ├── orbis-node/       # Ring node (gRPC + MPC) — see bin/orbis-node/README.md
    └── orbis-sdk/        # Client SDK for Sign, PRE, and StoreSecret
```

Crate-level documentation: each of the directories above has or can have a **`README.md`** (e.g. [`crates/crypto/README.md`](crates/crypto/README.md), [`bin/orbis-node/README.md`](bin/orbis-node/README.md)).

## Bird's eye view

Two diagrams: **runtime** (what talks to what in deployment) and **codebase** (how the workspace fits together). They render on GitHub; in other viewers you may need a Mermaid-capable preview.

### Runtime (deployment)

```mermaid
flowchart TB
  subgraph clients[Clients and operators]
    CLI[CLI / apps / automation]
  end

  subgraph ring[Threshold ring]
    n1["orbis-node"]
    n2["orbis-node"]
    n3["orbis-node"]
    n1 <--> n2
    n2 <--> n3
    n1 <--> n3
  end

  subgraph chain[Vera chain]
    bb[(Bulletin board)]
    acp[(Policies / ACP)]
  end

  CLI -->|"gRPC: DKG, PRE, Sign, store, governance, info"| n1
  n1 --> bb
  n2 --> bb
  n3 --> bb
  n1 --> acp
  n2 --> acp
  n3 --> acp
```

- **gRPC** — control plane: start ceremonies, submit ciphertext, fetch node info.  
- **QUIC (iroh)** — data plane between ring nodes: direct streams for DKG control and shares, PRE, signing, PET, and reporting health, plus Iroh Gossip for public DKG contributions.
- **Chain** — shared bulletin records (rings, stored secrets metadata) and access-control policy evaluation.

### Codebase (repository)

```mermaid
flowchart TB
  subgraph bin[Binaries]
    on[orbis-node]
    ct[cli-tool]
    sdk[orbis-sdk]
  end

  subgraph crates[Libraries]
    proto[proto]
    crypto[crypto]
    net[network]
    ls[local-storage]
    authn[authn]
    authz[authz]
    bull[bulletin]
    com[common]
    rep[reporting]
    ps[pre-share]
  end

  on --> proto
  on --> crypto
  on --> net
  on --> ls
  on --> authn
  on --> authz
  on --> bull
  on --> rep
  on --> ps
  authz --> com
  bull --> com
  ct --> proto
  sdk --> proto
```

**`common`** holds shared wire types plus the Cosmos client and the native Vera client used by **`authz`** and **`bulletin`**. **`crypto`** is swappable (BLS12-381 vs Jubjub) via Cargo features; both curves implement DKG, PSS, PRE, PET, and threshold signing. **`network`** provides QUIC and authenticated Gossip. **`local-storage`** holds encrypted key material on disk. **`reporting`** is the canonical fault-report encoding. **`pre-share`** is the Defra delivery envelope for PRE shares. Docker stacks live in **`test-support`**.

## Crates

### [`crypto`](crates/crypto/)

Cryptographic abstractions for DKG and PRE protocols with a BLS12-381 implementation.

**Traits:**
| Trait | Description |
|-------|-------------|
| [`Dkg`](crates/crypto/src/trait.rs) | 4-phase Distributed Key Generation protocol |
| [`ThresholdDealer`](crates/crypto/src/trait.rs) | Proxy Re-Encryption with threshold verification |
| [`PolynomialCommitment`](crates/crypto/src/trait.rs) | Polynomial commitment with share verification |
| [`PubPoly`](crates/crypto/src/trait.rs) | Public polynomial evaluation |
| [`CryptoSerialize`](crates/crypto/src/trait.rs) | Generic crypto type serialization |
| [`CryptoDeserialize`](crates/crypto/src/trait.rs) | Generic crypto type deserialization |

### [`network`](crates/network/)

Trait-based P2P networking using QUIC (via Iroh).

**Traits:**
| Trait | Description |
|-------|-------------|
| [`Network`](crates/network/src/trait.rs) | Main interface for peer connections |
| [`Connection`](crates/network/src/trait.rs) | Bidirectional peer communication |
| [`ProtocolHandler`](crates/network/src/trait.rs) | Handle incoming protocol connections |
| [`Router`](crates/network/src/trait.rs) | Manage multiple protocol handlers |
| [`RouterBuilder`](crates/network/src/trait.rs) | Builder pattern for router configuration |

### [`local-storage`](crates/local-storage/)

Encrypted local key-value storage for persisting node secrets.

**Traits:**
| Trait | Description |
|-------|-------------|
| [`LocalStorage`](crates/local-storage/src/trait.rs) | Key-value storage with optional AES-256-GCM encryption |

### [`common`](crates/common/)

Shared Orbis wire types and node-message signatures. The default **`cosmos`** feature adds the Cosmos / CometBFT client (**`VeraGoClient`**, **`ChainConfig`**, **`TxSigner`**). The **`vera`** feature adds native Vera deployment trust and **`VeraClient`**. Docker test stacks live in [`crates/test-support`](crates/test-support/src/lib.rs), not here. See [`crates/common/README.md`](crates/common/README.md).

### [`proto`](crates/proto/)

gRPC `.proto` files and tonic-generated Rust types for node APIs.  See [`crates/proto/README.md`](crates/proto/README.md).

Go type generation uses buf and protoc. Generation tooling is pinned using go tools in [`go.mod`](go.mod)
Generate go protos with `go tool buf generate`.
Output goes to [`gen/go`](gen/go).

### [`orbis-node`](bin/orbis-node/)

Main ring node binary: gRPC services, iroh MPC router, coordinators, PSS scheduler. See [`bin/orbis-node/README.md`](bin/orbis-node/README.md).

## Swappable Implementations

Orbis uses a trait-based architecture where core functionality is defined by traits, with multiple interchangeable implementations selectable via Cargo feature flags. This allows you to choose the right backend for your deployment environment.

### Feature Flag Pattern

Each crate with multiple implementations:
1. Defines a trait for the core functionality
2. Provides multiple implementations behind feature flags
3. Exports the selected implementation as a type alias (e.g., `LocalStorageImpl`)
4. Enforces mutual exclusivity at compile time

```bash
# Use default implementation
cargo build

# Use alternative implementation
cargo build --no-default-features --features=<alternative>
```

### Available implementations

Library crates and `orbis-node` do not share one feature set. **`orbis-node` defaults to the native Vera backend** (`authz-vera` and `bulletin-vera`), BLS12-381, redb, and iroh. The **`authz` and `bulletin` library defaults are the Cosmos backends** (`vera-go`). A root `cargo build` unifies features across the workspace, so `authz` is compiled with both `vera-go` (its default) and `vera` (selected by `orbis-node`). That build does not check an isolated backend: `select-vera` and `select-vera-go` are still mutually exclusive, and only an isolated `cargo build -p authz` shows the library default alone.

| Package | Feature | Implementation | Default |
|---------|---------|----------------|---------|
| `local-storage` | `redb` | `RedbStorage` | yes |
| `local-storage` | `memory` | `MemoryStorage` (tests / ephemeral) | no |
| `network` | `iroh` | `IrohNetwork` (QUIC, direct streams, authenticated Gossip) | yes |
| `network` | `fault-injection` | Deterministic loss and churn decorator | no |
| `network` | `shaping` | Delay, jitter, and loss (`NetworkShapingProfile`) | no |
| `crypto` | `bls12-381` | DKG, PSS, PRE, PET, threshold BLS | yes |
| `crypto` | `jubjub` | DKG, PSS, PRE, PET, FROST Schnorr | no |
| `authz` | `vera-go` | `VeraGoAuth` (Cosmos ACP). Exports `AuthzImpl`. | yes |
| `authz` | `vera` | `VeraAuth` (native Vera). Does not replace `AuthzImpl`. | no |
| `authz` | `test-helpers` | `DummyAuthZ` / `DenyingAuthZ` (tests only) | no |
| `authz` | `select-vera` / `select-vera-go` | Which factory `orbis-node` constructs. Mutually exclusive. | neither |
| `bulletin` | `vera-go` | `VeraGoBulletin` (Cosmos). Exports `BulletinImpl`. | yes |
| `bulletin` | `vera` | `VeraBulletin` (native Vera) | no |
| `bulletin` | `dummy-type` | Compiles `DummyBulletin` without selecting it | no |
| `bulletin` | `select-vera` / `select-vera-go` | Which factory `orbis-node` constructs. Mutually exclusive. | neither |
| `orbis-node` | `authz-vera`, `bulletin-vera` | Native Vera services | yes |
| `orbis-node` | `authz-vera-go`, `bulletin-vera-go` | Cosmos services. Not combinable with the native selectors. | no |

`bls12-381` and `jubjub` are mutually exclusive, as are `redb` and `memory`. `iroh` and Gossip are one implementation: there is no separate `gossip` feature.


### Example: Switching Storage Backend

```bash
# Default: uses redb for persistent storage
cargo build

# Testing: use in-memory storage (no persistence)
cargo build --no-default-features --features=memory

# Error: cannot enable both
cargo build --features=memory
# error: Features 'memory' and 'redb' are mutually exclusive.
```

### Implementing a New Backend

To add a new implementation (e.g., `sqlite` for local-storage):

1. Add the feature to `Cargo.toml`:
   ```toml
   [features]
   default = ["redb"]
   redb = []
   memory = []
   sqlite = []  # new
   ```

2. Add mutual exclusivity checks and export in `lib.rs`:
   ```rust
   #[cfg(feature = "sqlite")]
   pub mod sqlite;

   #[cfg(all(feature = "sqlite", feature = "redb"))]
   compile_error!("Features 'sqlite' and 'redb' are mutually exclusive.");
   #[cfg(all(feature = "sqlite", feature = "memory"))]
   compile_error!("Features 'sqlite' and 'memory' are mutually exclusive.");

   #[cfg(feature = "sqlite")]
   pub use sqlite::SqliteStorage as LocalStorageImpl;
   ```

3. Implement the trait in `src/sqlite/mod.rs`

## Protocol Flow

### Phase 1: Ring Setup (DKG)

```
┌─────────┐     ┌─────────┐     ┌─────────┐
│ Node 1  │     │ Node 2  │     │ Node 3  │
└────┬────┘     └────┬────┘     └────┬────┘
     │               │               │
     │ 1. Generate polynomial        │
     │    & commitment               │
     │──────────────────────────────►│
     │◄──────────────────────────────│
     │               │               │
     │ 2. Exchange encrypted shares  │
     │──────────────────────────────►│
     │◄──────────────────────────────│
     │               │               │
     │ 3. Verify & compute final     │
     │    secret share + public key  │
     │               │               │
```

### Phase 2: Encryption & Re-Encryption (PRE)

```
┌───────┐         ┌──────────┐         ┌───────┐
│ Alice │         │   Ring   │         │  Bob  │
└───┬───┘         └────┬─────┘         └───┬───┘
    │                  │                   │
    │ 1. Encrypt with  │                   │
    │    ring's PK     │                   │
    │─────────────────►│                   │
    │                  │                   │
    │                  │ 2. Bob requests   │
    │                  │    re-encryption  │
    │                  │◄──────────────────│
    │                  │                   │
    │                  │ 3. Ring nodes     │
    │                  │    produce shares │
    │                  │──────────────────►│
    │                  │                   │
    │                  │ 4. Bob recovers   │
    │                  │    & decrypts     │
    │                  │                   │
```

### Phase 3: Threshold Signing

```
┌───────┐         ┌──────────┐         ┌──────┐
│ Client│         │   Ring   │         │Verify│
└───┬───┘         └────┬─────┘         └──┬───┘
    │                  │                  │
    │ 1. Request       │                  │
    │    signature on  │                  │
    │    a message     │                  │
    │─────────────────►│                  │
    │                  │                  │
    │                  │ 2. Nodes run     │
    │                  │    threshold     │
    │                  │    signing;      │
    │                  │    combine shares│
    │                  │                  │
    │ 3. Return        │                  │
    │    aggregate     │                  │
    │    signature     │                  │
    │◄─────────────────│                  │
    │                  │                  │
    │ 4. Check valid   │                  │
    │    under ring    │                  │
    │    public key    │─────────────────►│
    │                  │                  │
```

The **Verify** step may be done by the **Client** (local check) or anyone holding the ring’s aggregate public key from DKG. Interactive schemes (e.g. FROST) add nonce rounds between ring nodes before partial signatures are produced.

## Quick Start

### Running a Node

```bash
# Build the project (orbis-node defaults to native Vera + BLS12-381)
cargo build --release

# The default binary will not start without a services config and controller key.
# See bin/orbis-node/README.md for the JSON shape and flag list.
./target/release/orbis-node \
  --services-config /path/to/services.json \
  --node-controller-key <compressed-secp256k1-public-key> \
  --addr 127.0.0.1:8080 \
  --log-level debug
```

### Configuration

**Password for encrypted storage** (checked in order):
1. File: `~/.orbis_password`, or the path in `ORBIS_PASSWORD_FILE`
2. Environment: `ORBIS_PASSWORD` (development and CI only)
3. Interactive prompt

For production, provision secrets through a secrets manager or mounted file with
owner-only permissions (`0600`). Avoid `ORBIS_PASSWORD` and `ORBIS_SECRET_KEY` in
shell history, container environment blocks, compose files, or images. The sample
Docker compose files use fixed test credentials only for local development; see
[`bin/orbis-node/README.md`](bin/orbis-node/README.md#secure-secret-provisioning)
for the node hardening checklist.

Cross-origin browser gRPC-Web access is disabled by default. Node operators can
use repeatable `--cors-allow-origin <ORIGIN>` flags for trusted frontends or
explicitly opt into the previous open policy with `--cors-permissive`; see
[`bin/orbis-node/README.md`](bin/orbis-node/README.md#browser-cors).

### gRPC Services

- **DKG Service** — start a ceremony and read its status
- **PRE Service** — request proxy re-encryption for a designated reader
- **Sign Service** — threshold-sign a message
- **StoreSecret Service** — store an encrypted document and its encryption proof
- **Governance Service** — start a ring update
- **Info Service** — node info, ring state, PET ring state, and the dashboard

## Integration examples

Reusable libraries under [`crates/integrations`](crates/integrations/README.md)
support the reference apps under
[`bin/example-integrations`](bin/example-integrations/README.md). Passkey
signing and decryption, DKIM email signing and decryption, and the
Defra-verified JWT example are implemented. The FIDO2 YubiKey app is still a
scaffold. [`orbis-dev-cluster`](bin/example-integrations/dev/README.md) starts
a local native Vera ring those apps can share.

## Development

```bash
# Run all tests
cargo test

# Run tests for a specific crate
cargo test -p crypto
cargo test -p network
cargo test -p local-storage
cargo test -p authz

# Run tests for a different impl
cargo test --no-default-features --features=jubjub,redb

# Check compilation
cargo check

# Run with tracing
RUST_LOG=debug cargo run -p orbis-node

# Docker 3 node network (for testing only)
docker compose -f docker/docker-compose.3-node.yml up

# With default impl
docker compose -f docker/docker-compose-integration-test.yml build

# Docker for integration test with different impl
ORBIS_INTEGRATION_CRYPTO=jubjub docker compose -f docker/docker-compose-integration-test.yml build

# Metrics network test (3 nodes + Prometheus + Grafana)
docker compose -f docker/docker-compose-metrics-network-test.yml up --build

# follow test logs 
docker compose -f docker/docker-compose-integration-test.yml logs -f node1 node2 node3                                                                                                                                            
```

### Cross-commit storage upgrade gate

The upgrade harness verifies that production-feature nodes from a target
revision can reopen redb databases created by a baseline revision, continue
PRE and SIGN, and complete a threshold-2 reshare from nodes 1/2/3 to 1/2/4.
SourceHub remains live throughout the cutover and only each node's
`/data/dbs` volume survives container replacement.

```bash
scripts/test-upgrade.sh \
  --from <baseline-ref> \
  --to <target-ref-or-WORKTREE> \
  --crypto both
```

Both revisions must contain the `orbis-upgrade-driver` v1 contract, so the
commit introducing this harness is the compatibility floor. Use
`--keep-on-failure` to retain a failed local Compose project, or `--dry-run`
to validate ref resolution and worktree fingerprinting without Docker. Raw
manifests, image/ref metadata, logs, phase timings, and redb snapshots are
written under `target/upgrade-tests/` unless `--output` is provided.
Run `scripts/test-upgrade-unit.sh` for the shell syntax, ref-resolution, and
argument-validation checks without starting Docker.

When `docker/VERA_GO_REF` differs between the baseline and target revisions the
baseline chain cannot verify the target's threshold signatures, so the harness
switches to `--fresh-target-chain`: it tears the whole stack down, brings
SourceHub up on the target ref alongside the target Orbis images, and re-runs
`prepare` before `verify`. This does not exercise chain-state continuity
across the upgrade (a follow-up will add an in-place `verad` swap). Force it
on with `--fresh-target-chain` / off with `--no-fresh-target-chain`, or pin
the target chain with `--to-vera-go-ref <git-ref>`.

The **Upgrade Compatibility** workflow uses a pinned launch baseline and the
PR head (or manually selected target). BLS12-381 exercises the existing upgrade
path. Jubjub explicitly uses `--fresh-target-chain`: its Poseidon opening/tag
proof profile and PET owner fingerprints are incompatible with the
baseline's SHA-based documents. The job exercises target DKG, PRE, signing and
resharing; it does not claim old-document or chain-state continuity. Both
revisions must support the selected curve.

### Metrics & Monitoring

The metrics compose file (`docker/docker-compose-metrics-network-test.yml`) spins up 3 Orbis nodes alongside Prometheus and Grafana.

**Ports:**

| Service    | Host Port | Description              |
|------------|-----------|--------------------------|
| Grafana    | 3000      | Dashboard UI             |
| Prometheus | 9099      | Metrics scrape endpoint  |
| node1      | 9091      | Node metrics (`/metrics`)|
| node2      | 9092      | Node metrics (`/metrics`)|
| node3      | 9093      | Node metrics (`/metrics`)|

Grafana is auto-provisioned on startup:
- **Prometheus data source** is pre-configured pointing at `http://prometheus:9090`
- **Orbis Node Metrics** dashboard loads automatically under the **Orbis** folder

Open [http://localhost:3000](http://localhost:3000), log in with `admin` / `admin`, and the dashboard will be ready.

Provisioning files live in `docker/grafana/` and are mounted into the container at startup.

To load these dashboards into a Grafana instance that doesn't support file-based provisioning (e.g. a Kubernetes Grafana, where there's no host volume to mount), use `docker/grafana/sync-dashboards.sh push` instead — it uploads the dashboard JSON over Grafana's HTTP API. Point it at another instance with `GRAFANA_URL` (and `GRAFANA_API_KEY`, or `GRAFANA_USER`/`GRAFANA_PASSWORD`). Run `sync-dashboards.sh dump` to pull dashboard edits made in the Grafana UI back into the repo. See the script header for full usage.

## Documentation

- **Crate READMEs** — [`crates/crypto`](crates/crypto/README.md), [`crates/network`](crates/network/README.md), [`crates/common`](crates/common/README.md), [`bin/orbis-node`](bin/orbis-node/README.md), and other crates under `crates/` and `bin/`.
- **Diagrams** — Sequence diagrams in [`docs/SequenceDiagrams/`](docs/SequenceDiagrams/).

## Security

See [`SECURITY.md`](SECURITY.md) for the deployment trust assumptions and how to
report a vulnerability. In brief:

- Private keys and secret shares are **never logged**
- Only public keys and metadata appear in trace output
- Local storage uses AES-256-GCM with Argon2 key derivation
- All share transmissions include nonces and session IDs to prevent replay attacks
- The default node build verifies native Vera evidence against a configured
  deployment root and consensus key. See
  [Vera service](bin/orbis-node/README.md#vera-service).
- In Cosmos mode the node **fully trusts** its configured endpoints (bulletin
  reads are plain RPC, with no light-client check). Plaintext `http://` is
  refused at startup unless the host is loopback, RFC-1918, unique-local,
  link-local, or CGNAT, a single-label container or service name, or a
  `*.internal` / `*.local` / `*.lan` / `*.home.arpa` name. Any other plaintext
  host needs `allow_insecure_rpc`. See
  [Cosmos endpoint trust](bin/orbis-node/README.md#cosmos-endpoint-trust).

## License

Orbis-rs, including [`orbis-reporting`](crates/reporting), is licensed under the [Business Source License 1.1](licenses/Bsl.txt), which changes to Apache 2.0 on March 13, 2030.

The separate [Vera Trust ring/DKG fixture](docs/vera-trust-ring-fixture.md)
connects the authenticated Go gateway contract to the shared Vera test network.
It requires companion artifacts and is not part of the default lifecycle selection.

The opt-in [hosted gateway scope](docs/vera-trust-hosted.md) reuses
`VeraTestNetwork` and the gateway fixture's own Orbis node startup to launch Docker Vera
and Orbis for that exact fixture. Existing Cosmos `integration.rs` test bodies
are not ported or invoked by this scope.

[Backend boundaries and Docker E2E tests](docs/e2e-backends.md) describes the
shared paired-DKG assertions and Vera fixture setup.

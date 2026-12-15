# Orbis node

The **`orbis-node`** binary is the **ring node**: it exposes **gRPC** APIs for operators and clients, runs **iroh QUIC** for MPC traffic with peers, and connects to **Vera** for authorization and the bulletin board.

## Responsibilities

| Layer | What happens here |
|-------|-------------------|
| **gRPC (tonic)** | [`proto`](../../crates/proto) services: DKG, PRE, Sign, StoreSecret, Governance, Info — see [`src/runtime.rs`](src/runtime.rs). |
| **P2P (network)** | **`NetworkImpl`** router. Version 0 ALPNs are `orbis/dkg-control/0`, `orbis/dkg-private/0`, `orbis/reencrypt/0`, `orbis/sign/0`, `orbis/reporting/health/0`, `orbis/pet-check/0`, and `orbis/ring-poly/0`, plus Iroh Gossip for public DKG. Handlers are installed in [`helpers/create_routers.rs`](src/helpers/create_routers.rs). |
| **Coordinators** | [`dkg/v0/coordinator`](src/dkg/v0/coordinator), [`pre/v0/coordinator`](src/pre/v0/coordinator), [`sign/v0/coordinator`](src/sign/v0/coordinator) — protocol logic on top of **`crypto`**. |
| **Shared state** | [`app_state.rs`](src/app_state.rs): **`PeerConnectionPool`**, **`SessionStateManager`**, PRE/Sign response managers, **bulletin** + **authz** + **local storage**. |
| **PSS** | [`pss/mod.rs`](src/pss/mod.rs) — background scheduler for automatic **refresh** ceremonies (when `reshare_interval_secs` is non-zero and ring bulletin metadata allows it). |

**Control plane vs data plane:** Clients talk **gRPC** to one node; nodes talk **QUIC** to each other for DKG, PRE, Sign, PET, and reporting messages. **`GenericProtocolHandler`** ([`helpers/protocol_handler.rs`](src/helpers/protocol_handler.rs)) implements the `network::ProtocolHandler` receive loop for those MPC protocols.

Ingress limits are applied in two places:

- The gRPC server caps per-connection request concurrency and HTTP/2 streams in [`src/runtime.rs`](src/runtime.rs).
- The P2P router applies connection-, stream-, frame-, byte-, and work-level admission before DKG/PRE/Sign handlers run; defaults live in [`src/constants.rs`](src/constants.rs) and most are overridable via `--network-*` flags / `ORBIS_NETWORK_*` env vars (see CLI reference).

## Workspace crates

Depends on **`crypto`**, **`network`**, **`local-storage`**, **`proto`**, **`authn`**, **`authz`**, **`bulletin`**, **`common`**, **`orbis-reporting`**, **`pre-share`**, **`orbis-integration-core`**, **`orbis-webauthn`**, **`orbis-email`**, and **`tonic`**.

## Cargo features

Defined in [`Cargo.toml`](Cargo.toml):

| Feature | Default | Meaning |
|---------|---------|---------|
| `bls12-381` | yes | BLS12-381 crypto + CLI alignment |
| `jubjub` | no | Jubjub / FROST path — mutually exclusive with `bls12-381` |
| `redb` | yes | Persistent local storage (`local-storage/redb`) |
| `memory` | no | In-memory local storage (`local-storage/memory`) |
| `authz-vera` | yes | Commonware authorization (`authz/select-vera`) |
| `bulletin-vera` | yes | Commonware bulletin (`bulletin/select-vera`) |
| `authz-vera-go` | no | Go chain authorization (`authz/select-vera-go`) |
| `bulletin-vera-go` | no | Go chain bulletin (`bulletin/select-vera-go`) |
| `iroh` | yes | `network/iroh` |
| `integration-test` | no | Shared E2E driver, diagnostic RPC client types, and deterministic fixture startup |
| `fixture-startup` | no | Deterministic test identity and devnet funding; does not expose diagnostic RPCs |
| `unsafe-testing` | no | Dangerous diagnostic RPC service and fault hooks; only diagnostic test images opt in |
| `fault-injection` | no | `network/fault-injection` for partition tests |
| `vera` | no | Native authz and bulletin plus the `test-support` Vera Docker harness. The default build already selects native authz and bulletin, without that harness |
| `cosmos` | no | Cosmos transport used by the Go-chain backends and the in-process harness |
| `harness` | no | In-process nodes with a mock bulletin. Not the production binary |
| `scale-testing` | no | In-process multi-node DKG scale test. Implies `harness` |

## CLI (quick reference)

From [`helpers/launch.rs`](src/helpers/launch.rs) (`clap` **`Args`**):

- **`--addr`** — gRPC bind (default `[::1]:50051`).
- **`--services-config`** — JSON file containing independent `authz` and `bulletin` sections for the implementations selected at compile time.
- **`--metrics-addr`** — optional Prometheus scrape HTTP server.
- **`--loki-url`** — optional Loki log shipping.
- **`--runtime-base-path`** — base directory for runtime files. The database is stored as `<PATH>/dbs/orbis.<backend>` (`orbis.redb` with the default backend), and the node public key is written to `<PATH>/public_key.txt`.
- **`--reshare-interval-secs`** — how often the PSS scheduler wakes to check rings (`0` disables scheduler ticks; ring-level `pss_interval` still comes from bulletin).
- **P2P ingress limits** — every flag below has a matching `ORBIS_<UPPER_SNAKE>` environment variable (CLI arg wins, then env, then the [`src/constants.rs`](src/constants.rs) default). Each `usize` limit rejects `0` during argument parsing. The `authorized_reserve_percent` Sybil-defense ratio is deliberately *not* exposed — it is a protocol-wide security parameter, not a per-machine capacity choice.
  - **`--network-max-concurrent-ingress-work`** — node-wide cap on concurrently executing inbound *request* P2P work items shared by direct QUIC streams and Gossip frames (default `1024`).
  - **`--network-max-concurrent-reply-ingress-work`** — separate node-wide cap for *reply* work items read on client-opened streams (default `1024`), so a request handler awaiting replies can never starve them.
  - **`--network-max-ingress-events-per-peer-per-second`** — per-immediate-peer cap on inbound P2P frames per second, across direct streams and Gossip frames (default `512`).
  - **`--network-max-concurrent-connections`** / **`--network-max-connections-per-peer`** — node-wide and per-endpoint-key caps on accepted-but-open inbound QUIC connections (defaults `2048` / `32`).
  - **`--network-max-concurrent-streams`** / **`--network-max-streams-per-peer`** — node-wide and per-endpoint-key caps on accepted-but-open inbound direct streams (defaults `4096` / `32`).
  - **`--network-max-inbound-request-body-bytes`** / **`--network-max-inbound-reply-body-bytes`** — node-wide receive-byte budgets for request and reply frame bodies, separate pools (defaults `192 MiB` / `64 MiB`). Each must be at least the largest route `max_message_size`, checked at startup.
  - **`--network-stream-read-timeout-ms`** — per-read deadline for one length-prefixed frame (default `30000`). Rejected below `MIN_NETWORK_STREAM_READ_TIMEOUT_MS` (`2 x PEER_RESPONSE_TIMEOUT`) so it can only ever fire on a genuinely stalled stream.

  Raise the node-wide caps on a node provisioned to take on more work; the per-peer caps bound a single endpoint identity's share and should be raised only with reason.

Password and node identity: see **`constants`**, **`get_password`**, **`get_network_key_secret`**, **`derive_secret_key_bytes`** in the same module.

## Secure secret provisioning

`orbis-node` needs two local secret classes: the password used to encrypt local
storage and the node network identity key. Treat both as production secrets.

- Prefer a secrets manager or a read-only mounted file for the storage password.
  The file path checked by default is `~/.orbis_password`; set owner-only
  permissions (`chmod 600 ~/.orbis_password`) and keep it out of backups that are
  not also encrypted.
- Use `ORBIS_PASSWORD` only for local development, CI, or short-lived test
  containers. Environment variables are commonly visible through process,
  container, crash-report, and orchestration inspection paths.
- Let the node generate and persist its network identity on first start, or
  restore a previously encrypted local store. Avoid raw `ORBIS_SECRET_KEY` in
  production unless a secret manager injects it directly at process launch and
  your runtime prevents environment inspection.
- The checked-in Docker compose files contain fixed `ORBIS_PASSWORD` and
  `ORBIS_SECRET_KEY` values for deterministic local tests only. Do not reuse
  them for any shared, staging, or production network.
- Back up encrypted local storage and the password together under an operational
  key-management policy. Losing either the encrypted share store or its password
  can permanently strand a node's DKG/PSS shares.
- Rotate node identity and storage passwords through a maintenance window. A
  node identity change must be reflected in bulletin committee metadata before
  peers will treat it as the same operational participant.

## Cosmos endpoint trust

In Cosmos mode, the node **fully trusts** the Vera endpoints in the `authz` and
`bulletin` sections of `--services-config`. Bulletin
reads are plain RPC responses — there is **no light-client or Merkle-proof
verification**. Everything security-critical flows from those reads: ring
payloads and committee membership, peer routing (`NodeInfo`), reporting
config, protocol-version upgrades, and ACP authorization decisions. An
attacker who controls the RPC endpoint can present a forged ring state to
this node.

Operational rules:

- **Run your own Vera full node** and point every chain endpoint setting at
  it — colocated on the same host or on an operator-controlled network path.
  Never use a third-party or public RPC endpoint for a production ring node.
- If the chain node is not on localhost, protect the path to it (TLS and/or a
  private network); the RPC connection is the root of trust for this node.
  This is **enforced**: `rpc_url` / `rest_url` are rejected at startup
  if they are plaintext `http://` to a host that is not loopback, RFC-1918 /
  unique-local / link-local / CGNAT, a single-label container/service name, or
  a `*.internal` / `*.local` / `*.lan` / `*.home.arpa` name. Use `https://`, a
  local/private endpoint, or — only if the endpoint is reached over a private
  network you control — set `allow_insecure_rpc` in the relevant services-config section.
- The `ring_state_sha256` bound into signed reporting statements limits
  *silent* divergence between honest nodes (statements built from different
  ring states will not co-sign), but it does not protect a node whose own RPC
  view is forged. Detection is not prevention — the trusted-endpoint
  requirement above is the actual control.

## Trusted authentication relays

Direct client JWTs continue to use their issuer DID as the actor. A ring may
list trusted Ed25519 `did:key` issuers in `trusted_auth_relay_dids`; those relays
may sign a JWT with the user DID as `sub`. Every committee node reads the same
list from Vera before accepting delegation.

A trusted relay can assert any actor DID, so its signing key is a privileged
credential. Declare relays when creating the ring and revoke compromised or
retired relays through the ring's ACP-governed removal transaction. `StoreSecret`
rejects delegated JWTs because its
Vera transaction is signed by the Orbis node; delegated callers must store
the document through a Vera signer that preserves their actor identity.

## In-repo docs

- [`src/dkg/README.md`](src/dkg/README.md) — implemented DKG, refresh, and reshare flow.
- **[`src/constants.rs`](src/constants.rs)** — JWT limits, session TTL, network ingress limits, timeouts, limits.

## Running

```bash
cargo run -p orbis-node --release
```

To explicitly choose where runtime files are stored:

```bash
cargo run -p orbis-node --release -- --runtime-base-path /var/lib/orbis
```

When the option is omitted, the node keeps the existing fallback order: Cargo project root, `/data` when available, then the current directory.

### Browser CORS

Cross-origin browser access to the gRPC-Web endpoint is disabled by default.
Native gRPC clients are not affected. Allow each trusted web application by
passing its exact origin (scheme, host, and optional port) every time the node
starts:

```bash
cargo run -p orbis-node --release -- \
  --cors-allow-origin https://app.example.com \
  --cors-allow-origin http://localhost:5173
```

Origin values cannot contain paths, queries, fragments, credentials, wildcards,
or comma-separated lists. Repeat the flag for multiple origins. To explicitly
restore the historical policy that allows every browser origin, method, and
header:

```bash
cargo run -p orbis-node --release -- --cors-permissive
```

These options are local, per-node launch settings. They are not persisted or
recorded in Vera, so every committee operator chooses and supplies their
own policy on each launch. CORS is enforced by browsers only; it is not
authentication and does not prevent native clients from calling the node's
network-accessible RPCs. Keep endpoint authentication and network controls in
place even when using a restrictive origin allowlist.

Use matching **`crypto`** features with the rest of the workspace when you switch curves (`--no-default-features --features jubjub,...`).

## Tests

```bash
cargo test -p orbis-node
```

Integration tests may require Docker. The Compose lifecycle is **`test-support`** (`CosmosNetwork`, `VeraTestNetwork`), not `common`. **`fault-injection`** tests exercise blocked peers.

## Vera service

The Vera integration is under qualification. Vera verifies the selected BLS or
Jubjub signature scheme; Defra uses Orbis's augmented BLS suite. Legacy basic-BLS
signature types and verification paths are removed. Shared fixtures cover the
backend-neutral scenarios listed below. Defra-specific assertions and several
deeper PET/recovery invariants removed with the old one-off runner are explicitly
tracked in [deferred E2E coverage](../../docs/e2e-deferred-coverage.md). Deployment
qualification still requires sustained load, multi-host networks, crash/power-loss
recovery, and operational security review.

Vera ACP uses `relationship/v5/` keys with `v3` incarnation-qualified suffixes.
Deploy the matching Vera validator and proof consumers together. Policy catalogs,
relation identities and target-object incarnations are authenticated at the same
revision. Archiving retires existing non-owner grants; unarchiving does not revive
them. Owners retain incarnation zero. Specialized relationship proofs require
same-root object-state witnesses for non-owner rows: certified absence means
initial incarnation zero, while missing evidence is an error. This is a fresh-state
cutover without older namespace or proof-shape fallback. See
[security assumptions](../../SECURITY.md) for Vera proof freshness and
consensus-key provisioning.

Build a Vera-only node with:

```sh
cargo build --locked -p orbis-node --bin orbis-node
```

The Vera backend supports signing, ordinary PRE and PET-backed PRE on BLS12-381
and Jubjub rings. PET rings preserve their main/PET key pair and document tag/proof
attachments through Vera. `requires_pet` is mandatory and immutable. Deploy
the pinned Vera validator, SDK consumers and PET v2 participants together on fresh
state with a new deployment root; old ring state, pending worker journals and
signed requests cannot be reused. Encrypting clients and node verifiers must use
matching ciphertext-context encoding.

Select `jubjub` instead of `bls12-381` for the Jubjub crypto implementation. Start with
`--services-config /path/to/services.json --node-controller-key <compressed-secp256k1-public-key>`.
The configuration selects Vera authorization and bulletin operations through the
existing `Authz` and `Bulletin` traits. Both backends use the same bootstrap
handoff, node initialization, request handlers and shutdown path. Backend setup
provides the identity and service adapters. This is the default `orbis-node`
build, and it excludes the Cosmos SDK and CometBFT transport dependencies.
Adding `authz-vera-go` or `bulletin-vera-go` to that build is invalid because
each trait selects exactly one implementation. Vera startup requires `--services-config` and reports a
missing or invalid configuration before prompting for storage credentials or opening
node state.
The separate `harness` and `integration-test` features retain the dependencies used
by their existing test identities and fixtures.

Supply the controller public key as 33 hex-encoded bytes. Authz and bulletin are
configured independently even when both select the Vera implementation:

```json
{
  "authz": {
    "endpoint": "http://127.0.0.1:8545",
    "deployment_root": "<32-byte genesis digest, hex without prefix>",
    "consensus_key": "<Commonware-encoded consensus public key, hex without prefix>",
    "max_evidence_age_secs": 30,
    "request_timeout_secs": 30
  },
  "bulletin": {
    "endpoint": "http://127.0.0.1:8545",
    "deployment_id": 9001,
    "deployment_root": "<32-byte genesis digest, hex without prefix>",
    "consensus_key": "<Commonware-encoded consensus public key, hex without prefix>",
    "max_evidence_age_secs": 30,
    "request_timeout_secs": 30
  }
}
```

Provision the deployment ID, genesis digest and consensus key through the operator's
trusted deployment configuration. The consensus key is separate from Orbis's node
and threshold service keys. Startup verifies the first certified revision against
the configured genesis digest before opening the submission journal. Current reads
reject stale evidence; the two time bounds default to 30 seconds. Configurations
reject unknown and duplicate fields and the complete services file is limited to 64 KiB.

Use `--runtime-base-path` for persistent node state and `ORBIS_PASSWORD_FILE` for the
file holding its encryption password. Node signing keys use 64 hex characters in
the encrypted key slot. Startup preserves existing keys and rejects raw, prefixed
or invalid key bytes without replacing them. New keys are generated once. Keep the encrypted database and its `vera/<deployment-root>`
worker journal together when backing up or restoring a node. Vera worker keys use
their own storage slots; ring history and pending reshare records retain their existing
slots. The journal retains
uncertain submissions for recovery on the next write.

Startup registers the node with Vera or verifies the existing controller and
peer identity. Controller-owned allow-list changes require explicit authenticated
updates. Startup does not wait for funding. `public_key.txt` and the info service's
`public_address` field contain the compressed node public key in Vera mode.

Shared scenarios cover restart, member replacement, a due refresh that survives
restart, and the production Argon2id header on a stopped Vera store. Vera
container fixtures require Linux host networking; build the images described
below first. Migration of existing ring and encrypted-record identifiers requires
a separate migration plan.

For a group using direct peer routes, bind each node to a reachable local IPv4
interface with `--network-bind-addr <ip:port>`. Local development can use
`--network-bind-addr 127.0.0.1:0`. The info service includes a bound socket in
`p2p_address` only when its IP is concrete; a wildcard bind returns the peer
identity alone. An operator must publish the reachable route through the node's
authenticated controller update. Binding an interface does not configure NAT
forwarding or make a private address reachable from other networks.

Shared DKG, PRE, signing, restart, member replacement, scheduled refresh, and
fault-report scenarios run through the same driver on Cosmos and Vera. The
Vera adapter starts ordinary scenarios with the production image. A scenario
must explicitly declare that it needs the unsafe testing service before the
adapter selects `ORBIS_VERA_DIAGNOSTIC_IMAGE`. A stopped Vera store is
checked for the production KDF header: 262,144 KiB, three passes, one lane, and
version 0x13.

Signing and PRE apply their 10-second peer deadline to connection setup, sending
and receiving together. This keeps unresponsive peers within the background
collection window so timeout observations reach reporting.

`HubClient::read_threshold_node_demerits` returns the stored score or certified
absence with its revision and timestamp. Apply the ring's configured reset
interval with `NodeDemerits::effective_points` when displaying the current score.

Both curve variants cover fresh ordinary rings, abrupt restart, member replacement,
offline reports and live policy checks. Power-loss recovery and other fault
evidence types require their own checks.

The **Rust** workflow builds Cosmos, normal Vera and diagnostic Vera images
through the existing Docker build. For each curve, one `cargo nextest` invocation
selects the shared `tests::e2e` scenarios. The Vera run provides both image
names; the fixture capability selects the diagnostic image only for scenarios
that call the unsafe testing service, while all other scenarios qualify the
normal image compiled without `unsafe-testing`. It excludes the hosted
Trust-gateway scenario, which has its own gateway job. `test-support` owns the
Compose lifecycle, Vera genesis and private stores. The Cosmos integration
shards retain their existing features and tests; tests that call Cosmos
transaction APIs are not compiled as Vera scenarios.

The Vera node image uses normal release features without testing services.
Its dependency graph rejects Cosmos transport packages. The Vera image revision
must match every Vera SDK manifest. Runtime images are built before the test
harness, with production Argon2 defaults and normal deadlines. The test harness
gets a fresh build target; only dependency downloads are cached.

On any Docker host (Compose-driven, not restricted to Linux), build a matching
image pair, then run the same CI command:

```sh
curve=bls12-381 # or jubjub
vera_ref=$(cat docker/VERA_REF)
docker build -f docker/Dockerfile.vera-integration \
  --build-arg VERA_REF="$vera_ref" -t orbis-vera:local .
docker build -f docker/Dockerfile --build-arg BACKEND=vera \
  --build-arg RUST_IMAGE=rust:1.99.1-bookworm --build-arg CRYPTO_FEATURE="$curve" \
  -t orbis-node-vera:local .
docker build -f docker/Dockerfile --target vera-diagnostic \
  --build-arg BACKEND=vera --build-arg RUST_IMAGE=rust:1.99.1-bookworm \
  --build-arg CRYPTO_FEATURE="$curve" -t orbis-node-vera-diagnostic:local .
cargo +1.99.1 nextest run --profile ci --release --locked --build-jobs 2 \
  --retries 0 \
  -p orbis-node --no-default-features \
  --features "integration-test,vera,redb,iroh,$curve" \
  --lib \
  -E "(test(/^tests::e2e::/) & not test(=tests::e2e::vera_lifecycle::vera_trust_gateway_ring_dkg)) | test(/^tests::node::/)"
```

The `vera-diagnostic` target reuses the normal Vera builder and adds
`unsafe-testing`. It uses the `orbis-node-vera-diagnostic:local` tag. The
shared Vera scenarios that declare an unsafe-testing requirement select it
through `ORBIS_VERA_DIAGNOSTIC_IMAGE`; ordinary scenarios continue using
`ORBIS_VERA_NODE_IMAGE`. `ORBIS_VERA_IMAGE` overrides the Vera tag. Build
the matching curve before each run.

The Vera CI command runs the shared scenarios serially without retries.
Command logs and Vera/Orbis stores remain private under `RUNNER_TEMP`; Compose
control files remain in private temporary directories. No runtime evidence is
uploaded. CI emits only allowlisted numeric diagnostics, fixed phase/file labels
and compiler error codes. Raw messages, paths, environment values and source
snippets remain private. Marker counts do not diagnose the cause of a failure.

The PET scenario checks paired DKG, stored and inline PRE, document/audit denial
and revoke/regrant, committee shrink with both share polynomials rotated, and
recovery after abrupt restart. These bounded container scenarios do not cover
the 24-hour scheduled refresh, production capacity or power-loss recovery.

### Jubjub proof transcripts and PET access

The Jubjub build uses Poseidon for encryption-opening and tag-knowledge proof
transcripts. All participants must run the same fresh proof suite; native document
fields and IDs are unchanged. Native AES-GCM AAD, reader authentication, signatures
and distributed PET proof hashes retain their existing hashes. BLS12-381 is unchanged.

For Jubjub PET, hash the ASCII domain `orbis-jubjub-pet-fingerprint-v2` followed
by the exact owner ID bytes with the Orbis Poseidon byte digest. RPC target IDs
use their UTF-8 bytes. Interpret the digest as a little-endian integer, reduce
modulo the Jubjub subgroup order, reject zero, and multiply the standard subgroup
generator by that scalar. All identifiers follow this rule. Existing Jubjub
ownership tags require reprovisioning. See the
[interoperability vectors](../../crates/crypto/src/jubjub/tests/pet_tests.rs).

PRE always verifies the document's opening proof and, when present, tag proof.
For a PET ring, a request without an audit target may omit PET only when the actor
has `read_all` on the same exact document, in addition to its ordinary document
permission. Each responder queries authorization independently and rechecks before
releasing a share. Target-bearing requests always require target permission and PET.
A `read_all` grant never changes the document or its proof transcript.

# Common crate

Shared Orbis wire types, object IDs, and node-message signatures, plus the two chain clients. Used by **`authz`**, **`bulletin`**, **`orbis-node`**, and the CLI. Docker Compose test stacks live in [`test-support`](../test-support/src/lib.rs), not here.

Disable default features to use the shared encodings without a chain transport.

## Modules

[`src/blockchain/mod.rs`](src/blockchain/mod.rs) is the entry point.

| Module | Feature | Role |
|--------|---------|------|
| [`orbis`](src/blockchain/orbis/mod.rs) | always | Shared ring, document, and node wire types and IDs |
| [`acp`](src/blockchain/acp/mod.rs), [`bulletin`](src/blockchain/bulletin/mod.rs), [`bank`](src/blockchain/bank.rs) | always | Shared ACP, bulletin, and bank types |
| [`cosmos`](src/blockchain/cosmos/mod.rs) | `cosmos` (default) | `ChainConfig` / `ChainConfigBuilder`, `VeraGoClient`, `TxSigner`, Cosmos SDK / CometBFT queries, transactions, and subscriptions |
| [`vera`](src/blockchain/vera/mod.rs) | `vera` | `VeraConfig`, `VeraClient`, and deployment-trust bootstrap for the Commonware / vera.rs backend |
| [`startup`](src/startup.rs) | `startup` | `StartupProgress` / `PrepareContext` shared by the authz and bulletin factories |
| [`peer_id`](src/peer_id.rs) | always | Peer-id helpers |

`cosmos` re-exports its client types from the crate's `blockchain` module. `vera` does the same when that feature is on.

`common::blockchain::vera::VeraClient` is the journal-and-worker wrapper around `vera_client::VeraClient`. `bulletin::vera` re-exports that wrapper. `VeraAuth::connect` takes `vera_client::VeraClient` directly and does not accept the wrapper. Both call the same trust bootstrap, `verify_deployment_root`, which is defined on the SDK client.

## Features

| Feature | Default | Purpose |
|---------|---------|---------|
| `cosmos` | yes | Chain configuration, transaction signing, and Cosmos SDK / CometBFT transport |
| `vera` | no | Native Vera chain configuration, deployment-trust bootstrap, and the worker-key store |
| `startup` | no | Startup types shared by the authz and bulletin factory traits |
| `funding` | no | Explicit devnet funding. Does not select Cosmos by itself |
| `test-helpers` | no | `pub` test helpers reachable from a dependent crate's tests |

These flags are not curve selectors. BLS12-381 vs Jubjub is chosen on `crypto` and `orbis-node`.

## Tests

```bash
cargo test -p common
```

Docker-backed Vera and multi-node stacks are [`VeraGoTestContainer`](../test-support/src/lib.rs), [`CosmosNetwork`](../test-support/src/lib.rs), and [`VeraTestNetwork`](../test-support/src/lib.rs) in **`test-support`**. They need **Docker** and **`curl`** on the host.

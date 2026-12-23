# Trust gateway for the live network

Stands up a real [trust-api](https://github.com/sourcenetwork/trust-api)
native gateway in front of a **live** Vera ring and Orbis node (not
`orbis-dev-cluster`'s local one), so `zk-ticket-jwt`, `passkey-sign`,
`email-decrypt`, and `defra-orbis-jwt` can reach `--trust-endpoint` instead
of needing a direct gRPC endpoint to the node — see trust-api's
[`docs/native-deployment.md`](https://github.com/sourcenetwork/trust-api/blob/main/docs/native-deployment.md)
("Route scope") for the Sign/PRE passthrough this relies on, and each
app's own README for the exact flag.

## What this does, and doesn't, give you

Trust's native passthrough forwards a `StartSignRequest`/`StartPreRequest`
carrying a WebAuthn, email, or ZK-ticket assertion to the configured Orbis
node unmodified — Trust mints no relay JWT and never evaluates ACP itself;
the node's own verification of that assertion remains the complete
authorization, exactly as if the app had called the node directly. Trust's
own `HTTPAuthMiddleware` still requires *some* credential (here, a
self-signed bearer each app mints itself — see its own `src/trust_bearer.rs`)
on every request, used only for Trust's audit/rate-limiting, never for the
on-chain/node-side decision.

**`defra-orbis-jwt` works too, but through a different, pre-existing
route.** It has no WebAuthn/email/ticket assertion to carry at all — just
an agent key with an ordinary ACP grant — so it calls Trust's existing
`/vera/v1/orbis/sign` instead: it authenticates to Trust with a
short-lived bearer signed by that same agent key, and Trust (via
`internal/orbis/client.go`'s `Client.authorize`) mints the relay JWT the
node's ACP check actually sees — the same mechanism the legacy (non-native)
gateway profile's `StartOrbisSign` has always used, just reachable here
through a small native-mode-only route since that full service isn't
mounted in native mode. This needs the live ring's own
`trusted_auth_relay_dids` to list this gateway's Ed25519 relay DID
(`trust-api orbis relay-did` prints it) — see
docs/native-deployment.md's "Route scope" for the full mechanism.

## Setup

1. **Build a trust-api native image.** trust-api
   (https://github.com/sourcenetwork/trust-api) is currently a **private**
   repo, so there's no public image to pull and no `build:` block in
   `docker-compose.yml` here that could fetch it on your behalf — build one
   yourself, either of two ways. Either way, `<pinned revision>` is the ref
   your deployment's operator tells you to use — the same `docker/TRUST_REF`
   convention this repo's own `bin/orbis-node/src/tests/e2e/trust_gateway.rs`
   and `crates/test-support/src/trust_network.rs` follow for test fixtures.

   **From a local checkout (recommended).** This is the path to use if
   you have (or can `git clone`) your own `trust-api` checkout — it needs
   no GitHub token or git credential helper of any kind, because Docker
   reads the build context straight from your filesystem here rather than
   fetching the repo over the network. (`Dockerfile.native` does do one
   git fetch of its own mid-build, for `vera.rs` — but that repo is
   public, so it needs no credential either.)

   ```sh
   git clone git@github.com:sourcenetwork/trust-api.git   # skip if you already have a checkout
   cd trust-api && git checkout <pinned revision>
   docker build -f Dockerfile.native -t orbis-trust:local .
   ```

   ```sh
   export ORBIS_TRUST_IMAGE=orbis-trust:local
   ```

   **From the remote repo directly, with no local checkout** — useful for
   scripting this on a machine that only holds a short-lived credential.
   Needs a GitHub token with read access to `sourcenetwork/trust-api`:

   ```sh
   export GITHUB_TOKEN=<a token with read access to sourcenetwork/trust-api>
   docker build -f Dockerfile.native -t orbis-trust:live \
     --secret id=GIT_AUTH_TOKEN,env=GITHUB_TOKEN \
     https://github.com/sourcenetwork/trust-api.git#<pinned revision>
   ```

   ```sh
   export ORBIS_TRUST_IMAGE=orbis-trust:live
   ```

2. **Fill in `config.yaml`.** Copy `config.example.yaml` and fill in every
   "FILL IN" value from the live deployment's own operator-supplied
   material: `native.endpoint` (the ring's Vera RPC URL), `native.trusted_key`/
   `native.genesis` (consensus trust), `native.deployment` (deployment id),
   and `orbis.grpc_addr` (the Orbis node's gRPC address). Get these from
   whoever operates the live ring — they are not something this repo can
   supply.

3. **Provision a relay identity.** Trust's native server unconditionally
   opens its relay key from a file-backed keyring at startup, even though
   this gateway's own Sign/PRE passthrough never actually asserts an actor
   for a ticket/evidence-authorized request. Generate one:

   ```sh
   mkdir -p keys data native-workers
   chmod 700 keys data native-workers
   openssl rand -hex 32 > relay-key-hex   # or any 32-byte hex secp256k1 key
   echo -n "<a real passphrase>" > keys/passphrase
   chmod 600 relay-key-hex keys/passphrase
   ```

4. **Run it:**

   ```sh
   export ORBIS_TRUST_CONFIG_FILE="$PWD/config.yaml"
   export ORBIS_TRUST_KEYS_DIR="$PWD/keys"
   export ORBIS_TRUST_DATA_DIR="$PWD/data"
   export ORBIS_TRUST_WORKERS_DIR="$PWD/native-workers"
   export ORBIS_TRUST_RELAY_KEY_FILE="$PWD/relay-key-hex"
   docker compose up
   ```

   `trust-keys-init` imports the relay key, `trust-native-workers-init`
   provisions this instance's native worker identities against the live
   Vera cluster, then `trust` itself starts and stays up. Confirm it's
   ready:

   ```sh
   curl http://127.0.0.1:8080/ready
   ```

5. **Point an example app at it:**

   ```sh
   cargo run -p zk-ticket-jwt -- \
     --trust-endpoint http://127.0.0.1:8080 \
     --rpc-url <chain RPC URL> --policy-id <policy id> --ring-id <ring id> \
     --ring-pk <ring pk> --chain-id <chain id>
   ```

   (`--orbis-endpoint` keeps its default and is unused once
   `--trust-endpoint` is set, so it's safe to leave out entirely here.)

   Same `--trust-endpoint http://127.0.0.1:8080` flag works for
   `passkey-sign`/`email-decrypt`/`defra-orbis-jwt` (the latter needs the
   live ring's `trusted_auth_relay_dids` to list this gateway's relay DID
   too — see "What this does, and doesn't, give you" above). Admin
   operations in every app
   (creating a derivation, registering ticket auth, granting/revoking ACP)
   are unaffected — they keep going directly through `--rpc-url`'s
   `VeraClient` regardless of `--trust-endpoint`, since Trust's native
   passthrough has no relay-asserted path for those.

## Tearing down

```sh
docker compose down
rm -rf keys data native-workers relay-key-hex config.yaml
```

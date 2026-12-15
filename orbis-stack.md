# Orbis

* Orbis is an Multi Party Computation network that does threhsold cryptography over a network.  

## Workspace

- [README](https://github.com/sourcenetwork/orbis-rs/blob/develop/README.md): Workspace layout, feature flags, and how to build and run a node.

## Node

- [orbis-node](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-node/README.md): The ring node. gRPC, iroh, native Vera or Cosmos startup, CORS, and local secrets.
- [DKG](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-node/src/dkg/README.md): Fresh key generation, share refresh, and reshare onto a new committee.
- [PRE](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-node/src/pre/README.md): Threshold proxy re-encryption, and why each reader key is used once.
- [Sign](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-node/src/sign/README.md): Threshold signing. One round on BLS12-381, two rounds for Jubjub FROST.
- [PET](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-node/src/pet/README.md): The ownership check PRE runs when a ring requires it.
- [Reporting](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-node/src/reporting/README.md): How a node attributes a fault, co-signs the report, and submits it.

## Libraries

- [crypto](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/crypto/README.md): DKG, refresh, reshare, PRE, PET, and threshold signing on BLS12-381 or Jubjub.
- [network](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/network/README.md): QUIC streams, authenticated Gossip, and the versioned protocol routes.
- [local-storage](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/local-storage/README.md): Password-encrypted storage for shares and node keys. redb on disk, memory for tests.
- [proto](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/proto/README.md): gRPC definitions for DKG, PRE, signing, store-secret, governance, and node info.
- [authn](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/authn/README.md): JWT checks for `did:key` issuers, and the claim types for each endpoint.
- [authz](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/authz/README.md): Permission checks. The node default is native Vera. The crate default is the Cosmos backend.
- [bulletin](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/bulletin/README.md): Ring, document, derivation, and node records. Same backend split as authz.
- [common](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/common/README.md): Shared wire types, the Cosmos client, and the native Vera client wrapper.
- [reporting](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/reporting/README.md): Canonical report and evidence bytes shared with Vera.
- [jubjub-wasm](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/jubjub-wasm/README.md): Jubjub FROST verification compiled to WASM.

## Integrations

- [integrations](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/integrations/README.md): Libraries that turn passkey, security-key, and email evidence into an Orbis request.
- [core](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/integrations/core/README.md): The Sign, PRE, and StoreSecret bytes that evidence has to commit to.
- [webauthn](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/integrations/webauthn/README.md): Verifies a WebAuthn assertion and returns the same claims shape as a JWT.
- [email](https://github.com/sourcenetwork/orbis-rs/blob/develop/crates/integrations/email/README.md): Verifies a DKIM reply. The node uses DNSSEC unless keys are pinned in a file.

## Examples

* Below are example work flow and integrations, which include using a passkey to authenticate through orbis, using your email, using orbis to issue JWTs, and creating zkOTPs off of a secret.

- [example-integrations](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/README.md): The reference apps, and how to run them against a cluster that stays up.
- [orbis-dev-cluster](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/dev/README.md): Local native Vera ring. Prints the endpoint, chain id, and grant commands.
- [passkey-sign](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/passkey-sign/README.md): Register a passkey, then sign or decrypt. [Browser](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/passkey-sign/web/README.md) and [ACP](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/passkey-sign/policies/README.md).
- [email-decrypt](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/email-decrypt/README.md): Reply to a challenge email, then sign or decrypt. [Browser](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/email-decrypt/web/README.md) and [ACP](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/email-decrypt/policies/README.md).
- [defra-orbis-jwt](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/defra-orbis-jwt/README.md): Sign a JWT once with the ring, then let Defra check it. [ACP](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/defra-orbis-jwt/policies/README.md).
- [zk-ticket-jwt](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/zk-ticket-jwt/README.md): Create one time ZK tickets off of a secret then sign or decrypt. [ACP](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/example-integrations/zk-ticket-jwt/policies/README.md).

## Tools

- [cli-tool](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/cli-tool/README.md): `vera-admin` for native Vera, and the CLI for a Cosmos chain and an Orbis node.
- [remote smoke test](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/cli-tool/scripts/README.md): create-ring through sign against a network that is already running.
- [orbis-bench](https://github.com/sourcenetwork/orbis-rs/blob/develop/bin/orbis-bench/README.md): Measures DKG, PRE, and signing on generated networks.

`pre-share`, `test-support`, and `orbis-sdk` have no README. `pre-share` is the Defra envelope for stored PRE shares, `test-support` is the Docker test harness, and `orbis-sdk` is the client library for sign, PRE, and store-secret.

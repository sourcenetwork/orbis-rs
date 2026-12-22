//! A real trust-api native gateway, standing in for a node's own gRPC
//! endpoint for the final Sign/PRE ticket/evidence-redemption call. Two
//! callers: `bin/orbis-node/src/tests/e2e/vera_environment.rs` (opt-in via
//! `ORBIS_TICKET_REDEMPTION_VIA_TRUST`) and `orbis-dev-cluster`'s own `up
//! --with-trust`. Either way, every admin call this driver's own caller
//! makes (`register_object`/`grant`/`register_key_derivation`/
//! `set_zk_ticket_auth`/retire) keeps going directly through `VeraClient`,
//! unchanged -- that is still deliberately out of scope here, since
//! automating it would need this driver itself to hold a verified
//! OpenPubkey identity, not just configure one. A *human*, separately
//! authenticating through `trust-api-client auth`'s real interactive
//! Google sign-in against this driver's `redemption_endpoint()`, is a
//! different matter: `openpubkey.trusted_issuers` below names openpubkey's
//! own public default Google client (the one `trust-api-client` uses by
//! default too) precisely so that works, and a caller holding this fixed
//! relay's on-chain authority (`relay_did()` below, granted via
//! `AdministrativeCommand::SetRelay` -- see `orbis-dev-cluster`'s own
//! `main.rs` for the one caller that does this) can then route a relay-
//! asserted native command for that human through Trust too. Still no
//! substitute for `docs/vera-trust-ring-fixture.md`'s dedicated ring/DKG
//! fixture, which proves this same shape end-to-end without a human in the
//! loop.
//!
//! Brought up as four more Compose services (`trust-keys-init`,
//! `trust-orbis-relay-key-init`, `trust-native-workers-init`, `trust`) on
//! the *same* project a caller's own [`VeraTestNetwork`] already created --
//! joining its bridge network, replaying its env var set (see
//! [`VeraTestNetwork::bring_up_services`]'s own doc comment for why that
//! replay matters), torn down by that same project's `Drop` impl. No new
//! low-level Compose plumbing: [`VeraTestNetwork`]'s already-generic
//! `build_service`/`bring_up_services`/`discover_endpoint` cover it. All
//! four containers are still required even with no admin traffic:
//! trust-api's native server unconditionally opens both relay keys from
//! the keyring and its worker-pool journals at startup, before any
//! request ever arrives.
//!
//! This driver's HTTP bearer-auth identity is a fixed, dedicated secp256k1
//! keypair of its own, unrelated to a caller's own delegation identity --
//! Trust's bearer-signature check (`middleware.verifyBearerTokenSignature`)
//! is a pure local signature verification against the DID's
//! self-certifying public key, with no on-chain lookup and no OpenPubkey
//! involvement, so any syntactically valid `did:key:`-style secp256k1 DID
//! works. Trust's own relay key (fixed, `[42; 32]`, matching trust-api's
//! own `native_gateway_ring_fixture_test.go`) is a separate identity
//! again, used only internally by Trust's own server process; this driver
//! never needs to grant it anything on-chain, since the Sign/PRE
//! passthrough route asserts no actor and needs no RelayGrant.
//!
//! The bearer JWS itself is hand-rolled (ES256K, matching
//! `internal/jws/bearer_token.go`'s `CreateSigningInput`/
//! `CreateJWSFromSignature` exactly -- verified byte-for-byte, including
//! the signature, against a real vector captured from trust-api's own
//! `auth.BearerTokenGenerator` and independently re-verified against its
//! own `middleware.verifyBearerTokenSignature`, during development), since
//! `orbis-sdk`/`vera-client` have no JOSE/JWS dependency to reuse.
//!
//! Sign/PRE ticket redemption needs no new code at all beyond routing:
//! `orbis_sdk::OrbisClient`'s existing `submit_sign_with_ticket_and_jwt`/
//! `submit_pre_with_ticket_and_jwt` already attach an arbitrary bearer
//! token as a plain gRPC `authorization` metadata header
//! (`authn::jwt_builder::add_auth_header`, which does no client-side
//! validation of the token's shape) -- passing this driver's bearer JWS as
//! that token, against this driver's own `redemption_endpoint()` instead of
//! a node's endpoint directly, is the entire change. Trust's own ticket
//! evidence requires no ACP and no RelayGrant for this half: it is a plain
//! gRPC passthrough to the configured Orbis node, gated only by Trust's own
//! HTTP auth on the call reaching it at all.

use crate::VeraTestNetwork;
use alloy_primitives::B256;
use base64::Engine as _;
use k256::ecdsa::{signature::Signer, Signature, SigningKey as Secp256k1SigningKey};
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vera_domain::ConsensusPublicKey;

/// Fixed relay identity -- same convention as trust-api's own
/// `native_gateway_ring_fixture_test.go` (`strings.Repeat("2a", 32)`).
/// Test-only key material, never used anywhere real material is kept.
const RELAY_PRIVATE_KEY_BYTE: u8 = 0x2a;
const RELAY_KEY_NAME: &str = "relay";
/// Fixed seed for Trust's *other* relay identity -- Ed25519, provisioned at
/// `instance.OrbisRelayKey` and used by `internal/orbis/client.go`'s
/// `Client.authorize` to mint the relay JWT backing native mode's
/// `/vera/v1/orbis/sign` (`internal/service/native_orbis_sign.go` in
/// trust-api) -- the same mechanism the legacy gateway profile's
/// `TrustService.StartOrbisSign` has always used, entirely separate from
/// the secp256k1 admin relay above. A distinct byte from
/// `RELAY_PRIVATE_KEY_BYTE`, matching
/// `vera_trust_gateway/mod.rs`'s own `[43; 32]` convention for this same
/// kind of test-fixture identity. Test-only key material, never used
/// anywhere real material is kept.
const ORBIS_RELAY_PRIVATE_KEY_BYTE: u8 = 0x2b;
/// openpubkey's own published demo Google OAuth client -- not a secret
/// (its client secret is public too; see `providers::GetDefaultGoogleOpOptions`
/// in `github.com/openpubkey/openpubkey@v0.28.0/providers/google.go`), and
/// what `trust-api-client auth`'s interactive Google sign-in uses by
/// default. Configuring this driver's `openpubkey.trusted_issuers` to match
/// lets a real human sign-in against this fixture's Trust instance verify,
/// producing a genuine `did:opk:...` actor -- needed for any relay-asserted
/// native command (`SetRelay`-granted or not) on top of this cluster.
const OPENPUBKEY_DEFAULT_GOOGLE_CLIENT_ID: &str =
    "206584157355-7cbe4s640tvm7naoludob4ut1emii7sf.apps.googleusercontent.com";
/// This driver's own dedicated HTTP bearer-auth identity -- see this
/// module's doc comment for why it need not be, and deliberately isn't,
/// a caller's own delegation identity.
const BEARER_PRIVATE_KEY_BYTE: u8 = 0x77;
const TRUST_HTTP_PORT: u16 = 8080;
/// A plaintext test-only passphrase for trust-api's own file-backed
/// keyrings (relay keys and native workers) -- not a secret worth
/// generating randomly, since the whole fixture is torn down with the
/// Compose project at the end of the run.
const KEYRING_PASSPHRASE: &str = "orbis-trust-gateway-fixture-passphrase";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn read_pinned_ref(file_name: &str) -> String {
    std::fs::read_to_string(workspace_root().join("docker").join(file_name))
        .unwrap_or_else(|error| panic!("read docker/{file_name}: {error}"))
        .trim()
        .to_string()
}

/// A running trust-api native gateway, for a caller's Compose network.
pub struct TrustGateway {
    base_url: String,
    bearer_signing_key: Secp256k1SigningKey,
    bearer_issuer_did: String,
    /// Backs the config/keyring/relay-key files bind-mounted into
    /// `trust-keys-init`/`trust` -- kept alive for this driver's whole
    /// lifetime, not dropped at the end of `start`, since those
    /// containers (and the keyring `trust-keys-init` wrote into it) outlive
    /// this constructor.
    _root: tempfile::TempDir,
}

impl TrustGateway {
    /// Writes Trust's config/keyring fixtures, brings up
    /// `trust-keys-init`/`trust-native-workers-init`/`trust`, and waits for
    /// the latter to answer its health route.
    pub async fn start(
        cluster: &VeraTestNetwork,
        trusted: &ConsensusPublicKey,
        genesis_root: B256,
    ) -> Self {
        let root = tempfile::Builder::new()
            .prefix("orbis-trust-")
            .tempdir()
            .unwrap();
        let keys_dir = root.path().join("keys");
        let data_dir = root.path().join("data");
        let workers_dir = root.path().join("native-workers");
        for dir in [&keys_dir, &data_dir, &workers_dir] {
            std::fs::create_dir_all(dir).unwrap();
            // `internal/keys/native.go`'s `OpenNativeStore` (for
            // `workers_dir`) only ever creates its directory itself when
            // one doesn't already exist, so a pre-existing one (this one)
            // must already be owner-only -- it never self-corrects an
            // existing directory's mode the way `internal/keys/manager.go`
            // does for `keys_dir`. Set unconditionally on all three for the
            // same reason `write_owner_only` sets it on files: cheap, and
            // one less divergent-by-accident mode to reason about.
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let passphrase_path = keys_dir.join("passphrase");
        write_owner_only(&passphrase_path, KEYRING_PASSPHRASE.as_bytes());
        let relay_key_path = root.path().join("relay-key-hex");
        write_owner_only(
            &relay_key_path,
            hex::encode([RELAY_PRIVATE_KEY_BYTE; 32]).as_bytes(),
        );
        let orbis_relay_key_path = root.path().join("orbis-relay-key-hex");
        write_owner_only(
            &orbis_relay_key_path,
            hex::encode([ORBIS_RELAY_PRIVATE_KEY_BYTE; 32]).as_bytes(),
        );

        let validator_endpoint = format!(
            "http://{}:{}",
            cluster.validator_service(0),
            cluster.validator_rpc_port()
        );
        let config_path = root.path().join("config.yaml");
        std::fs::write(
            &config_path,
            render_config_yaml(&RenderedConfig {
                native_endpoint: &validator_endpoint,
                trusted_key_hex: &hex::encode(commonware_codec::Encode::encode(trusted)),
                genesis_hex: &hex::encode(genesis_root),
                deployment: cluster.deployment(),
                orbis_grpc_addr: "node1:50051",
            }),
        )
        .unwrap();

        let image = ensure_trust_image();
        let owner = crate::bind_mount_user(root.path()).expect("trust fixture owner");
        let extra_env = [
            ("ORBIS_TRUST_IMAGE".to_string(), image),
            ("ORBIS_TRUST_USER".to_string(), owner),
            (
                "ORBIS_TRUST_CONFIG_FILE".to_string(),
                config_path.display().to_string(),
            ),
            (
                "ORBIS_TRUST_KEYS_DIR".to_string(),
                keys_dir.display().to_string(),
            ),
            (
                "ORBIS_TRUST_DATA_DIR".to_string(),
                data_dir.display().to_string(),
            ),
            (
                "ORBIS_TRUST_WORKERS_DIR".to_string(),
                workers_dir.display().to_string(),
            ),
            (
                "ORBIS_TRUST_RELAY_KEY_FILE".to_string(),
                relay_key_path.display().to_string(),
            ),
            (
                "ORBIS_TRUST_ORBIS_RELAY_KEY_FILE".to_string(),
                orbis_relay_key_path.display().to_string(),
            ),
        ];
        cluster.bring_up_services(
            &[
                "trust-keys-init",
                "trust-orbis-relay-key-init",
                "trust-native-workers-init",
                "trust",
            ],
            &extra_env,
        );

        // Docker publishes a container's port mapping as soon as it starts
        // (not once the app inside is ready), so this needs no retry loop,
        // matching every other service's own `discover_endpoint` call in
        // this codebase; the readiness wait below is a separate,
        // application-level concern.
        let base_url = cluster.discover_endpoint("trust", TRUST_HTTP_PORT);

        let http = reqwest::Client::new();
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if http
                    .get(format!("{base_url}/ready"))
                    .send()
                    .await
                    .is_ok_and(|response| response.status().is_success())
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("trust gateway never became ready at {base_url}"));

        let bearer_signing_key =
            Secp256k1SigningKey::from_slice(&[BEARER_PRIVATE_KEY_BYTE; 32]).unwrap();
        let bearer_issuer_did = vera_crypto::secp256k1::did_from_secp256k1_pubkey(
            bearer_signing_key.verifying_key().to_sec1_bytes().as_ref(),
        )
        .unwrap();

        Self {
            base_url,
            bearer_signing_key,
            bearer_issuer_did,
            _root: root,
        }
    }

    /// gRPC endpoint a ticket/evidence-redemption Sign/PRE call should
    /// connect to instead of a node's own endpoint -- Trust's own
    /// host-published HTTP port, which also serves cleartext h2c gRPC on
    /// the same listener.
    pub fn redemption_endpoint(&self) -> String {
        self.base_url.clone()
    }

    /// Canonical DID of Trust's own fixed relay signing key -- callable
    /// before `start` (the key is fixed, not chain-derived), and what a
    /// `RelayGrant.issuer` granting this driver's relay any on-chain scope
    /// must name. See this module's doc comment for why no relay-asserted
    /// native command works here without one.
    pub fn relay_did() -> String {
        let key = Secp256k1SigningKey::from_slice(&[RELAY_PRIVATE_KEY_BYTE; 32]).unwrap();
        vera_crypto::secp256k1::did_from_secp256k1_pubkey(
            key.verifying_key().to_sec1_bytes().as_ref(),
        )
        .unwrap()
    }

    /// Canonical DID of Trust's *other* fixed relay signing key -- the
    /// Ed25519 identity native mode's `/vera/v1/orbis/sign` signs with
    /// (see this module's const doc comment on
    /// `ORBIS_RELAY_PRIVATE_KEY_BYTE`). Callable before
    /// `start` for the same reason `relay_did` is: this key is fixed, not
    /// chain-derived. A ring must list this DID in its own
    /// `trusted_auth_relay_dids` before the node will accept a token Trust
    /// mints with it.
    ///
    /// Trust's `keys import ... ed25519` (and its own auto-generate path)
    /// both go through Cosmos SDK's `ed25519Algo.Generate`
    /// (`internal/keys/manager.go`), which is `GenPrivKeyFromSecret`:
    /// SHA-256 the given bytes, *then* use that as the Ed25519 seed -- it
    /// never treats an imported hex string as a literal seed. This SHA-256
    /// step has to be replayed here too, or this predicts the DID of a key
    /// Trust never actually has (confirmed by a live `/vera/v1/orbis/sign`
    /// call: without it, the node correctly rejects the relay JWT as an
    /// untrusted issuer, since the ring's `trusted_auth_relay_dids` then
    /// names a DID nothing signs with).
    pub fn orbis_relay_did() -> String {
        let seed = Sha256::digest([ORBIS_RELAY_PRIVATE_KEY_BYTE; 32]).into();
        authn::jwt_builder::JwtSigner::from_seed(seed).did_uri
    }

    /// A fresh short-lived bearer JWS, minted fresh per call (10-minute
    /// window, matching `jws.DefaultExpirationTime`) rather than cached --
    /// these calls are infrequent, so there is no reason to risk reusing a
    /// near-expired token.
    pub fn bearer_token(&self) -> String {
        mint_bearer_jws(&self.bearer_signing_key, &self.bearer_issuer_did, "")
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Builds a secp256k1 (ES256K) bearer JWS matching
/// `internal/jws/bearer_token.go`'s `CreateSigningInput`/
/// `CreateJWSFromSignature` exactly -- see this module's doc comment for
/// how this was verified against a real vector from trust-api's own code.
fn mint_bearer_jws(
    signing_key: &Secp256k1SigningKey,
    issuer_did: &str,
    authorized_account: &str,
) -> String {
    #[derive(serde::Serialize)]
    struct Claims<'a> {
        iss: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        authorized_account: &'a str,
        iat: i64,
        exp: i64,
    }
    let now = unix_now() as i64;
    let claims = Claims {
        iss: issuer_did,
        authorized_account,
        iat: now,
        exp: now + 600,
    };
    let header = br#"{"alg":"ES256K","typ":"JWT"}"#;
    let payload = serde_json::to_vec(&claims).unwrap();
    let signing_input = format!("{}.{}", b64(header), b64(&payload));
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&signature.to_bytes()))
}

struct RenderedConfig<'a> {
    native_endpoint: &'a str,
    trusted_key_hex: &'a str,
    genesis_hex: &'a str,
    deployment: u64,
    orbis_grpc_addr: &'a str,
}

fn render_config_yaml(config: &RenderedConfig<'_>) -> String {
    format!(
        r#"instance:
  id: 0
  count: 1
server:
  host: "0.0.0.0"
  port: 8080
  max_concurrent_requests: 128
  read_timeout: "15s"
  request_timeout: "45s"
  write_timeout: "60s"
  idle_timeout: "60s"
  cors_enabled: false
  trusted_proxies: []
native:
  enabled: true
  endpoint: "{native_endpoint}"
  trusted_key: "{trusted_key_hex}"
  genesis: "{genesis_hex}"
  deployment: {deployment}
  worker_dir: "/app/native-workers"
  passphrase_file: "/app/keys/passphrase"
  relay_key: "{relay_key_name}"
  grant_sequence: 0
keys:
  backend: "file"
  dir: "/app/keys"
  passphrase_file: "/app/keys/passphrase"
  default_key: "{relay_key_name}"
worker:
  pool_size: 1
  queue_size: 16
  worker_prefix: "worker"
auth:
  enabled: true
  require_signatures: true
  api_keys:
    enabled: false
  acp:
    enabled: false
  openpubkey:
    trusted_issuers:
      - issuer: "https://accounts.google.com"
        client_id: "{openpubkey_client_id}"
orbis:
  enabled: true
  grpc_addr: "{orbis_grpc_addr}"
store:
  mode: "embedded"
  schema_mode: "apply"
  data_dir: "/app/data"
  p2p:
    enabled: false
rate_limit:
  enabled: false
logging:
  level: "info"
  format: "json"
  output: "stdout"
metrics:
  enabled: false
"#,
        native_endpoint = config.native_endpoint,
        trusted_key_hex = config.trusted_key_hex,
        genesis_hex = config.genesis_hex,
        deployment = config.deployment,
        relay_key_name = RELAY_KEY_NAME,
        orbis_grpc_addr = config.orbis_grpc_addr,
        openpubkey_client_id = OPENPUBKEY_DEFAULT_GOOGLE_CLIENT_ID,
    )
}

fn write_owner_only(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Builds `orbis-trust:local` from trust-api's own `Dockerfile.native`,
/// unmodified, against a pinned remote git context -- see
/// `docker-compose-vera-integration-test.yml`'s own comment on the `trust`
/// service for why this happens here rather than in a `build:` block.
/// Skipped entirely when `ORBIS_TRUST_IMAGE` is already set (mirrors
/// `VeraNetworkAdapter`'s own `ORBIS_VERA_IMAGE` reuse convention) -- the
/// normal path for local iteration against an uncommitted trust-api
/// checkout: build it yourself and export `ORBIS_TRUST_IMAGE`.
///
/// Deliberately does *not* pass `--build-arg VERA_REVISION=...` to pin the
/// native verifier's own vera.rs checkout to this repo's own
/// `docker/VERA_REF`: that revision is an *internal* trust-api build
/// concern (`compat/vera-verifier/cargo.sh` hard-codes the one commit its
/// own patch/adapter are vetted against, independent of whatever revision
/// `Dockerfile.native`'s `VERA_REVISION` default names), not something
/// this driver should override. Confirmed empirically during development:
/// overriding it to this repo's `VERA_REF` broke `cargo.sh`'s own pinned-
/// revision check outright. The live cluster this gateway talks to over
/// gRPC/HTTP runs whatever vera.rs revision *this* repo pins instead --
/// a softer, wire-level compatibility concern a real end-to-end run
/// already exercises.
fn ensure_trust_image() -> String {
    if let Ok(image) = std::env::var("ORBIS_TRUST_IMAGE") {
        if !image.is_empty() {
            return image;
        }
    }
    let image = "orbis-trust:local".to_string();
    let trust_ref = read_pinned_ref("TRUST_REF");
    let context = format!("https://github.com/sourcenetwork/trust-api.git#{trust_ref}");
    let mut command = std::process::Command::new("docker");
    command.args(["build", "-f", "Dockerfile.native", "-t", &image]);
    if std::env::var_os("ORBIS_TRUST_GITHUB_TOKEN").is_some() {
        command.args(["--secret", "id=GIT_AUTH_TOKEN,env=ORBIS_TRUST_GITHUB_TOKEN"]);
    }
    command.arg(&context);
    let status = command
        .status()
        .expect("docker build for trust-api failed to start");
    assert!(
        status.success(),
        "docker build -f Dockerfile.native {context} failed -- set ORBIS_TRUST_GITHUB_TOKEN if \
         trust-api is private, or pre-build and export ORBIS_TRUST_IMAGE yourself"
    );
    image
}

//! zk-ticket-jwt reference application.
//!
//! Demonstrates `docs/zk-ticket-authorization.md`'s ZK ticket mechanism end
//! to end, against the same defra-verified-JWT scenario
//! `defra-orbis-jwt` already demonstrates for a plain bearer JWT — reusing
//! its `defra.rs`/`provision.rs` and DAC policy unchanged, since defra's
//! own JWT verification doesn't care how Orbis minted the token.
//!
//! What's actually different here, compared to `defra-orbis-jwt`: there is
//! no master-key grant and no agent identity at all. A ticket is a
//! single-use, anonymous delegation Alice (a target's owner) issues
//! entirely offline — the verified proof plus Bob's possession of the
//! ticket's own one-time key `t` *is* the complete authorization, with no
//! ACP round trip (`docs/zk-ticket-authorization.md`'s "ticket-authorized
//! requests skip ACP entirely," confirmed in this repo's own
//! `bin/orbis-node/src/tests/e2e/zk_ticket_sign_scenario.rs`). This app's
//! UI reflects that directly: section 1 ("Create a key derivation") is the
//! only master-key operation left; everything from "Configure ticket
//! auth" onward needs no admin key and no grant/revoke step.
//!
//! Issuance and redemption both run **in the browser**, through
//! `crates/zk-ticket/wasm`'s real, production WASM build (`configure`/
//! `issue_sign_ticket_request`/`finish_sign_ticket`/`build_redemption`) —
//! the first real browser integration of that crate anywhere in this repo
//! (see this app's own `README.md` for the one-time `wasm-pack` build step
//! this needs, and `web/pkg/`'s own absence from version control). Alice's
//! owner secret `k` and Bob's ticket key `t` are both generated and used
//! entirely client-side; this app's backend only ever sees their
//! non-secret derivatives (`k`'s commitment, `t`'s finished, request-bound
//! signature) — see `register_ticket_auth`/`redeem_sign` below.

mod defra;
mod provision;
mod trust_bearer;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::Parser;
use crypto::r#trait::{EncryptionProof, ThresholdSigner};
use crypto::{CryptoDeserialize, CryptoSerialize, GroupAffine, ScalarField, SignImpl};
use orbis_dev_cluster::native_admin;
use orbis_sdk::{OrbisClient, SdkError};
use orbis_zk_ticket_core::{PreTicketRestrictions, SignTicketRestrictions, ZkTicket};
use serde::{Deserialize, Serialize};
use tokio::process::{Child, Command};
use tower_http::services::ServeDir;
use vera_client::threshold_objects::EncryptedDocument;
use vera_client::VeraClient;

use defra::DefraClient;

/// Must match `orbis-dev-cluster`'s own seeded policy YAML exactly — see
/// `defra-orbis-jwt/policies/README.md`'s identical note. Only needed here
/// for creating a `KeyDerivation` object (`register_object`'s own
/// `resource` argument); ticket-authorized signing itself never checks
/// ACP, so there is no `signer` relation to grant/revoke in this app.
const RESOURCE: &str = "key";
const PERMISSION: &str = "sign";

/// The suite id and circuit version every `ZkTicketAuth` this app registers
/// declares — matches the committed, throwaway-but-working trusted setup
/// at `crates/zk-ticket/circuits/e2e-setup/` (see this crate's own
/// `verifying_key_hex` field below) and the identical constants
/// `bin/orbis-node/src/tests/e2e/zk_ticket_sign_scenario.rs` uses.
const ZK_SUITE_ID: &str = "groth16-bls12-381-v1";
const ZK_CIRCUIT_VERSION: u64 = 1;

#[derive(Parser, Debug, Clone)]
#[command(name = "zk-ticket-jwt")]
#[command(about = "ZK-ticket-authorized, defra-verified JWT reference application")]
struct Args {
    /// Address this server binds to.
    #[arg(long, default_value = "127.0.0.1:8789")]
    addr: String,
    /// orbis-node gRPC endpoint to forward ticket-authorized Sign requests
    /// to. Unused once `--trust-endpoint` is set (redemption goes there
    /// instead) -- defaulted, like its sibling example apps' own identical
    /// flag, so it's never actually mandatory in that mode.
    #[arg(long, env = "ORBIS_ENDPOINT", default_value = "http://127.0.0.1:50051")]
    orbis_endpoint: String,
    /// Chain RPC URL printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_RPC_URL")]
    rpc_url: String,
    /// Policy id printed by `orbis-dev-cluster -- up` — needed only for
    /// `register_object`'s own `policy_id` argument when creating a
    /// `KeyDerivation`.
    #[arg(long, env = "ORBIS_POLICY_ID")]
    policy_id: String,
    /// Ring id printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_RING_ID")]
    ring_id: String,
    /// Finalized ring public key (hex) printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_RING_PK")]
    ring_pk: String,
    /// Chain id printed by `orbis-dev-cluster -- up` — the `network_id` a
    /// ticket's grant is bound to (`orbis_zk_ticket_core::
    /// GrantAuthorizationStatement::network_id`), same value `passkey-sign`'s
    /// own `--chain-id` binds into its PRE reader-key transcript.
    #[arg(long, env = "ORBIS_CHAIN_ID")]
    chain_id: String,
    /// `aud` claim minted tokens carry — a real defradb node checks this
    /// against its own request `Host` header.
    #[arg(long, env = "DEFRA_AUDIENCE", default_value = "127.0.0.1:9182")]
    audience: String,
    /// Path to a built `defradb` binary — see `defra-orbis-jwt`'s own
    /// identical flag for how to build one.
    #[arg(
        long,
        env = "DEFRADB_BIN",
        default_value = "/Users/jesse/Desktop/source/defradb.rs/target/debug/defradb"
    )]
    defradb_bin: String,
    /// Optional trust-api native-gateway endpoint. When set, ticket
    /// redemption (`redeem_sign`/`redeem_pre`) routes through Trust's
    /// Sign/PRE passthrough instead of connecting to `--orbis-endpoint`
    /// directly -- see `trust_bearer.rs`'s own doc comment and this crate's
    /// README "Running against a live network through Trust" section.
    /// Admin calls (`create_derivation`/`register_ticket_auth`/
    /// `create_document`/`grant_bob_*_acp`) keep going directly through
    /// `--rpc-url`'s `VeraClient` regardless -- Trust's native passthrough
    /// has no relay-asserted path for those.
    #[arg(long, env = "ORBIS_TRUST_ENDPOINT")]
    trust_endpoint: Option<String>,
}

/// A key derivation this app has created, with the pubkey its signatures
/// actually verify against — see `defra-orbis-jwt`'s identical type for
/// the full `derive_pubkey` reasoning.
#[derive(Clone)]
struct DerivationInfo {
    name: String,
    derivation_id: String,
    derived_pk_hex: String,
    did: String,
}

struct AppState {
    orbis_endpoint: String,
    /// See `Args::trust_endpoint`'s own doc comment.
    trust_endpoint: Option<String>,
    trust_identity: trust_bearer::TrustIdentity,
    rpc_url: String,
    policy_id: String,
    ring_id: String,
    ring_pk_hex: String,
    chain_id: String,
    audience: String,
    derivations: Mutex<HashMap<String, DerivationInfo>>,
    /// PRE's own targets — a `DocumentPayload` object id per stored secret,
    /// parallel to `derivations` above. Created live through the UI's own
    /// "Store a secret" step (`create_document`), same "nothing pre-seeded"
    /// convention 1.4 settled on for derivations.
    documents: Mutex<HashMap<String, DocumentInfo>>,
    /// Hex-encoded raw bytes of `crates/zk-ticket/circuits/e2e-setup/
    /// verification_key.json`, embedded at compile time — every
    /// `ZkTicketAuth` this app registers declares this same verifying key,
    /// since the whole app shares one committed trusted setup. Confirmed
    /// elsewhere in this repo (`crates/zk-ticket/groth16`'s own verifier)
    /// to be the raw snarkjs JSON bytes, no transformation needed.
    verifying_key_hex: String,
    defra: DefraClient,
    /// Minted fresh for every grant/revoke ([`defra_owner_jwt`]) rather than
    /// once at startup — an owner JWT with a fixed TTL, reused for the
    /// whole process lifetime, expires out from under a long-running
    /// interactive session (confirmed by actually running this app for
    /// over an hour: `add relationship` started failing once the
    /// originally-minted token's 3600s TTL passed).
    defra_owner_identity: identity::RawIdentity,
    defra_setup: provision::DefraSetup,
    /// Ephemeral PRE reader keypairs the browser has asked this backend to
    /// generate ahead of time (via `prepare_pre_reader_key`) but not yet
    /// redeemed, keyed by a random, single-use `reader_key_id`. Exists only
    /// for `require_ticket_and_acp=true` PRE redemptions: the browser's own identity
    /// JWT has to commit to `rdr_pk` in its claims (`PreClaims` binds the
    /// JWT to the exact reader key used), which means the reader keypair
    /// — normally generated fresh, silently, inside `redeem_pre` itself —
    /// has to be generated and handed to the browser *first*, so it can
    /// sign against a known `rdr_pk`, then handed back to `redeem_pre` by
    /// this id. `require_ticket_and_acp=false` redemptions never touch this map.
    pre_reader_keys: Mutex<HashMap<String, (ScalarField, GroupAffine)>>,
}

struct DefraNode {
    child: Child,
    _rootdir: tempfile::TempDir,
}

async fn spawn_defradb(bin: &str, rootdir: &std::path::Path, url: &str) -> anyhow::Result<Child> {
    Command::new(bin)
        .env("DEFRA_KEYRING_SECRET", "zk-ticket-jwt-demo-secret")
        .arg("--rootdir")
        .arg(rootdir)
        .arg("--url")
        .arg(url)
        .arg("start")
        .arg("--document-acp-type")
        .arg("local")
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| anyhow::anyhow!("spawn defradb ({bin}): {e}"))
}

/// This crate's own directory, regardless of the working directory
/// `cargo run`/the built binary is invoked from — both `web/pkg/` and the
/// circuit directory below are served relative to this, not to whatever
/// directory happened to be current.
fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let addr = args.addr.clone();

    let rootdir = tempfile::tempdir().expect("create defradb temp rootdir");
    let child = spawn_defradb(&args.defradb_bin, rootdir.path(), &args.audience)
        .await
        .expect("spawn defradb — build it first, see README.md");
    let mut node = DefraNode {
        child,
        _rootdir: rootdir,
    };
    let defra = DefraClient::new(format!("http://{}", args.audience));
    println!("Waiting for defradb to become ready...");
    defra
        .wait_until_ready(Duration::from_secs(30))
        .await
        .expect("defradb did not become ready");

    let owner_private_key = defra_crypto::generate_ed25519().expect("generate defra owner key");
    let owner_identity =
        identity::RawIdentity::from_ed25519(owner_private_key).expect("build defra owner identity");
    let owner_jwt = String::from_utf8(
        identity::new_token(
            &owner_identity,
            Duration::from_secs(3600),
            Some(args.audience.clone()),
            None,
        )
        .expect("mint defra owner JWT"),
    )
    .expect("defra owner JWT is valid UTF-8");

    println!("Provisioning demo policy, schema, and documents on defradb...");
    let defra_setup = provision::provision(&defra, &owner_jwt)
        .await
        .expect("provision defradb demo data");
    println!(
        "Provisioned: policy_id={} account_doc_id={} note_doc_id={}",
        defra_setup.policy_id, defra_setup.account_doc_id, defra_setup.note_doc_id
    );

    let verifying_key_hex = hex::encode(include_bytes!(
        "../../../../crates/zk-ticket/circuits/e2e-setup/verification_key.json"
    ));

    let state = Arc::new(AppState {
        orbis_endpoint: args.orbis_endpoint,
        trust_endpoint: args.trust_endpoint,
        trust_identity: trust_bearer::TrustIdentity::generate(),
        rpc_url: args.rpc_url,
        policy_id: args.policy_id,
        ring_id: args.ring_id,
        ring_pk_hex: args.ring_pk,
        chain_id: args.chain_id,
        audience: args.audience,
        derivations: Mutex::new(HashMap::new()),
        documents: Mutex::new(HashMap::new()),
        verifying_key_hex,
        defra,
        defra_owner_identity: owner_identity,
        defra_setup,
        pre_reader_keys: Mutex::new(HashMap::new()),
    });

    let circuit_dir = manifest_dir().join("../../../crates/zk-ticket/circuits/e2e-setup");
    let pkg_dir = manifest_dir().join("web/pkg");

    let app = Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/api/config", get(config))
        .route(
            "/api/derivations",
            get(list_derivations).post(create_derivation),
        )
        .route(
            "/api/zk-ticket/register-commitment",
            post(register_ticket_auth),
        )
        .route("/api/zk-ticket/redeem-sign", post(redeem_sign))
        .route("/api/zk-ticket/grant-bob-sign", post(grant_bob_sign_acp))
        .route("/api/documents", get(list_documents).post(create_document))
        .route(
            "/api/zk-ticket/register-commitment-pre",
            post(register_document_ticket_auth),
        )
        .route("/api/zk-ticket/redeem-pre", post(redeem_pre))
        .route("/api/zk-ticket/grant-bob-pre", post(grant_bob_pre_acp))
        .route(
            "/api/zk-ticket/prepare-pre-reader-key",
            post(prepare_pre_reader_key),
        )
        .route("/api/verify", post(verify))
        .route("/api/defra/grant", post(defra_grant))
        .route("/api/defra/revoke", post(defra_revoke))
        .route("/api/defra/read", post(defra_read))
        .nest_service("/pkg", ServeDir::new(pkg_dir))
        .nest_service("/circuit", ServeDir::new(circuit_dir))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind HTTP listener");
    println!("zk-ticket-jwt reference app listening on {addr}");
    println!("Open http://{addr} in your browser.");

    tokio::select! {
        result = axum::serve(listener, app) => result.expect("serve"),
        _ = tokio::signal::ctrl_c() => {
            println!("Shutting down defradb...");
            let _ = node.child.kill().await;
        }
    }
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../web/index.html"))
}

async fn app_js() -> Response {
    (
        [("content-type", "application/javascript")],
        include_str!("../web/app.js"),
    )
        .into_response()
}

#[derive(Serialize)]
struct ConfigResponse {
    orbis_endpoint: String,
    trust_endpoint: Option<String>,
    rpc_url: String,
    policy_id: String,
    ring_id: String,
    ring_pk: String,
    network_id: String,
    audience: String,
    defra_policy_id: String,
    defra_account_doc_id: String,
    defra_note_doc_id: String,
}

async fn config(State(state): State<Arc<AppState>>) -> Json<ConfigResponse> {
    Json(ConfigResponse {
        orbis_endpoint: state.orbis_endpoint.clone(),
        trust_endpoint: state.trust_endpoint.clone(),
        rpc_url: state.rpc_url.clone(),
        policy_id: state.policy_id.clone(),
        ring_id: state.ring_id.clone(),
        ring_pk: state.ring_pk_hex.clone(),
        network_id: state.chain_id.clone(),
        audience: state.audience.clone(),
        defra_policy_id: state.defra_setup.policy_id.clone(),
        defra_account_doc_id: state.defra_setup.account_doc_id.clone(),
        defra_note_doc_id: state.defra_setup.note_doc_id.clone(),
    })
}

/// Identical to `defra-orbis-jwt`'s own `bls_did_key` — see that crate's
/// doc comment for the exact multicodec/multibase reasoning.
fn bls_did_key(pubkey: &[u8]) -> String {
    let mut prefixed = Vec::with_capacity(2 + pubkey.len());
    prefixed.extend_from_slice(&[0xea, 0x01]);
    prefixed.extend_from_slice(pubkey);
    format!("did:key:z{}", bs58::encode(&prefixed).into_string())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs()
}

/// Identical to `defra-orbis-jwt`'s own `derive_pubkey` — see that crate's
/// doc comment for why this is reimplemented here rather than reused from
/// `orbis_sdk::post_key_derivation`.
fn derive_pubkey(
    ring_pk_hex: &str,
    derivation: &str,
    policy_id: &str,
) -> Result<GroupAffine, ApiError> {
    let ring_pk_bytes = hex::decode(ring_pk_hex)
        .map_err(|e| ApiError::bad_request(format!("invalid ring_pk hex: {e}")))?;
    let ring_pk_point = GroupAffine::from_bytes(&ring_pk_bytes)
        .map_err(|e| ApiError::internal(format!("invalid ring_pk: {e}")))?;
    let metadata = SignImpl::encode_metadata(policy_id, RESOURCE, PERMISSION);
    SignImpl::derive_public_key(&ring_pk_point, derivation.as_bytes(), Some(&metadata))
        .map_err(|e| ApiError::internal(format!("failed to derive public key: {e}")))
}

#[derive(Deserialize)]
struct CreateDerivationRequest {
    name: Option<String>,
}

#[derive(Serialize, Clone)]
struct DerivationResponse {
    name: String,
    derivation_id: String,
    derived_pk_hex: String,
    did: String,
}

impl From<DerivationInfo> for DerivationResponse {
    fn from(info: DerivationInfo) -> Self {
        Self {
            name: info.name,
            derivation_id: info.derivation_id,
            derived_pk_hex: info.derived_pk_hex,
            did: info.did,
        }
    }
}

/// Creates a new Sign key derivation on the configured ring — a chain-admin
/// operation, with the master key, exactly `defra-orbis-jwt`'s own
/// identical handler. Nothing ticket-specific happens here yet: a fresh
/// derivation has no `ZkTicketAuth` configured until
/// [`register_ticket_auth`] runs against it.
async fn create_derivation(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDerivationRequest>,
) -> Result<Json<DerivationResponse>, ApiError> {
    let name = req
        .name
        .unwrap_or_else(|| format!("alice-ticket-key-{}", unix_now()));

    let derived_pk = derive_pubkey(&state.ring_pk_hex, &name, &state.policy_id)?;
    let derived_pk_bytes = derived_pk
        .to_bytes()
        .map_err(|e| ApiError::internal(format!("failed to serialize derived key: {e}")))?;
    let derived_pk_hex = hex::encode(&derived_pk_bytes);
    let did = bls_did_key(&derived_pk_bytes);

    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    let derivation_id = native_admin::register_key_derivation(
        &client,
        &keys,
        &state.ring_id,
        &name,
        &state.policy_id,
        RESOURCE,
        PERMISSION,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    native_admin::register_object(&client, &keys, &state.policy_id, RESOURCE, &derivation_id)
        .await
        .map_err(ApiError::from_anyhow)?;

    let info = DerivationInfo {
        name,
        derivation_id,
        derived_pk_hex,
        did,
    };
    state
        .derivations
        .lock()
        .expect("derivations mutex poisoned")
        .insert(info.derivation_id.clone(), info.clone());
    Ok(Json(info.into()))
}

async fn list_derivations(State(state): State<Arc<AppState>>) -> Json<Vec<DerivationResponse>> {
    let derivations = state
        .derivations
        .lock()
        .expect("derivations mutex poisoned");
    Json(derivations.values().cloned().map(Into::into).collect())
}

fn derivation_info(state: &AppState, derivation_id: &str) -> Result<DerivationInfo, ApiError> {
    state
        .derivations
        .lock()
        .expect("derivations mutex poisoned")
        .get(derivation_id)
        .cloned()
        .ok_or_else(|| ApiError::bad_request("unknown derivation_id — create one first"))
}

#[derive(Deserialize)]
struct RegisterTicketAuthRequest {
    derivation_id: String,
    /// Non-secret — Alice's owner secret `k` itself never leaves the
    /// browser (see `app.js`'s `configure` call).
    owner_secret_commitment_hex: String,
    /// Hex of the raw verifying-key JSON bytes, from Alice running her
    /// own trusted setup in-browser (`app.js`'s `runOwnTrustedSetup`)
    /// instead of reusing this app's shared default. `None` keeps the
    /// original behavior — every derivation registered against
    /// `state.verifying_key_hex`.
    verifying_key_hex: Option<String>,
    /// Opts this derivation into the `require_ticket_and_acp` security mode: a
    /// redemption against it must also carry and independently verify a
    /// second, ACP-resolvable identity alongside the ticket — see
    /// `orbis_zk_ticket_core::ZkTicketAuth::require_ticket_and_acp`'s own doc
    /// comment. Defaults to `false` (today's "ticket alone suffices")
    /// when the request omits it.
    #[serde(default)]
    require_ticket_and_acp: bool,
}

#[derive(Serialize)]
struct RegisterTicketAuthResponse {
    object_id: String,
    revision: u64,
}

/// Registers ticket-based authorization for `derivation_id` — a
/// master-key (chain-admin) operation, the ticket-flow counterpart of
/// `create_derivation` above. Always installs at revision 0 → 1 (this
/// demo never rotates): a derivation this app created has no existing
/// `ZkTicketAuth` yet, so `expected_revision: 0` is always correct here.
async fn register_ticket_auth(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterTicketAuthRequest>,
) -> Result<Json<RegisterTicketAuthResponse>, ApiError> {
    derivation_info(&state, &req.derivation_id)?;
    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    let verifying_key = req
        .verifying_key_hex
        .unwrap_or_else(|| state.verifying_key_hex.clone());
    let payload = vera_client::zk_ticket_auth::ZkTicketAuthPayload {
        owner_secret_commitment: req.owner_secret_commitment_hex,
        suite_id: ZK_SUITE_ID.to_string(),
        circuit_version: ZK_CIRCUIT_VERSION,
        verifying_key,
        proving_artifacts_digest: None,
        require_ticket_and_acp: req.require_ticket_and_acp,
    };
    // Must run *before* `set_zk_ticket_auth` below, not after: that call's
    // delegation token is never the object's literal owner (see
    // `native_admin::set_zk_ticket_auth`'s own doc comment) — `keys.actor`
    // only passes its authority check because this grant already put it
    // there. Signed directly by `keys.worker`, the object's actual
    // registered owner from `create_derivation`'s own `register_object`
    // call, so no delegation token — or prior permission — is needed here.
    native_admin::grant_relationship(
        &client,
        &keys,
        &state.policy_id,
        RESOURCE,
        &req.derivation_id,
        "zk_ticket_auth_updater",
        &keys.actor,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    native_admin::set_zk_ticket_auth(&client, &keys, &req.derivation_id, 0, payload)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(RegisterTicketAuthResponse {
        object_id: req.derivation_id,
        revision: 1,
    }))
}

/// A document this app has stored via [`native_admin::register_document`]
/// (see [`create_document`]'s own doc comment for why not the real
/// `StoreSecret` flow) — PRE's own counterpart to [`DerivationInfo`].
#[derive(Clone)]
struct DocumentInfo {
    name: String,
    object_id: String,
}

#[derive(Serialize, Clone)]
struct DocumentResponse {
    name: String,
    object_id: String,
}

impl From<DocumentInfo> for DocumentResponse {
    fn from(info: DocumentInfo) -> Self {
        Self {
            name: info.name,
            object_id: info.object_id,
        }
    }
}

#[derive(Deserialize)]
struct CreateDocumentRequest {
    name: Option<String>,
    /// Stored as-is (UTF-8 text) — this demo only ever round-trips text,
    /// so [`redeem_pre`] can hand the decrypted bytes straight back as a
    /// string with no separate encoding negotiated between the two ends.
    secret: String,
}

/// Encrypts `req.secret` for the ring locally (the same client-side
/// crypto the real production `StoreSecret` flow uses —
/// `orbis_sdk::crypto::prepare_secret`), then stores the result directly
/// via `native_admin::register_document` rather than
/// `OrbisClient::store_secret_with_jwt`'s gRPC call. Deliberate, not a
/// shortcut: the real `StoreSecret` flow always records the *serving
/// node's own* chain identity as the document's `creator` (see
/// `native_admin::register_document`'s own doc comment), which step 9's
/// `set_zk_ticket_auth` — signed by this app's own admin key — could then
/// never satisfy. Finally registers the resulting object id under ACP's
/// `document` resource with the master key — same two-step shape
/// `orbis-dev-cluster`'s own `store_sample_document`+`register_object`
/// already establishes. PRE's ticket path never uses ACP at all
/// (Finding 6), but keeping this step mirrors the already-verified
/// Sign-side `create_derivation` pattern exactly rather than guessing
/// it's safe to drop.
async fn create_document(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDocumentRequest>,
) -> Result<Json<DocumentResponse>, ApiError> {
    let name = req
        .name
        .unwrap_or_else(|| format!("alice-secret-{}", unix_now()));

    let prepared = orbis_sdk::prepare_secret(
        req.secret.as_bytes(),
        &state.ring_pk_hex,
        None,
        state.policy_id.clone(),
        "document".to_string(),
        "read".to_string(),
        None,
        None,
        None,
        None,
    )
    .map_err(ApiError::from_sdk_error)?;
    let encrypted_document_str = String::from_utf8(prepared.encrypted_document.clone())
        .map_err(|e| ApiError::bad_request(format!("encrypted document is not UTF-8: {e}")))?;
    let proof: String = EncryptionProof {
        challenge: prepared.challenge.clone(),
        response: prepared.response.clone(),
    }
    .try_into()
    .map_err(|e: crypto::error::CryptoError| {
        ApiError::bad_request(format!("serialize proof: {e}"))
    })?;
    let document = EncryptedDocument {
        ring_id: state.ring_id.clone(),
        document: encrypted_document_str,
        proof,
        policy_id: prepared.context.policy_id.clone(),
        resource: prepared.context.resource.clone(),
        permission: prepared.context.permission.clone(),
        tier: prepared.context.tier.clone(),
        timestamp: prepared.context.timestamp,
        pet_tag: None,
        pet_tag_proof: None,
    };

    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    let object_id = native_admin::register_document(&client, &keys, document)
        .await
        .map_err(ApiError::from_anyhow)?;
    native_admin::register_object(&client, &keys, &state.policy_id, "document", &object_id)
        .await
        .map_err(ApiError::from_anyhow)?;

    let info = DocumentInfo { name, object_id };
    state
        .documents
        .lock()
        .expect("documents mutex poisoned")
        .insert(info.object_id.clone(), info.clone());
    Ok(Json(info.into()))
}

async fn list_documents(State(state): State<Arc<AppState>>) -> Json<Vec<DocumentResponse>> {
    let documents = state.documents.lock().expect("documents mutex poisoned");
    Json(documents.values().cloned().map(Into::into).collect())
}

fn document_info(state: &AppState, object_id: &str) -> Result<DocumentInfo, ApiError> {
    state
        .documents
        .lock()
        .expect("documents mutex poisoned")
        .get(object_id)
        .cloned()
        .ok_or_else(|| ApiError::bad_request("unknown object_id — store a secret first"))
}

#[derive(Deserialize)]
struct RegisterDocumentTicketAuthRequest {
    object_id: String,
    /// Non-secret — see [`RegisterTicketAuthRequest`]'s identical field.
    owner_secret_commitment_hex: String,
    verifying_key_hex: Option<String>,
    /// See [`RegisterTicketAuthRequest::require_ticket_and_acp`]'s identical field.
    #[serde(default)]
    require_ticket_and_acp: bool,
}

/// PRE's counterpart to [`register_ticket_auth`] — identical in every
/// respect except looking the target up in `state.documents` instead of
/// `state.derivations`. Kept as its own small handler rather than a
/// generalized one, matching this app's own established "small duplicated
/// helper over a shared abstraction" convention (see e.g.
/// `crates/zk-ticket/wasm`'s `issue_sign_ticket_request`/
/// `issue_pre_ticket_request` pair).
async fn register_document_ticket_auth(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterDocumentTicketAuthRequest>,
) -> Result<Json<RegisterTicketAuthResponse>, ApiError> {
    document_info(&state, &req.object_id)?;
    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    let verifying_key = req
        .verifying_key_hex
        .unwrap_or_else(|| state.verifying_key_hex.clone());
    let payload = vera_client::zk_ticket_auth::ZkTicketAuthPayload {
        owner_secret_commitment: req.owner_secret_commitment_hex,
        suite_id: ZK_SUITE_ID.to_string(),
        circuit_version: ZK_CIRCUIT_VERSION,
        verifying_key,
        proving_artifacts_digest: None,
        require_ticket_and_acp: req.require_ticket_and_acp,
    };
    // See `register_ticket_auth`'s identical step (and its own doc
    // comment on why this must run first), just under the `document`
    // resource instead of `RESOURCE` ("key").
    native_admin::grant_relationship(
        &client,
        &keys,
        &state.policy_id,
        "document",
        &req.object_id,
        "zk_ticket_auth_updater",
        &keys.actor,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    native_admin::set_zk_ticket_auth(&client, &keys, &req.object_id, 0, payload)
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(RegisterTicketAuthResponse {
        object_id: req.object_id,
        revision: 1,
    }))
}

#[derive(Deserialize)]
struct GrantBobAcpRequest {
    object_id: String,
    /// `did:key:z...` for a fresh Ed25519 keypair Bob's browser just
    /// generated for itself — see `app.js`'s `mintBobIdentity`. Entirely
    /// independent of the ticket's own one-time key `t`: this is the
    /// "real, already-ACP-granted identity" `require_ticket_and_acp` demands
    /// alongside the ticket (see
    /// `orbis_zk_ticket_core::ZkTicketAuth::require_ticket_and_acp`'s doc comment),
    /// never the ticket's own non-ACP-resolvable pseudonym.
    bob_did: String,
}

#[derive(Serialize)]
struct GrantBobAcpResponse {
    object_id: String,
    bob_did: String,
}

/// Grants Bob's own did:key the `sign` relation on `object_id`'s `key`
/// resource — the normal ACP permission `authorize_sign_request` checks
/// for a non-ticket request, here granted to the *second* identity a
/// `require_ticket_and_acp=true` ticket demands alongside itself. Uses the master
/// key, same as every other admin operation in this app (this demo has
/// no separate "resource owner" identity of its own — see this file's own
/// `RESOURCE`/`PERMISSION` doc comment).
async fn grant_bob_sign_acp(
    State(state): State<Arc<AppState>>,
    Json(req): Json<GrantBobAcpRequest>,
) -> Result<Json<GrantBobAcpResponse>, ApiError> {
    derivation_info(&state, &req.object_id)?;
    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    // The policy's own relation name, not `PERMISSION` ("sign") — this
    // app's seeded policy (`orbis-dev-cluster`'s `COMBINED_POLICY_YAML`)
    // maps relation `signer` to permission `sign` on the `key` resource;
    // granting the permission name itself as if it were a relation would
    // silently create a relationship ACP's own policy never defined,
    // which `check_policy_access` would then never recognize either.
    const RELATION: &str = "signer";
    native_admin::grant_relationship(
        &client,
        &keys,
        &state.policy_id,
        RESOURCE,
        &req.object_id,
        RELATION,
        &req.bob_did,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    Ok(Json(GrantBobAcpResponse {
        object_id: req.object_id,
        bob_did: req.bob_did,
    }))
}

/// PRE's counterpart to [`grant_bob_sign_acp`] — identical except the
/// `document`/`reader`/`read` resource/relation/permission a stored
/// document's own policy uses (see `create_document`'s `prepare_secret`
/// call).
async fn grant_bob_pre_acp(
    State(state): State<Arc<AppState>>,
    Json(req): Json<GrantBobAcpRequest>,
) -> Result<Json<GrantBobAcpResponse>, ApiError> {
    document_info(&state, &req.object_id)?;
    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    native_admin::grant_relationship(
        &client,
        &keys,
        &state.policy_id,
        "document",
        &req.object_id,
        "reader",
        &req.bob_did,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    Ok(Json(GrantBobAcpResponse {
        object_id: req.object_id,
        bob_did: req.bob_did,
    }))
}

#[derive(Serialize)]
struct PrepareReaderKeyResponse {
    reader_key_id: String,
    rdr_pk_hex: String,
}

/// First half of a `require_ticket_and_acp=true` PRE redemption — see
/// `AppState::pre_reader_keys`'s own doc comment for why this round trip
/// has to happen before the browser can sign its identity JWT. A
/// `require_ticket_and_acp=false` redemption skips this entirely; `redeem_pre`
/// generates its reader keypair the usual way (internally, on the single
/// `submit_pre_with_ticket` call) in that case.
async fn prepare_pre_reader_key(
    State(state): State<Arc<AppState>>,
) -> Result<Json<PrepareReaderKeyResponse>, ApiError> {
    let (reader_sk, reader_pk) = crypto::helpers::generate_keypair()
        .map_err(|e| ApiError::internal(format!("generate reader keypair: {e}")))?;
    let reader_pk_bytes = CryptoSerialize::to_bytes(&reader_pk)
        .map_err(|e| ApiError::internal(format!("serialize reader public key: {e}")))?;
    let reader_key_id = format!("{:032x}", rand::random::<u128>());
    state
        .pre_reader_keys
        .lock()
        .expect("pre_reader_keys mutex poisoned")
        .insert(reader_key_id.clone(), (reader_sk, reader_pk));
    Ok(Json(PrepareReaderKeyResponse {
        reader_key_id,
        rdr_pk_hex: hex::encode(reader_pk_bytes),
    }))
}

#[derive(Deserialize)]
struct RedeemPreRequest {
    object_id: String,
    /// The complete ticket JSON `finish_pre_ticket` produced — exactly
    /// [`ZkTicket::to_wire_json`]'s own fields, plus `restrictions`
    /// alongside them (see that function's own doc comment for why
    /// `ZkTicket` itself has no field for restrictions at all).
    ticket: serde_json::Value,
    /// Same role as `RedeemSignRequest::bob_jwt` — present only when this
    /// document's registered `ZkTicketAuth` has `require_ticket_and_acp: true`.
    #[serde(default)]
    bob_jwt: Option<String>,
    /// The id `prepare_pre_reader_key` returned — required alongside
    /// `bob_jwt` (the reader keypair that call generated is what
    /// `bob_jwt`'s own claims committed to as `rdr_pk`; this redemption
    /// must reuse that exact keypair, not a fresh one).
    #[serde(default)]
    reader_key_id: Option<String>,
}

#[derive(Serialize)]
struct RedeemPreResponse {
    secret: String,
}

/// Unlike Sign's `redeem_sign`, this *does* go through
/// `orbis_sdk::OrbisClient` directly (per 2.3's own design) rather than a
/// raw tonic call — PRE redemption needs a fresh ephemeral reader keypair
/// generated for this one operation, independent of the ticket itself,
/// and the SDK already does exactly that internally; there is no
/// browser-side equivalent to reuse instead (PRE has no
/// `build_redemption`, per `crates/zk-ticket/wasm`'s own module doc
/// comment). `bob_jwt` picks which SDK method: plain
/// `submit_pre_with_ticket` when absent, `submit_pre_with_ticket_and_jwt`
/// when present (`require_ticket_and_acp=true`) to additionally attach it as this
/// request's bearer header.
async fn redeem_pre(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RedeemPreRequest>,
) -> Result<Json<RedeemPreResponse>, ApiError> {
    let restrictions: PreTicketRestrictions =
        serde_json::from_value(req.ticket.get("restrictions").cloned().ok_or_else(|| {
            ApiError::bad_request("ticket is missing its own restrictions field")
        })?)
        .map_err(|e| ApiError::bad_request(format!("invalid restrictions: {e}")))?;
    let ticket = ZkTicket::from_wire_json(&req.ticket)
        .map_err(|e| ApiError::bad_request(format!("invalid ticket: {e}")))?;

    let endpoint = state
        .trust_endpoint
        .clone()
        .unwrap_or_else(|| state.orbis_endpoint.clone());
    let client = OrbisClient::connect(endpoint)
        .await
        .map_err(ApiError::from_sdk_error)?;
    let plaintext = match &req.bob_jwt {
        Some(bob_jwt) => {
            let reader_key_id = req.reader_key_id.ok_or_else(|| {
                ApiError::bad_request("bob_jwt requires reader_key_id from prepare_pre_reader_key")
            })?;
            let reader_keypair = state
                .pre_reader_keys
                .lock()
                .expect("pre_reader_keys mutex poisoned")
                .remove(&reader_key_id)
                .ok_or_else(|| ApiError::bad_request("unknown or already-used reader_key_id"))?;
            client
                .submit_pre_with_ticket_and_jwt(
                    state.chain_id.clone(),
                    state.ring_pk_hex.clone(),
                    req.object_id,
                    None,
                    None,
                    None,
                    None,
                    &ticket,
                    restrictions,
                    bob_jwt,
                    Some(reader_keypair),
                )
                .await
        }
        // No `bob_jwt` (this demo's basic, non-`require_ticket_and_acp` redemption).
        // Routing through Trust still needs *some* bearer to satisfy its
        // `HTTPAuthMiddleware` -- see `trust_bearer.rs`'s doc comment --
        // so a self-signed one stands in; `submit_pre_with_ticket` (no
        // bearer at all) stays exactly as before when going direct to
        // orbis-node.
        None => match &state.trust_endpoint {
            Some(_) => {
                client
                    .submit_pre_with_ticket_and_jwt(
                        state.chain_id.clone(),
                        state.ring_pk_hex.clone(),
                        req.object_id,
                        None,
                        None,
                        None,
                        None,
                        &ticket,
                        restrictions,
                        &state.trust_identity.bearer_token(),
                        None,
                    )
                    .await
            }
            None => {
                client
                    .submit_pre_with_ticket(
                        state.chain_id.clone(),
                        state.ring_pk_hex.clone(),
                        req.object_id,
                        None,
                        None,
                        None,
                        None,
                        &ticket,
                        restrictions,
                    )
                    .await
            }
        },
    }
    .map_err(ApiError::from_sdk_error)?;
    let secret = String::from_utf8(plaintext)
        .map_err(|e| ApiError::internal(format!("decrypted secret is not valid UTF-8: {e}")))?;
    Ok(Json(RedeemPreResponse { secret }))
}

/// Mirrors `crates/zk-ticket/wasm`'s own `build_redemption` JSON output
/// field-for-field — see that function's doc comment. Deserializing
/// `restrictions` directly as [`SignTicketRestrictions`] (rather than a
/// bespoke wire struct) reuses the same type the WASM crate and
/// `orbis-zk-ticket-core` already define.
#[derive(Deserialize)]
struct ZkTicketAssertionRequest {
    ticket_id_hex: String,
    ticket_pubkey_hex: String,
    config_revision: u64,
    redemption_deadline: u64,
    nonce_hex: String,
    proof: serde_json::Value,
    redemption_tag_hex: String,
    ticket_signature_hex: String,
    restrictions: SignTicketRestrictions,
}

#[derive(Deserialize)]
struct RedeemSignRequest {
    derivation_id: String,
    /// Hex-encoded raw bytes of the exact JWS signing input (`base64url(header)
    /// + "." + base64url(claims)`) the browser built and fed into
    /// `build_redemption` — reused here verbatim to assemble the final JWT,
    /// exactly like `defra-orbis-jwt`'s own plain-JWT `sign` handler does
    /// with its own `signing_input`.
    message_hex: String,
    assertion: ZkTicketAssertionRequest,
    /// A self-signed JWT for Bob's own identity (see `app.js`'s
    /// `mintBobIdentity`), present only when this derivation's registered
    /// `ZkTicketAuth` has `require_ticket_and_acp: true` (see
    /// `RegisterTicketAuthRequest::require_ticket_and_acp`). Attached as this
    /// request's bearer header alongside the ticket, exactly like a
    /// normal JWT-authenticated request would carry it — never folded
    /// into the ticket assertion itself.
    #[serde(default)]
    bob_jwt: Option<String>,
}

#[derive(Serialize)]
struct DefraVerification {
    ok: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct RedeemSignResponse {
    jwt: String,
    defra_verification: DefraVerification,
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ApiError> {
    hex::decode(s).map_err(|e| ApiError::bad_request(format!("invalid hex: {e}")))
}

/// Forwards a browser-redeemed ticket to orbis-node as a raw
/// `StartSignRequest` — not through `orbis_sdk::OrbisClient::
/// submit_sign_with_ticket`, since that function rebuilds the ticket
/// assertion itself from a `ZkTicket`, redundant work `build_redemption`
/// already did in the browser (mirrors this repo's own e2e test pattern
/// for a hand-built `StartSignRequest`, `bin/orbis-node/src/tests/e2e/
/// zk_ticket_sign_scenario.rs::reject_message_swapped_evidence`). No
/// server-side state at all: unlike a WebAuthn/passkey challenge, a
/// ticket has no server-issued challenge to look up — the finished
/// assertion this route receives already *is* the complete evidence.
async fn redeem_sign(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RedeemSignRequest>,
) -> Result<Json<RedeemSignResponse>, ApiError> {
    let message = hex_decode(&req.message_hex)?;
    let signing_input = String::from_utf8(message.clone())
        .map_err(|e| ApiError::bad_request(format!("message is not valid UTF-8: {e}")))?;
    let assertion = req.assertion;
    let restrictions = assertion.restrictions;

    let zk_ticket_assertion = proto::v0::sign::ZkTicketAssertion {
        ticket_id: hex_decode(&assertion.ticket_id_hex)?,
        ticket_pubkey: hex_decode(&assertion.ticket_pubkey_hex)?,
        config_revision: assertion.config_revision,
        redemption_deadline: assertion.redemption_deadline,
        nonce: hex_decode(&assertion.nonce_hex)?,
        proof: serde_json::to_vec(&assertion.proof)
            .map_err(|e| ApiError::bad_request(format!("invalid proof: {e}")))?,
        redemption_tag: hex_decode(&assertion.redemption_tag_hex)?,
        ticket_signature: hex_decode(&assertion.ticket_signature_hex)?,
        restrictions: Some(proto::v0::sign::SignTicketRestrictions {
            allowed_audience: restrictions.allowed_audience,
            allowed_claims: restrictions
                .allowed_claims
                .into_iter()
                .map(|c| proto::v0::sign::ZkTicketClaimConstraint {
                    claim: c.claim,
                    value: c.value,
                })
                .collect(),
            max_jwt_lifetime_secs: restrictions.max_jwt_lifetime_secs,
            absolute_jwt_deadline: restrictions.absolute_jwt_deadline,
        }),
    };

    let endpoint = state
        .trust_endpoint
        .clone()
        .unwrap_or_else(|| state.orbis_endpoint.clone());
    let channel = tonic::transport::Channel::from_shared(endpoint)
        .map_err(|e| ApiError::internal(format!("invalid orbis/trust endpoint: {e}")))?
        .connect()
        .await
        .map_err(|e| ApiError::internal(format!("connect to orbis-node/trust: {e}")))?;
    let mut client = proto::v0::sign::sign_service_client::SignServiceClient::new(channel);
    let start_sign_request = proto::v0::sign::StartSignRequest {
        message,
        derivation_id: req.derivation_id,
        valid_window: None,
        webauthn_assertion: None,
        email_assertion: None,
        zk_ticket_assertion: Some(zk_ticket_assertion),
    };
    // `bob_jwt` rides as this request's ordinary bearer header, exactly
    // like a non-ticket request would carry one — see
    // `RedeemSignRequest::bob_jwt`'s own doc comment. When routing through
    // Trust and no `bob_jwt` was supplied, a self-signed bearer fills in
    // instead -- Trust's `HTTPAuthMiddleware` requires some credential on
    // every request even though the node never consults it for this
    // ticket's own authorization (see `trust_bearer.rs`'s doc comment).
    let bearer = match (&req.bob_jwt, &state.trust_endpoint) {
        (Some(jwt), _) => Some(jwt.clone()),
        (None, Some(_)) => Some(state.trust_identity.bearer_token()),
        (None, None) => None,
    };
    let tonic_request = match &bearer {
        Some(token) => authn::create_authenticated_request(start_sign_request, token)
            .map_err(|e| ApiError::bad_request(format!("invalid bearer: {e}")))?,
        None => tonic::Request::new(start_sign_request),
    };
    let response = client
        .start_sign(tonic_request)
        .await
        .map_err(ApiError::from_tonic_status)?
        .into_inner();

    let signature = hex::decode(&response.signature)
        .map_err(|e| ApiError::internal(format!("invalid signature hex from Orbis: {e}")))?;
    let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
    let defra_verification = verify_with_defra(&jwt, &state.audience);
    Ok(Json(RedeemSignResponse {
        jwt,
        defra_verification,
    }))
}

/// Identical to `defra-orbis-jwt`'s own `verify_with_defra` — see that
/// crate's doc comment.
fn verify_with_defra(jwt: &str, audience: &str) -> DefraVerification {
    match identity::from_token(jwt.as_bytes()) {
        Ok(token_identity) => match identity::verify_auth_token(&token_identity, audience) {
            Ok(()) => DefraVerification {
                ok: true,
                error: None,
            },
            Err(e) => DefraVerification {
                ok: false,
                error: Some(e.to_string()),
            },
        },
        Err(e) => DefraVerification {
            ok: false,
            error: Some(e.to_string()),
        },
    }
}

#[derive(Deserialize)]
struct VerifyRequest {
    jwt: String,
    audience: Option<String>,
}

async fn verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Json<DefraVerification> {
    let audience = req.audience.unwrap_or_else(|| state.audience.clone());
    Json(verify_with_defra(&req.jwt, &audience))
}

#[derive(Deserialize)]
struct DefraRelationshipRequest {
    derivation_id: String,
}

#[derive(Serialize)]
struct DefraRelationshipResponse {
    actor_did: String,
}

/// Mints a fresh, short-lived defra owner JWT for one admin call — never
/// cached, so this app can stay open indefinitely without an owner
/// operation starting to fail once a stale token's TTL passes.
fn fresh_owner_jwt(state: &AppState) -> Result<String, ApiError> {
    let token = identity::new_token(
        &state.defra_owner_identity,
        Duration::from_secs(300),
        Some(state.audience.clone()),
        None,
    )
    .map_err(|e| ApiError::internal(format!("mint defra owner JWT: {e}")))?;
    String::from_utf8(token)
        .map_err(|e| ApiError::internal(format!("defra owner JWT is valid UTF-8: {e}")))
}

async fn defra_grant(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DefraRelationshipRequest>,
) -> Result<Json<DefraRelationshipResponse>, ApiError> {
    let info = derivation_info(&state, &req.derivation_id)?;
    let owner_jwt = fresh_owner_jwt(&state)?;
    state
        .defra
        .add_relationship(
            &owner_jwt,
            provision::ACCOUNT_COLLECTION,
            &state.defra_setup.account_doc_id,
            "reader",
            &info.did,
        )
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(DefraRelationshipResponse {
        actor_did: info.did,
    }))
}

async fn defra_revoke(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DefraRelationshipRequest>,
) -> Result<Json<DefraRelationshipResponse>, ApiError> {
    let info = derivation_info(&state, &req.derivation_id)?;
    let owner_jwt = fresh_owner_jwt(&state)?;
    state
        .defra
        .delete_relationship(
            &owner_jwt,
            provision::ACCOUNT_COLLECTION,
            &state.defra_setup.account_doc_id,
            "reader",
            &info.did,
        )
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(DefraRelationshipResponse {
        actor_did: info.did,
    }))
}

#[derive(Deserialize)]
struct DefraReadRequest {
    jwt: String,
}

#[derive(Serialize)]
struct DefraReadResponse {
    status: u16,
    body: serde_json::Value,
}

async fn defra_read(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DefraReadRequest>,
) -> Result<Json<DefraReadResponse>, ApiError> {
    let (status, body) = state
        .defra
        .get_document(
            Some(&req.jwt),
            provision::NOTE_COLLECTION,
            &state.defra_setup.note_doc_id,
        )
        .await
        .map_err(ApiError::from_anyhow)?;
    Ok(Json(DefraReadResponse { status, body }))
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }

    /// `anyhow::Error`'s own `Display` prints only the outermost
    /// `.context(...)` layer, not the underlying cause — confirmed by a
    /// real failure during manual testing surfacing only "add
    /// relationship" with the actual "defradb returned 401: ..." detail
    /// silently dropped. Joins the full `.chain()` instead.
    fn from_anyhow(error: anyhow::Error) -> Self {
        let message = error
            .chain()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(": ");
        Self::internal(message)
    }

    /// Classifies a raw gRPC error from orbis-node — same mapping
    /// `defra-orbis-jwt`/`passkey-sign`'s own `ApiError::from_sdk_error`
    /// uses for the SDK's equivalent error type: a rejection (an invalid
    /// proof, an expired/already-spent ticket) maps to 403, anything else
    /// transport-shaped to 502.
    fn from_tonic_status(status: tonic::Status) -> Self {
        let http_status = match status.code() {
            tonic::Code::Unauthenticated | tonic::Code::PermissionDenied => StatusCode::FORBIDDEN,
            _ => StatusCode::BAD_GATEWAY,
        };
        Self {
            status: http_status,
            message: status.message().to_string(),
        }
    }

    /// Classifies an `orbis_sdk::SdkError` — identical mapping to
    /// `defra-orbis-jwt`/`passkey-sign`'s own `ApiError::from_sdk_error`,
    /// used here for PRE's `OrbisClient`-mediated calls
    /// (`create_document`/`redeem_pre`), the one place this app goes
    /// through the SDK's own client instead of a raw tonic call.
    fn from_sdk_error(error: SdkError) -> Self {
        match error {
            SdkError::Transport(status) => {
                let http_status = match status.code() {
                    tonic::Code::Unauthenticated | tonic::Code::PermissionDenied => {
                        StatusCode::FORBIDDEN
                    }
                    _ => StatusCode::BAD_GATEWAY,
                };
                Self {
                    status: http_status,
                    message: status.message().to_string(),
                }
            }
            SdkError::Connect { .. } | SdkError::Rejected(_) => Self {
                status: StatusCode::BAD_GATEWAY,
                message: error.to_string(),
            },
            _ => Self::bad_request(error.to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

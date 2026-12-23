//! defra-orbis-jwt reference application.
//!
//! Demonstrates Orbis authorizing access to a DefraDB-shaped resource
//! without being in the request hot path: create a key derivation, sign a
//! JWT with it (one Orbis round trip), then reuse that JWT directly against
//! a database for as long as it stays valid — no further Orbis or ACP
//! round trip per request. Grant/revoke of *who* may mint such a JWT for a
//! given derivation happens through a separate master key (this cluster's
//! fixed chain-admin identity, `orbis_dev_cluster::native_admin`), never
//! through the agent identity doing the signing.
//!
//! The minted token's signature is Orbis's own BLS12-381 threshold
//! signature over the token's `header.payload`, self-certifying via an
//! ordinary `did:key:` — the exact shape defradb.rs's `identity` crate was
//! patched (earlier this session) to verify with no changes to its HTTP
//! layer. This app proves that in-process: `/api/sign`'s response and the
//! standalone `/api/verify` endpoint both call that crate's own
//! `from_token`/`verify_auth_token` directly, against the real code, not a
//! reimplementation.

mod defra;
mod provision;
mod trust_bearer;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use clap::Parser;
use crypto::r#trait::ThresholdSigner;
use crypto::{CryptoDeserialize, CryptoSerialize, GroupAffine, SignImpl};
use orbis_dev_cluster::native_admin;
use orbis_sdk::{InMemoryEd25519Signer, JwtIdentitySigner, OrbisClient, SdkError};
use serde::{Deserialize, Serialize};
use tokio::process::{Child, Command};
use vera_client::VeraClient;

use defra::DefraClient;

/// Must match `orbis-dev-cluster`'s own seeded policy YAML exactly — not
/// user-configurable, since any other resource/permission/relation name
/// has no matching ACP rule and would always deny.
const RESOURCE: &str = "key";
const PERMISSION: &str = "sign";
const RELATION: &str = "signer";

#[derive(Parser, Debug, Clone)]
#[command(name = "defra-orbis-jwt")]
#[command(about = "Orbis-authorized, defra-verified JWT reference application")]
struct Args {
    /// Address this server binds to.
    #[arg(long, default_value = "127.0.0.1:8788")]
    addr: String,
    /// orbis-node gRPC endpoint to forward Sign requests to. Unused, and
    /// safe to leave at its default, once `--trust-endpoint` is set --
    /// see that flag's own doc comment.
    #[arg(long, env = "ORBIS_ENDPOINT", default_value = "http://127.0.0.1:50051")]
    orbis_endpoint: String,
    /// Optional trust-api native-gateway endpoint. When set, [`sign`] calls
    /// Trust's own `/vera/v1/orbis/sign` instead of connecting to
    /// `--orbis-endpoint` directly: the agent authenticates to Trust with a
    /// short-lived bearer ([`trust_bearer`]) and Trust mints the relay JWT
    /// the node actually checks ACP against -- see trust-api's
    /// `docs/native-deployment.md` ("Route scope") and this crate's README.
    /// This exercises Trust's existing, general-purpose Sign/PRE mechanism
    /// as-is; nothing about it was added for this app.
    #[arg(long, env = "ORBIS_TRUST_ENDPOINT")]
    trust_endpoint: Option<String>,
    /// Chain RPC URL printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_RPC_URL")]
    rpc_url: String,
    /// Policy id printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_POLICY_ID")]
    policy_id: String,
    /// Ring id printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_RING_ID")]
    ring_id: String,
    /// Finalized ring public key (hex) printed by `orbis-dev-cluster -- up`.
    #[arg(long, env = "ORBIS_RING_PK")]
    ring_pk: String,
    /// `aud` claim minted tokens carry — a real defradb node checks this
    /// against its own request `Host` header, so this should match
    /// whatever host:port you intend to test the token against.
    #[arg(long, env = "DEFRA_AUDIENCE", default_value = "127.0.0.1:9181")]
    audience: String,
    /// Path to a built `defradb` binary (from the sibling defradb.rs
    /// checkout's `cli` package) — spawned as a child process on startup,
    /// torn down with this app. Build it once with `cargo build -p cli`
    /// from that repo's root.
    #[arg(
        long,
        env = "DEFRADB_BIN",
        default_value = "/Users/jesse/Desktop/source/defradb.rs/target/debug/defradb"
    )]
    defradb_bin: String,
}

/// A key derivation this app has created, with the pubkey its signatures
/// actually verify against — see [`derive_pubkey`]'s own doc comment.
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
    rpc_url: String,
    policy_id: String,
    ring_id: String,
    ring_pk_hex: String,
    audience: String,
    /// A demo-only in-memory catalog of derivations this process has
    /// created, keyed by derivation id — not persisted, same convention as
    /// passkey-sign's `pending_sign`/`pending_pre` maps. Lets the frontend
    /// list derivations by name instead of re-pasting hex ids/pubkeys.
    derivations: Mutex<HashMap<String, DerivationInfo>>,
    defra: DefraClient,
    /// Bearer token for a freshly generated, process-local Ed25519 identity
    /// — the "defra owner," distinct from Orbis's own master key. Owns the
    /// `Account`/`Note` documents `provision::provision` creates, and is
    /// the only identity allowed to manage their relationships (DAC's
    /// `manages` rule: "the owner may always [manage], and nobody else
    /// may" for a relation with no explicit `manages` grant).
    defra_owner_jwt: String,
    defra_setup: provision::DefraSetup,
}

/// Holds the spawned `defradb` child alive for this process's lifetime,
/// and its rootdir — a fresh temp directory each run, so `provision::provision`
/// never has to handle "already provisioned" from a previous run. Killed
/// explicitly on Ctrl-C (see `main`), not just relied on `kill_on_drop` for:
/// a bare SIGINT terminates this process directly, with no unwind, so
/// nothing's `Drop` impl would otherwise run.
struct DefraNode {
    child: Child,
    _rootdir: tempfile::TempDir,
}

async fn spawn_defradb(bin: &str, rootdir: &Path, url: &str) -> anyhow::Result<Child> {
    Command::new(bin)
        // A fixed demo value — defradb's own file keyring (unrelated to
        // this app's own Orbis/defra-owner identities) refuses to start
        // without one set. The data directory is fresh every run, so
        // there's nothing persisted under it to protect across restarts.
        .env("DEFRA_KEYRING_SECRET", "defra-orbis-jwt-demo-secret")
        .arg("--rootdir")
        .arg(rootdir)
        // Bare `host:port`, not a URL with scheme — unlike `client` mode's
        // own `--url` (which connects out and so does want a scheme),
        // `start` binds to this as a plain socket address and rejects a
        // `http://` prefix with "invalid socket address syntax".
        .arg("--url")
        .arg(url)
        .arg("start")
        .arg("--document-acp-type")
        .arg("local")
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| anyhow::anyhow!("spawn defradb ({bin}): {e}"))
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let addr = args.addr.clone();

    let rootdir = tempfile::tempdir().expect("create defradb temp rootdir");
    let child = spawn_defradb(&args.defradb_bin, rootdir.path(), &args.audience)
        .await
        .expect("spawn defradb — build it first with `cargo build -p cli` in defradb.rs");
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

    // A fresh, process-local identity each run — the data directory is
    // also fresh each run (a temp dir), so there's never a previous
    // owner's documents to reconcile with.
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

    let state = Arc::new(AppState {
        orbis_endpoint: args.orbis_endpoint,
        trust_endpoint: args.trust_endpoint,
        rpc_url: args.rpc_url,
        policy_id: args.policy_id,
        ring_id: args.ring_id,
        ring_pk_hex: args.ring_pk,
        audience: args.audience,
        derivations: Mutex::new(HashMap::new()),
        defra,
        defra_owner_jwt: owner_jwt,
        defra_setup,
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/api/config", get(config))
        .route(
            "/api/derivations",
            get(list_derivations).post(create_derivation),
        )
        .route("/api/agents/did", post(agent_did))
        .route("/api/grant", post(grant))
        .route("/api/revoke", post(revoke))
        .route("/api/sign", post(sign))
        .route("/api/verify", post(verify))
        .route("/api/defra/grant", post(defra_grant))
        .route("/api/defra/revoke", post(defra_revoke))
        .route("/api/defra/read", post(defra_read))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind HTTP listener");
    println!("defra-orbis-jwt reference app listening on {addr}");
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
    rpc_url: String,
    policy_id: String,
    ring_id: String,
    ring_pk: String,
    audience: String,
    defra_policy_id: String,
    defra_account_doc_id: String,
    defra_note_doc_id: String,
}

async fn config(State(state): State<Arc<AppState>>) -> Json<ConfigResponse> {
    Json(ConfigResponse {
        orbis_endpoint: state.orbis_endpoint.clone(),
        rpc_url: state.rpc_url.clone(),
        policy_id: state.policy_id.clone(),
        ring_id: state.ring_id.clone(),
        ring_pk: state.ring_pk_hex.clone(),
        audience: state.audience.clone(),
        defra_policy_id: state.defra_setup.policy_id.clone(),
        defra_account_doc_id: state.defra_setup.account_doc_id.clone(),
        defra_note_doc_id: state.defra_setup.note_doc_id.clone(),
    })
}

/// `did:key:` encoding for a BLS12-381 G1 public key — multicodec `0xea`
/// varint-encoded as `[0xea, 0x01]`, multibase base58btc with a `z` prefix.
/// Matches defradb.rs's own `crypto::create_did_key(KeyType::Bls12381,
/// ...)` byte-for-byte (confirmed by reading that function directly), so a
/// token minted here resolves to the identical DID that crate's
/// `identity::from_token` independently derives from `sub`. Same shape as
/// `orbis_sdk::secp256k1_pubkey_to_did`'s existing `[0xe7, 0x01]` prefix,
/// just BLS12-381's codec instead of secp256k1's.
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

/// Computes the public key a `Sign` request against `derivation` (scoped to
/// `policy_id`/`resource`/`permission`) actually produces signatures
/// under — a real, distinct key from the ring's own raw one, not just an
/// ACP label (confirmed by reading `bin/orbis-node/src/sign/v0/coordinator/
/// {handlers.rs,rounds/signing.rs}`'s derivation-resolution path). Same
/// three calls `orbis_sdk::post_key_derivation` makes for the Cosmos
/// backend; reimplemented directly here since that function's own
/// chain-write half is Cosmos/`vera_go`-bulletin-specific and doesn't work
/// against a native/Vera cluster, but the underlying math
/// (`crypto::r#trait::ThresholdSigner`) is backend-agnostic.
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
/// operation, done with the master key
/// (`orbis_dev_cluster::native_admin::derive_admin_keys`), never the agent
/// identity that will later sign with it.
async fn create_derivation(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDerivationRequest>,
) -> Result<Json<DerivationResponse>, ApiError> {
    let name = req
        .name
        .unwrap_or_else(|| format!("agent-key-{}", unix_now()));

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
struct AgentDidRequest {
    agent_name: String,
}

#[derive(Serialize)]
struct AgentDidResponse {
    did: String,
}

/// A pure function of `agent_name` — the same low-security dev/test
/// identity convenience `orbis_sdk::reader_did_from_seed`/`cli-tool`'s
/// `--reader-did-pk` already use, so entering the same name always
/// resolves to the same agent identity, with no keypair to generate, hold,
/// or round-trip through the browser.
async fn agent_did(Json(req): Json<AgentDidRequest>) -> Json<AgentDidResponse> {
    let signer = InMemoryEd25519Signer::from_seed_str(&req.agent_name);
    Json(AgentDidResponse {
        did: signer.did().to_string(),
    })
}

#[derive(Deserialize)]
struct RelationshipRequest {
    derivation_id: String,
    agent_name: String,
}

#[derive(Serialize)]
struct RelationshipResponse {
    agent_did: String,
}

/// Grants `signer` on `derivation_id` to the named agent — a master-key
/// (chain-admin) operation, exactly `orbis-dev-cluster -- grant` but called
/// in-process instead of from a separate terminal.
async fn grant(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RelationshipRequest>,
) -> Result<Json<RelationshipResponse>, ApiError> {
    let agent_did = InMemoryEd25519Signer::from_seed_str(&req.agent_name)
        .did()
        .to_string();
    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    native_admin::grant_relationship(
        &client,
        &keys,
        &state.policy_id,
        RESOURCE,
        &req.derivation_id,
        RELATION,
        &agent_did,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    Ok(Json(RelationshipResponse { agent_did }))
}

/// Revokes `signer` on `derivation_id` from the named agent — same master
/// key as [`grant`], the asymmetric native-chain counterpart
/// (`native_delete_relationship`, not a "set relation to false").
async fn revoke(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RelationshipRequest>,
) -> Result<Json<RelationshipResponse>, ApiError> {
    let agent_did = InMemoryEd25519Signer::from_seed_str(&req.agent_name)
        .did()
        .to_string();
    let client = VeraClient::new(state.rpc_url.clone());
    let keys = native_admin::derive_admin_keys(&client)
        .await
        .map_err(ApiError::from_anyhow)?;
    native_admin::revoke_relationship(
        &client,
        &keys,
        &state.policy_id,
        RESOURCE,
        &req.derivation_id,
        RELATION,
        &agent_did,
    )
    .await
    .map_err(ApiError::from_anyhow)?;
    Ok(Json(RelationshipResponse { agent_did }))
}

#[derive(Deserialize)]
struct DefraRelationshipRequest {
    derivation_id: String,
}

#[derive(Serialize)]
struct DefraRelationshipResponse {
    actor_did: String,
}

/// Grants `reader` on the shared `Account` object to `derivation_id`'s own
/// DID — the identity every successful [`sign`] against that derivation
/// asserts to defra, regardless of which agent requested it. This is the
/// "grant/revoke access to everything" lever from `policies/README.md`'s
/// `parent->read` pattern: one relationship on `Account`, not one per
/// `Note`. Done with the defra owner identity ([`AppState::defra_owner_jwt`]),
/// a separate master key from Orbis's own, never the agent.
async fn defra_grant(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DefraRelationshipRequest>,
) -> Result<Json<DefraRelationshipResponse>, ApiError> {
    let info = derivation_info(&state, &req.derivation_id)?;
    state
        .defra
        .add_relationship(
            &state.defra_owner_jwt,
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

/// Revokes [`defra_grant`]'s relationship — takes effect on defra's very
/// next request, independent of whether any already-minted JWT for this
/// derivation is still unexpired. This is the real-time revocation lever
/// Orbis's own stateless JWTs don't have on their own.
async fn defra_revoke(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DefraRelationshipRequest>,
) -> Result<Json<DefraRelationshipResponse>, ApiError> {
    let info = derivation_info(&state, &req.derivation_id)?;
    state
        .defra
        .delete_relationship(
            &state.defra_owner_jwt,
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

/// Reads the shared `Note` document from the real defradb node, presenting
/// `jwt` (an Orbis-minted token from [`sign`]) as the bearer credential —
/// the actual point of this whole app: defra verifies the BLS signature
/// and checks ACP itself, with no Orbis round trip here at all. Returns
/// whatever status/body defra gives back, success or ACP denial alike —
/// both are valid demo outcomes, not Rust errors.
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

#[derive(Deserialize)]
struct SignRequest {
    derivation_id: String,
    agent_name: String,
}

#[derive(Serialize)]
struct DefraVerification {
    ok: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct SignResponse {
    jwt: String,
    claims: serde_json::Value,
    defra_verification: DefraVerification,
}

/// Mints a JWT authorized by one Orbis threshold-signing round trip: the
/// agent identity (its own JWT, authenticated to Orbis, distinct from the
/// master key) requests a signature over this token's own
/// `header.payload`. The ring independently checks ACP for `signer` on
/// `derivation_id` before contributing — denied unless [`grant`] already
/// ran for this exact agent. The result is handed back as a complete,
/// self-contained bearer token: everything after this call is local
/// verification, no further Orbis round trip.
async fn sign(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SignRequest>,
) -> Result<Json<SignResponse>, ApiError> {
    let info = derivation_info(&state, &req.derivation_id)?;

    let now = unix_now();
    let claims = serde_json::json!({
        "sub": info.derived_pk_hex,
        "iss": info.did,
        "exp": now + 3600,
        "nbf": now,
        "iat": now,
        "aud": [state.audience.clone()],
        "key_type": "bls12381",
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"BLS_AUG_V1","typ":"JWT"}"#);
    let claims_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&claims)
            .map_err(|e| ApiError::internal(format!("encode claims: {e}")))?,
    );
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signer = InMemoryEd25519Signer::from_seed_str(&req.agent_name);
    let signature_hex = match &state.trust_endpoint {
        Some(trust_endpoint) => {
            sign_via_trust(trust_endpoint, &signer, &signing_input, &req.derivation_id).await?
        }
        None => {
            let client = OrbisClient::connect(state.orbis_endpoint.clone())
                .await
                .map_err(ApiError::from_sdk_error)?;
            let result = client
                .submit_sign_with_jwt(
                    signing_input.clone().into_bytes(),
                    req.derivation_id,
                    &signer,
                    None,
                    None,
                )
                .await
                .map_err(ApiError::from_sdk_error)?;
            result.signature
        }
    };

    let signature = hex::decode(&signature_hex)
        .map_err(|e| ApiError::internal(format!("invalid signature hex from Orbis: {e}")))?;
    let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
    let defra_verification = verify_with_defra(&jwt, &state.audience);

    Ok(Json(SignResponse {
        jwt,
        claims,
        defra_verification,
    }))
}

/// Sends `signing_input`'s Sign request through trust-api's existing
/// `/vera/v1/orbis/sign` instead of connecting to the node directly: an
/// authenticated Trust caller may already start signing as itself with no
/// node-facing assertion of its own -- see [`trust_bearer`] and
/// `Args::trust_endpoint`'s doc comment. `signer` is the same agent
/// identity [`grant`] gave ACP `signer` access to; Trust resolves that
/// identity as the actor from the bearer and mints the relay JWT the node
/// actually checks ACP against.
async fn sign_via_trust(
    trust_endpoint: &str,
    signer: &InMemoryEd25519Signer,
    signing_input: &str,
    derivation_id: &str,
) -> Result<String, ApiError> {
    #[derive(Serialize)]
    struct TrustSignRequest<'a> {
        message: String,
        derivation_id: &'a str,
    }
    #[derive(Deserialize)]
    struct TrustSignResponse {
        #[serde(default)]
        signature: String,
    }

    let bearer = trust_bearer::bearer_token(signer);
    let request = TrustSignRequest {
        message: STANDARD.encode(signing_input.as_bytes()),
        derivation_id,
    };
    let response = reqwest::Client::new()
        .post(format!("{trust_endpoint}/vera/v1/orbis/sign"))
        .bearer_auth(bearer)
        .json(&request)
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("trust-api request failed: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(ApiError {
            status: StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            message: format!("trust-api rejected sign request: {body}"),
        });
    }
    let parsed: TrustSignResponse = response
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("invalid trust-api response: {e}")))?;
    Ok(parsed.signature)
}

/// Verifies `jwt` the exact way a real defradb node would on every
/// incoming request: `identity::from_token` (parses + checks the BLS12-381
/// signature against the pubkey the token itself names) then
/// `identity::verify_auth_token` (`exp`/`nbf`/`aud`). This calls defradb.rs's
/// own patched `identity` crate directly — not a reimplementation — so a
/// failure here is a real bug, not a demo artifact.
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

/// Standalone verification against an arbitrary pasted token — lets the UI
/// demonstrate tamper rejection live (edit a character, watch it fail)
/// using the same real verifier [`sign`] calls, not just the token just
/// minted.
async fn verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Json<DefraVerification> {
    let audience = req.audience.unwrap_or_else(|| state.audience.clone());
    Json(verify_with_defra(&req.jwt, &audience))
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

    /// Chain-admin calls (`native_admin::*`) return `anyhow::Error` — this
    /// app has no finer-grained classification for them than "something
    /// about the configured cluster/admin state is wrong," so they all map
    /// to 500 rather than guessing a more specific status.
    fn from_anyhow(error: anyhow::Error) -> Self {
        Self::internal(error.to_string())
    }

    /// Classifies an SDK error into the right HTTP status — same mapping
    /// `passkey-sign`'s own `ApiError::from_sdk_error` uses: an
    /// authentication/ACP rejection from orbis-node maps to 403 (the
    /// signal that `grant` is needed), anything else transport-shaped to
    /// 502, everything else to 400 (the browser caller's fault).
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

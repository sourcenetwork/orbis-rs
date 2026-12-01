//! Docker E2E: a real Defra container verifying an Orbis-minted BLS12-381
//! JWT end to end, with no further Orbis round trip once the token is
//! minted — the flow `bin/example-integrations/defra-orbis-jwt` demonstrates
//! interactively. Mirrors `defra_pre_scenario.rs`'s real-Defra-container
//! pattern, not `sign_scenario.rs`'s in-process `RemoteSigner` block (a
//! different mechanism: Defra dialing Orbis per request, rather than
//! reusing one minted token).
//!
//! `#[ignore]`d: the JWT-verification code this exercises exists only on
//! defradb.rs's unmerged `jesse/bls-authn-addition` branch, not on the
//! `defra` Docker image's default `main` build
//! (`docker/Dockerfile.defra-integration`'s `DEFRA_REF` build arg). Run
//! manually with that branch built in:
//!
//! ```sh
//! DEFRA_REF=jesse/bls-authn-addition cargo nextest run -p orbis-node --features vera,bls12-381,integration-test --run-ignored ignored-only test_defra_verifies_orbis_minted_jwt
//! ```
//!
//! Remove `#[ignore]` once that branch merges to defradb.rs's `main` (the
//! image's own default ref), and add this test to
//! `scripts/check-e2e-inventory.sh`'s backend-neutral list if it also stops
//! being bls12-381-only by then.
//!
//! Mints the "defra owner" identity (used only to provision ACP
//! policy/schema/documents — not the thing under test) with the same
//! `defra-identity`/`defra-crypto` dev-dependencies `defra_peers.rs`/
//! `defra_documents.rs` already use: plain Ed25519 JWT minting, unrelated,
//! pre-existing functionality at that pin. The BLS12-381 JWT itself is
//! minted by Orbis's own Sign RPC, never this pin's `identity` crate (whose
//! `new_token` errors on `KeyType::Bls12381` at this commit), and verified
//! for real only by the branch-built container over HTTP, never in-process.

use super::{pre_scenario, TestEnvironmentImpl};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use crypto::r#trait::{CryptoDeserialize, CryptoSerialize, ThresholdSigner};
use crypto::{GroupAffine, SignImpl};
use serde::Deserialize;
use serde_json::Value;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use test_support::admin::RingSpec;
use test_support::fixture::{
    AuthorizationTestDriver, BulletinTestDriver, DefraTestDriver, FixtureId, NetworkTestDriver,
    NodeFixture, NodeRole, ScenarioFixture, TestEnvironment,
};

const THRESHOLD: u32 = 2;
const DERIVATION: &str = "defra-jwt-scenario-derivation";
const SIGNER_SEED: &str = "defra-jwt-scenario-signer";
const UNAUTHORIZED_SIGNER_SEED: &str = "defra-jwt-scenario-unauthorized";
const ACCOUNT_COLLECTION: &str = "Account";
const NOTE_COLLECTION: &str = "Note";

// `register_ring`'s own implementation (both backends) registers
// `policy_id` as a `ring_policy` ACP object and grants itself `creator` on
// it — same shape `defra_pre_scenario.rs`'s own `RING_POLICY_YAML` uses.
const RING_POLICY_YAML: &str = r#"
name: defra-jwt-scenario-ring-policy
resources:
- name: ring_policy
  permissions:
  - name: create_ring
    expr: creator
  relations:
  - name: creator
    types:
    - actor
- name: ring
  permissions:
  - name: update_ring
    expr: operator
  relations:
  - name: operator
    types:
    - actor
"#;

// Orbis side: who may ask the ring to sign under this derivation at all —
// independent of, and checked before, anything Defra decides below.
const KEY_POLICY_YAML: &str = r#"
name: defra-jwt-scenario-key-policy
resources:
- name: key
  permissions:
  - name: sign
    expr: signer
  relations:
  - name: signer
    types:
    - actor
"#;

// Defra side: `account`/`note`, `parent->read` — ported from
// `bin/example-integrations/defra-orbis-jwt/src/provision.rs`'s own
// `POLICY_YAML` (see that file's doc comment for the Zanzibar shape). Grant
// `reader` once on the `Account` object and every `Note` pointing at it
// becomes readable with no per-document grant; revoke it and every `Note`
// pointing at it stops being readable, just as immediately.
const DAC_POLICY_YAML: &str = r#"
name: defra-jwt-scenario-dac-policy
resources:
  - name: account
    relations:
      - name: reader
        types: [actor]
    permissions:
      - name: read
        expr: reader
      - name: update
      - name: delete
  - name: note
    relations:
      - name: reader
        types: [actor]
      - name: parent
        types: [account]
    permissions:
      - name: read
        expr: reader + parent->read
      - name: update
      - name: delete
"#;

fn schema_sdl(policy_id: &str) -> String {
    format!(
        r#"
type {ACCOUNT_COLLECTION} @policy(id: "{policy_id}", resource: "account") {{
    name: String
}}

type {NOTE_COLLECTION} @policy(id: "{policy_id}", resource: "note") {{
    title: String
    body: String
}}
"#
    )
}

/// `did:key:` encoding for a BLS12-381 G1 public key — multicodec `0xea`,
/// multibase base58btc. Byte-for-byte port of the example app's own
/// `bls_did_key` (`bin/example-integrations/defra-orbis-jwt/src/main.rs`),
/// which matches defradb.rs's `crypto::create_did_key(KeyType::Bls12381,
/// ...)`.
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

/// Minimal HTTP client for the real Defra container — a direct port of
/// `bin/example-integrations/defra-orbis-jwt/src/defra.rs`'s calls (same
/// endpoints, same request/response shapes), trimmed to what this scenario
/// needs. Panics on transport/HTTP failure directly (test code, not a
/// library), rather than threading `Result` through every call site.
struct DefraHttp {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct PolicyAddResponse {
    #[serde(rename = "PolicyID")]
    policy_id: String,
}

impl DefraHttp {
    fn new(base_url: String) -> Self {
        Self {
            base_url,
            http: reqwest::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v0{path}", self.base_url)
    }

    async fn add_policy(&self, owner_jwt: &str, policy_yaml: &str) -> String {
        let response = self
            .http
            .post(self.url("/acp/document/policy"))
            .header("content-type", "text/plain")
            .bearer_auth(owner_jwt)
            .body(policy_yaml.to_string())
            .send()
            .await
            .expect("add policy: request failed");
        let body: PolicyAddResponse = check_ok(response).await;
        body.policy_id
    }

    async fn add_schema(&self, owner_jwt: &str, sdl: &str) {
        let response = self
            .http
            .post(self.url("/collections"))
            .header("content-type", "text/plain")
            .bearer_auth(owner_jwt)
            .body(sdl.to_string())
            .send()
            .await
            .expect("add schema: request failed");
        let _: Value = check_ok(response).await;
    }

    async fn create_document(&self, owner_jwt: &str, collection: &str, fields: Value) -> String {
        let response = self
            .http
            .post(self.url(&format!("/collections/{collection}")))
            .bearer_auth(owner_jwt)
            .json(&fields)
            .send()
            .await
            .expect("create document: request failed");
        let ids: Vec<String> = check_ok(response).await;
        ids.into_iter()
            .next()
            .expect("create document: empty response")
    }

    async fn add_relationship(
        &self,
        owner_jwt: &str,
        collection: &str,
        doc_id: &str,
        relation: &str,
        actor: &str,
    ) {
        let response = self
            .http
            .post(self.url("/acp/document/relationship"))
            .bearer_auth(owner_jwt)
            .json(&relationship_body(collection, doc_id, relation, actor))
            .send()
            .await
            .expect("add relationship: request failed");
        let _: Value = check_ok(response).await;
    }

    async fn delete_relationship(
        &self,
        owner_jwt: &str,
        collection: &str,
        doc_id: &str,
        relation: &str,
        actor: &str,
    ) {
        let response = self
            .http
            .delete(self.url("/acp/document/relationship"))
            .bearer_auth(owner_jwt)
            .json(&relationship_body(collection, doc_id, relation, actor))
            .send()
            .await
            .expect("delete relationship: request failed");
        let _: Value = check_ok(response).await;
    }

    /// Reads a document as `jwt` (anonymous if `None`). Returns the raw
    /// status — an ACP denial here is a real, expected scenario *outcome*,
    /// not a Rust error.
    async fn get_document(
        &self,
        jwt: Option<&str>,
        collection: &str,
        doc_id: &str,
    ) -> (u16, Value) {
        let mut request = self
            .http
            .get(self.url(&format!("/collections/{collection}/document/{doc_id}")));
        if let Some(jwt) = jwt {
            request = request.bearer_auth(jwt);
        }
        let response = request.send().await.expect("read document: request failed");
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        (status, body)
    }
}

/// Matches `crates/surfaces/http/src/handlers/acp.rs`'s actual
/// `DocRelationshipRequest` field names — see `defra.rs`'s own doc comment
/// on this exact shape.
fn relationship_body(collection: &str, doc_id: &str, relation: &str, actor: &str) -> Value {
    serde_json::json!({
        "collection": collection,
        "docID": doc_id,
        "relation": relation,
        "actor": actor,
    })
}

async fn check_ok<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> T {
    let status = response.status();
    let text = response.text().await.expect("read response body");
    assert!(status.is_success(), "defradb returned {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse response body {text}: {e}"))
}

#[tokio::test]
#[serial_test::serial]
#[ignore = "needs defradb.rs's unmerged jesse/bls-authn-addition branch built into the defra image via DEFRA_REF"]
async fn test_defra_verifies_orbis_minted_jwt() {
    let fixture = ScenarioFixture {
        nodes: (0..3)
            .map(|_| NodeFixture {
                id: FixtureId::new("node"),
                role: NodeRole::Running,
            })
            .collect(),
        defra: true,
        ..Default::default()
    };
    let environment = TestEnvironmentImpl::provision(fixture).await;

    let defra_url = environment
        .defra_url()
        .expect("ScenarioFixture::defra was set")
        .to_string();
    let audience = defra_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string();
    let defra = DefraHttp::new(defra_url);

    let node_keys: Vec<String> = environment
        .nodes()
        .iter()
        .map(|node| node.node_key.clone())
        .collect();
    let ring_policy_id = environment.create_policy(RING_POLICY_YAML).await;
    let ring_id = environment
        .register_ring(RingSpec {
            node_keys,
            threshold: THRESHOLD,
            pss_interval: Duration::from_secs(86_400),
            policy_id: ring_policy_id,
            nonce: None,
            trusted_auth_relay_dids: Vec::new(),
            requires_pet: false,
            pre_share_endpoints: Vec::new(),
        })
        .await;
    let (keys, _local_state) = pre_scenario::run_dkg(&environment, &ring_id).await;

    // --- Orbis side: register a key derivation. ---
    let key_policy_id = environment.create_policy(KEY_POLICY_YAML).await;
    let derivation_id = environment
        .register_key_derivation(&ring_id, DERIVATION, &key_policy_id, "key", "sign")
        .await;

    // Deriving the public key from the ring key is pure curve math — same
    // three calls `sign_scenario.rs` and the example app's own
    // `derive_pubkey` both already make.
    let ring_pk = GroupAffine::from_bytes(&hex::decode(&keys.main).expect("ring key is hex"))
        .expect("ring key must decode");
    let metadata = SignImpl::encode_metadata(&key_policy_id.0, "key", "sign");
    let derived_pk = SignImpl::derive_public_key(&ring_pk, DERIVATION.as_bytes(), Some(&metadata))
        .expect("derive shared Sign public key");
    let derived_pk_bytes = derived_pk.to_bytes().expect("serialize derived public key");
    let derived_pk_hex = hex::encode(&derived_pk_bytes);
    let derived_did = bls_did_key(&derived_pk_bytes);

    let endpoint = environment.nodes()[0].grpc_endpoint.clone();

    let unauthorized = cli_tool::do_sign(
        endpoint.clone(),
        b"rejected before any message is actually signed".to_vec(),
        derivation_id.clone(),
        Some(UNAUTHORIZED_SIGNER_SEED.to_string()),
        None,
        None,
    )
    .await
    .expect_err("signing without a policy relationship must fail");
    pre_scenario::assert_policy_rejection("Sign without permission", &unauthorized);

    let signer_did = cli_tool::reader_did_from_seed(SIGNER_SEED);
    environment
        .register_object(&key_policy_id, "key", &derivation_id)
        .await;
    environment
        .grant(&key_policy_id, "key", &derivation_id, "signer", &signer_did)
        .await;

    // --- Mint the JWT: build header.claims, ask the ring for a BLS
    // signature over exactly that signing input — the same shape
    // `defra-orbis-jwt`'s own `sign()` handler produces. ---
    let now = unix_now();
    let claims = serde_json::json!({
        "sub": derived_pk_hex,
        "iss": derived_did,
        "exp": now + 3600,
        "nbf": now,
        "iat": now,
        "aud": [audience.clone()],
        "key_type": "bls12381",
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"BLS_AUG_V1","typ":"JWT"}"#);
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serialize claims"));
    let signing_input = format!("{header_b64}.{claims_b64}");

    let result = cli_tool::do_sign(
        endpoint.clone(),
        signing_input.clone().into_bytes(),
        derivation_id.clone(),
        Some(SIGNER_SEED.to_string()),
        None,
        None,
    )
    .await
    .expect("signing with a granted relationship must succeed");
    let signature = hex::decode(&result.signature).expect("signature must be hex");
    let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&signature));

    // --- Provision Defra: a plain Ed25519 "owner" identity (unrelated to
    // the BLS token above) creates the DAC policy/schema/documents. ---
    let owner_private_key = defra_crypto::generate_ed25519().expect("generate defra owner key");
    let owner_identity = defra_identity::RawIdentity::from_ed25519(owner_private_key)
        .expect("build defra owner identity");
    let owner_jwt = String::from_utf8(
        defra_identity::new_token(
            &owner_identity,
            Duration::from_secs(3600),
            Some(audience.clone()),
            None,
        )
        .expect("mint defra owner JWT"),
    )
    .expect("defra owner JWT is valid UTF-8");

    let defra_policy_id = defra.add_policy(&owner_jwt, DAC_POLICY_YAML).await;
    defra
        .add_schema(&owner_jwt, &schema_sdl(&defra_policy_id))
        .await;
    let account_doc_id = defra
        .create_document(
            &owner_jwt,
            ACCOUNT_COLLECTION,
            serde_json::json!({"name": "defra-jwt-scenario account"}),
        )
        .await;
    let note_doc_id = defra
        .create_document(
            &owner_jwt,
            NOTE_COLLECTION,
            serde_json::json!({
                "title": "defra-jwt-scenario note",
                "body": "readable by whoever the Account grants read access to",
            }),
        )
        .await;
    defra
        .add_relationship(
            &owner_jwt,
            NOTE_COLLECTION,
            &note_doc_id,
            "parent",
            &format!("account:{account_doc_id}"),
        )
        .await;

    // --- Defra side: the minted JWT alone isn't enough — this is a
    // separate grant from Orbis's own `signer` relation above. ---
    let (status, _) = defra
        .get_document(Some(&jwt), NOTE_COLLECTION, &note_doc_id)
        .await;
    assert!(
        !(200..300).contains(&status),
        "read must be denied before Defra grants `reader`, got {status}"
    );

    defra
        .add_relationship(
            &owner_jwt,
            ACCOUNT_COLLECTION,
            &account_doc_id,
            "reader",
            &derived_did,
        )
        .await;

    let (status, body) = defra
        .get_document(Some(&jwt), NOTE_COLLECTION, &note_doc_id)
        .await;
    assert_eq!(
        status, 200,
        "read must succeed once Defra grants `reader`: {body}"
    );
    assert_eq!(body["title"], "defra-jwt-scenario note");

    // --- A tampered signature must be rejected outright — proves a real
    // signature check, not a rubber stamp. ---
    let (header_and_claims, signature_b64) =
        jwt.rsplit_once('.').expect("jwt has a signature segment");
    let mut tampered_signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .expect("decode jwt signature");
    tampered_signature[0] ^= 0xff;
    let tampered_jwt = format!(
        "{header_and_claims}.{}",
        URL_SAFE_NO_PAD.encode(&tampered_signature)
    );
    let (status, _) = defra
        .get_document(Some(&tampered_jwt), NOTE_COLLECTION, &note_doc_id)
        .await;
    assert!(
        !(200..300).contains(&status),
        "a tampered signature must be rejected, got {status}"
    );

    // --- Defra-side revoke takes effect immediately, even though the JWT
    // itself is still unexpired — the real-time lever Orbis's own
    // stateless tokens don't have on their own. ---
    defra
        .delete_relationship(
            &owner_jwt,
            ACCOUNT_COLLECTION,
            &account_doc_id,
            "reader",
            &derived_did,
        )
        .await;
    let (status, _) = defra
        .get_document(Some(&jwt), NOTE_COLLECTION, &note_doc_id)
        .await;
    assert!(
        !(200..300).contains(&status),
        "read must be denied again right after Defra revokes `reader`, got {status}"
    );

    // --- Contrast: re-grant Defra-side access (the already-minted JWT
    // reads fine again), then revoke Orbis-side `signer` — that only blocks
    // *future* signing, it does not retroactively invalidate a token
    // already minted. ---
    defra
        .add_relationship(
            &owner_jwt,
            ACCOUNT_COLLECTION,
            &account_doc_id,
            "reader",
            &derived_did,
        )
        .await;
    let (status, _) = defra
        .get_document(Some(&jwt), NOTE_COLLECTION, &note_doc_id)
        .await;
    assert_eq!(
        status, 200,
        "re-granting Defra-side access must restore the read"
    );

    environment
        .revoke(&key_policy_id, "key", &derivation_id, "signer", &signer_did)
        .await;
    let revoked = cli_tool::do_sign(
        endpoint,
        b"a second message, signed after the orbis-side revoke".to_vec(),
        derivation_id,
        Some(SIGNER_SEED.to_string()),
        None,
        None,
    )
    .await
    .expect_err("signing after revoking the Orbis-side relationship must fail");
    pre_scenario::assert_policy_rejection("Sign after Orbis-side revocation", &revoked);

    let (status, body) = defra
        .get_document(Some(&jwt), NOTE_COLLECTION, &note_doc_id)
        .await;
    assert_eq!(
        status, 200,
        "the already-minted JWT must still work after an Orbis-side revoke \
         (only Defra-side revoke is real-time): {body}"
    );
}

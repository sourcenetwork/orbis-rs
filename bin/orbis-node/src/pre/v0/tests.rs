//! PRE End-to-End Tests
//!
//! This module contains end-to-end tests for the PRE (Proxy Re-Encryption) protocol.
//! These tests verify the complete flow: DKG → Alice encrypts → PRE to Bob → Bob decrypts.

use crate::dkg::v0::service::DkgServiceImpl;
use crate::helpers::test_helpers::{
    cleanup_db, create_authenticated_request, create_test_app_state_default,
    create_test_app_state_with_bulletin, get_test_ring_post, setup_three_node_network_with_pre,
    setup_three_node_network_with_pre_and_trusted_relays,
    setup_three_node_network_with_pre_and_webauthn, test_db_path, TestKeyPair,
    TEST_FRESH_DKG_RING_ID,
};
use crate::pre::v0::coordinator::{PreCoordinator, PreReportBinding, PreResponse};
use crate::pre::v0::service::PreServiceImpl;
use authn::endpoints::dkg::DkgClaims;
use authn::endpoints::pre::PreClaims;
use bulletin::r#trait::{Bulletin, BulletinWriteKind, DocumentPayload, RingPayload};
use crypto::context::CiphertextContext;
use crypto::r#trait::{
    CryptoDeserialize, CryptoSerialize, Dkg, DkgMode, DkgRole, EncryptionProof, ThresholdDealer,
};
use crypto::{DkgImpl, PreImpl};
use orbis_integration_core::{CanonicalOperation, PreOperation};
use p256::ecdsa::SigningKey;
use proto::v0::dkg::{dkg_service_server::DkgService, StartDkgRequest};
use proto::v0::pre::{pre_service_server::PreService, StartPreRequest};
use std::sync::Arc;
use tokio::time::{sleep, Duration};
use tonic::Request;
use zeroize::Zeroizing;

use crate::helpers::auth::request_actor;
use crate::helpers::ring::RingConfig;
use crate::pre::v0::error::PreError;
use crate::pre::v0::helpers::{build_reader_authorization_context, check_policy_access};
use crate::pre::v0::messages::PreRequestContext;
use crate::reporting::v0::types::ReportedDocumentEvidence;
use crate::ring_state::{RingPolyState, RingShareBundle};
use authn::resolve_jwt_did;
use bulletin::dummy::DummyBulletin;
use crypto::context::ReaderAuthorizationContext;
use crypto::r#trait::ReaderAuthorizationSignature;

/// Build the ciphertext-binding context matching the test `DocumentPayload`
/// fields and the given ring public key bytes (compressed point).
fn generate_test_context(ring_pk_bytes: &[u8]) -> CiphertextContext {
    CiphertextContext {
        ring_pk: ring_pk_bytes.to_vec(),
        policy_id: "test-policy".to_string(),
        resource: "test-resource".to_string(),
        permission: "test-permission".to_string(),
        tier: None,
        timestamp: None,
        salt: None,
        pet_tag: None,
    }
}

/// Helper to store a DocumentPayload in the bulletin for PRE tests.
///
/// This creates the document payload with the encrypted secret and stores it in the bulletin,
/// returning the computed object_id that can be used in PRE requests.
async fn setup_document_in_bulletin(
    dummy_bulletin: &DummyBulletin,
    secret_bytes: &[u8],
    proof: EncryptionProof,
) -> String {
    // Get the ring_id from the bulletin post
    let ring_post = get_test_ring_post(dummy_bulletin);
    let ring_id = ring_post.id.clone();

    // Create DocumentPayload with the secret and test policy values
    let document_payload = DocumentPayload {
        ring_id,
        document: String::from_utf8(secret_bytes.to_vec())
            .unwrap_or_else(|_| hex::encode(secret_bytes)),
        proof: String::try_from(proof).expect("serialize EncryptionProof"),
        policy_id: "test-policy".to_string(),
        resource: "test-resource".to_string(),
        permission: "test-permission".to_string(),
        tier: None,
        timestamp: None,
        pet_tag: None,
        pet_tag_proof: None,
    };
    let document_payload_bytes: Vec<u8> = document_payload
        .try_into()
        .expect("serialize DocumentPayload");

    dummy_bulletin
        .post(BulletinWriteKind::Document, document_payload_bytes)
        .await
        .expect("store document")
}

/// Build the invalid-proof report binding the same way the service layer does,
/// from the ring post stored in the dummy bulletin.
fn test_report_binding(
    dummy_bulletin: &DummyBulletin,
    ring_payload: &RingPayload,
    timestamp: Option<u64>,
    inline_document: Option<ReportedDocumentEvidence>,
) -> PreReportBinding {
    let ring_post = get_test_ring_post(dummy_bulletin);
    PreReportBinding::from_ring(
        dummy_bulletin.chain_id(),
        ring_post.id,
        ring_payload,
        timestamp,
        inline_document,
    )
}

/// Builds the [`ReaderAuthorizationContext`] a real server independently
/// reconstructs for this exact request (decoding `pre_token` and resolving
/// the actor exactly as `authorize_pre_request`/`handle_reencrypt_request`
/// do), and signs it with the reader's key — used by every test in this
/// module that drives `PreCoordinator::initiate_reencryption` directly
/// (bypassing the gRPC service layer's own stage 1-3), so the local-share
/// path exercises the same signature-verification a real client's request
/// would need to pass.
fn sign_pre_request(
    dummy_bulletin: &DummyBulletin,
    ring_payload: &RingPayload,
    pre_token: &str,
    object_id: &str,
    reader_sk: &crypto::ScalarField,
    reader_pk: &crypto::GroupAffine,
    derivation: Option<Vec<u8>>,
) -> (ReaderAuthorizationContext, ReaderAuthorizationSignature) {
    let current_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let decoded_token: authn::BearerToken<PreClaims> = resolve_jwt_did(
        pre_token,
        current_time,
        crate::constants::MAX_TOKEN_LIFETIME_SECS,
        crate::constants::MAX_JWT_BYTES,
        crate::constants::JWT_CLOCK_SKEW_LEEWAY_SECS,
    )
    .expect("decode pre_token");
    let resolved_actor = request_actor(
        &decoded_token,
        ring_payload.trusted_auth_relay_dids.as_deref(),
    )
    .expect("resolve actor");
    let reader_pk_bytes = CryptoSerialize::to_bytes(reader_pk).expect("serialize reader pk");
    let context = build_reader_authorization_context(
        dummy_bulletin.chain_id(),
        &ring_payload.ring_pk,
        &decoded_token,
        false,
        &resolved_actor,
        object_id,
        &reader_pk_bytes,
        derivation,
        None,
        None,
        None,
    )
    .expect("build reader auth context");
    let signature = PreImpl::sign_reader_authorization(reader_sk, reader_pk, &context)
        .expect("sign reader authorization");
    (context, signature)
}

/// Builds an arbitrary, self-consistent [`ReaderAuthorizationContext`] with no
/// backing JWT at all — for tests whose `token_string` is deliberately
/// unparseable (so [`sign_pre_request`] can't decode it) and whose point is a
/// failure mode unrelated to the reader-authorization signature itself (e.g.
/// the JWT being malformed). The signature returned still genuinely verifies
/// against the context for whichever node reaches that check.
fn plain_reader_auth_context_and_signature(
    object_id: &str,
    reader_sk: &crypto::ScalarField,
    reader_pk: &crypto::GroupAffine,
) -> (ReaderAuthorizationContext, ReaderAuthorizationSignature) {
    let context = ReaderAuthorizationContext {
        chain_id: "test-chain".to_string(),
        ring_pk: Vec::new(),
        jwt_issuer: "did:key:test".to_string(),
        jwt_subject: None,
        resolved_actor: "did:key:test".to_string(),
        jwt_id: "test-jti".to_string(),
        jwt_issued_time: 0,
        jwt_expiration_time: u64::MAX,
        jwt_not_before: None,
        object_id: object_id.to_string(),
        recipient_pk: CryptoSerialize::to_bytes(reader_pk).expect("serialize reader pk"),
        derivation: None,
        salt: None,
        valid_window: None,
        audit_target_object_id: None,
    };
    let signature = PreImpl::sign_reader_authorization(reader_sk, reader_pk, &context)
        .expect("sign reader authorization");
    (context, signature)
}

/// End-to-end test: DKG → Alice encrypts → PRE to Bob → Bob decrypts
///
/// This test demonstrates the complete proxy re-encryption flow:
/// 1. Three nodes (node1, node2, node3) run DKG to generate a shared public key
/// 2. Alice encrypts a secret message using the DKG public key
/// 3. Bob generates his own keypair
/// 4. The nodes perform PRE to re-encrypt the secret to Bob's public key
/// 5. Bob decrypts the secret using his private key
#[tokio::test]
#[serial_test::serial]
async fn test_delegated_dkg_then_pre_end_to_end() {
    let db_name = "test_delegated_dkg_then_pre_end_to_end";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting End-to-End PRE Test ===\n");

    // =========================================================================
    // Step 1: Setup the three-node network with both DKG and PRE handlers
    // =========================================================================
    println!("Step 1: Setting up three-node network...");
    let relay = TestKeyPair::new();
    let actor_id = "did:opk:alice";
    let mut network =
        setup_three_node_network_with_pre_and_trusted_relays(db_name, vec![relay.did_uri.clone()])
            .await;

    // Get all peer IDs (including initiator) for participation
    let peer_ids = network.get_all_peer_ids();
    println!("Peer IDs for connection: {:?}", peer_ids);

    // =========================================================================
    // Step 2: Run DKG to completion
    // =========================================================================
    println!("\nStep 2: Running DKG protocol...");

    // Create node1's service (initiator)
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    // node1 sends StartDkgRequest to initiate the protocol
    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    // Create authenticated request
    let token = relay
        .sign_for_actor(
            actor_id.to_string(),
            DkgClaims {
                ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
            },
            Duration::from_secs(60),
        )
        .expect("Failed to create JWT");

    println!("Node1 sending StartDkgRequest...");
    let tonic_request = create_authenticated_request(request, &token).unwrap();
    let result = node1_service.start_dkg(tonic_request).await;
    assert!(
        result.is_ok(),
        "start_dkg should succeed: {:?}",
        result.err()
    );

    // Wait for DKG to complete and get the ring payload from bulletin
    println!("Waiting for DKG to complete...");
    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");
    println!("DKG completed! Aggregate public key: {:?}", aggregate_pk);

    // =========================================================================
    // Step 3: Alice encrypts a secret message
    // =========================================================================
    println!("\nStep 3: Alice encrypts a secret message...");

    let secret_message = b"Hello Bob! This is a secret message from Alice via PRE.";
    println!(
        "Original message: {:?}",
        String::from_utf8_lossy(secret_message)
    );

    // Alice encrypts the message using the DKG aggregate public key
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (enc_cmt, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");

    println!("Message encrypted successfully!");
    println!("  - enc_cmt (commitment): {:?}", enc_cmt);
    println!(
        "  - encrypted_data length: {} bytes",
        encrypted_secret.encrypted_data.len()
    );

    // Serialize the secret for transmission
    let secret_bytes = serde_json::to_vec(&encrypted_secret).expect("Failed to serialize secret");

    // =========================================================================
    // Step 4: Bob generates his keypair
    // =========================================================================
    println!("\nStep 4: Bob generates his keypair...");

    let (bob_sk, bob_pk) = PreImpl::generate_keypair();

    println!("Bob's keypair generated!");
    println!("  - Bob's public key: {:?}", bob_pk);

    // Serialize Bob's public key using trait method
    let bob_pk_bytes =
        CryptoSerialize::to_bytes(&bob_pk).expect("Failed to serialize Bob's public key");

    // Serialize the ring (DKG) public key using trait method
    let ring_pk_bytes =
        CryptoSerialize::to_bytes(&aggregate_pk).expect("Failed to serialize ring public key");

    // =========================================================================
    // Step 5: Initiate PRE to re-encrypt to Bob's public key
    // =========================================================================
    println!("\nStep 5: Initiating PRE (proxy re-encryption) to Bob's public key...");

    // Create a PRE coordinator using node1's app state
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );

    // Generate a unique request ID
    let request_id = format!(
        "pre-request-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );

    // Use the full ring route list; the coordinator skips itself and keeps
    // route order aligned with the ring's peer_node_keys.
    let pre_peer_ids = peer_ids.clone();

    println!("Sending PRE requests to peers: {:?}", pre_peer_ids);

    // Store the document in the bulletin so receiving nodes can fetch secret info
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Create PRE JWT token
    let pre_token = relay
        .sign_for_actor(
            actor_id.to_string(),
            PreClaims {
                rdr_pk: bob_pk_bytes.clone(),
                object_id: object_id.clone(),
                derivation: None,
                salt: None,
            },
            Duration::from_secs(60),
        )
        .expect("Failed to create PRE JWT");

    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    // Initiate re-encryption using threshold, total_nodes, and public_polynomial from bulletin
    let pre_response_bytes = pre_coordinator
        .initiate_reencryption(
            request_id.clone(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes: ring_pk_bytes.clone(),
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes.clone(),
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes.clone(),
                rdr_pk_signature: bob_pk_signature.clone(),
                object_id: object_id.clone(),
                token_string: Some(pre_token.clone()),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context.clone(),
            None,
        )
        .await
        .expect("PRE should succeed");

    println!("PRE completed successfully!");

    // Deserialize the PRE response
    let pre_response: PreResponse =
        serde_json::from_slice(&pre_response_bytes).expect("Failed to deserialize PRE response");
    let PreResponse::Direct { xnc_cmt, secret } = pre_response else {
        panic!("expected a direct PRE response")
    };

    println!("  - xnc_cmt (re-encrypted commitment): {}", xnc_cmt);

    // =========================================================================
    // Step 6: Bob decrypts the secret using his private key
    // =========================================================================
    println!("\nStep 6: Bob decrypts the secret...");

    // Deserialize the xnc_cmt from hex using trait method
    let xnc_cmt_bytes = hex::decode(&xnc_cmt).expect("Failed to decode xnc_cmt hex");
    let xnc_cmt = <PreImpl as ThresholdDealer>::PublicKey::from_bytes(&xnc_cmt_bytes)
        .expect("Failed to deserialize xnc_cmt");

    // Bob decrypts using his private key
    let decrypted_message = PreImpl::decrypt_secret(
        &aggregate_pk,
        &xnc_cmt,
        &bob_sk,
        &secret,
        &ciphertext_context,
    )
    .expect("Decryption should succeed");

    println!(
        "Decrypted message: {:?}",
        String::from_utf8_lossy(&decrypted_message)
    );

    // =========================================================================
    // Step 7: Verify the decrypted message matches the original
    // =========================================================================
    println!("\nStep 7: Verifying decrypted message...");

    assert_eq!(
        decrypted_message, secret_message,
        "Decrypted message should match the original"
    );

    println!("SUCCESS! The decrypted message matches the original!");
    println!("\n=== End-to-End PRE Test Completed Successfully ===");

    // =========================================================================
    // Step 8: A reader-authorization signature bound to object_id #1 must not
    // authorize a *different* request — even one Bob is genuinely authorized
    // for and whose own JWT claims are entirely valid. This is the actual
    // fix this handoff closes: a context-free proof of possession would have
    // happily validated here before it.
    // =========================================================================
    println!("\nStep 8: Verifying the reader-authorization signature cannot be replayed against a different object_id...");

    let second_secret_message = b"A second, different secret also meant for Bob.";
    let (_, second_encrypted_secret, second_proof) = PreImpl::encrypt_secret(
        &aggregate_pk,
        second_secret_message,
        None,
        &ciphertext_context,
    )
    .expect("Encryption should succeed");
    let second_secret_bytes =
        serde_json::to_vec(&second_encrypted_secret).expect("Failed to serialize secret");
    let second_object_id =
        setup_document_in_bulletin(dummy_bulletin, &second_secret_bytes, second_proof).await;

    // A fresh, otherwise entirely valid PRE JWT for the second object — only
    // the *signature* submitted below is the stale, replayed one.
    let second_pre_token = relay
        .sign_for_actor(
            actor_id.to_string(),
            PreClaims {
                rdr_pk: bob_pk_bytes.clone(),
                object_id: second_object_id.clone(),
                derivation: None,
                salt: None,
            },
            Duration::from_secs(60),
        )
        .expect("Failed to create PRE JWT");

    // The context every honest node (local and remote) independently
    // resolves for this second request binds the second object_id — but the
    // signature submitted below is the first request's, bound to the first.
    let (second_reader_auth_context, _unused_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &second_pre_token,
        &second_object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    let replay_result = pre_coordinator
        .initiate_reencryption(
            format!("{request_id}-replay"),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes: ring_pk_bytes.clone(),
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            second_secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes.clone(),
                rdr_pk_signature: bob_pk_signature,
                object_id: second_object_id,
                token_string: Some(second_pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            second_reader_auth_context,
            None,
        )
        .await;

    assert!(
        replay_result.is_err(),
        "a reader-authorization signature bound to one object_id must not authorize a request for a different object_id"
    );
    println!(
        "Replay attempt correctly rejected: {}",
        replay_result.unwrap_err()
    );

    // =========================================================================
    // Cleanup
    // =========================================================================
    println!("\nCleaning up routers...");
    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown routers");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Regression test for the bug where a node that is not itself a ring
/// member -- a pure relay -- could not forward a PRE request, because
/// `prepare_pre_relay` used to load the ring's public polynomial only from
/// this node's own local storage, which a non-member never has. This drives
/// the real `start_pre` gRPC entrypoint from a fourth node that is not in
/// the ring's `peer_node_keys` at all and never had any local ring state
/// seeded for it, proving the fix (`helpers::ring::resolve_ring_poly_state`):
/// the relay resolves the polynomial over the network instead, skips
/// building relay-attribution evidence it has no committee seat to sign
/// (see `prepare_pre_relay`'s doc comment), and the re-encrypted secret
/// still decrypts correctly.
#[tokio::test]
#[serial_test::serial]
async fn test_relay_node_not_in_ring_can_start_pre() {
    let db_name = "test_relay_node_not_in_ring_can_start_pre";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];
    let relay_db_name = format!("{}_relay", db_name);

    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;

    // Run DKG among alice/bob/charlie only -- the relay node built below is
    // never part of this ring.
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);
    let test_keys = TestKeyPair::new();
    let dkg_token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");
    let result = node1_service
        .start_dkg(
            create_authenticated_request(
                StartDkgRequest {
                    ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
                },
                &dkg_token,
            )
            .unwrap(),
        )
        .await;
    assert!(
        result.is_ok(),
        "start_dkg should succeed: {:?}",
        result.err()
    );

    let ring_payload = wait_for_dkg_completion(&network).await;
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    let secret_message = b"relayed by a node that never joined this ring";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).expect("serialize secret");

    let dummy_bulletin = network
        .dummy_bulletin
        .clone()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(&dummy_bulletin, &secret_bytes, proof).await;

    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).expect("serialize Bob's public key");

    let (pre_token, _) = test_keys
        .create_pre_jwt(bob_pk_bytes.clone(), &object_id, None, None)
        .expect("create PRE JWT");
    let (_, bob_pk_signature) = sign_pre_request(
        &dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    // Build the fourth node: its own fresh network and local storage,
    // sharing the same bulletin as alice/bob/charlie, but registered
    // nowhere as a ring member -- no `peer_node_keys` entry, and (checked
    // below) no local `RingShareBundle`/`RingPolyState` of its own.
    let relay_app_state =
        create_test_app_state_with_bulletin(true, dummy_bulletin.clone(), &relay_db_name).await;
    assert!(
        RingPolyState::load_from_ring_pk_hex(&relay_app_state.local_storage, &ring_payload.ring_pk)
            .is_err(),
        "the relay must not have any local ring state for this ring"
    );
    let relay_service =
        PreServiceImpl::<DkgImpl, PreImpl>::with_routes(relay_app_state, &network::V0);

    let request = StartPreRequest {
        rdr_pk: bob_pk_bytes.clone(),
        object_id: object_id.clone(),
        rdr_pk_signature: Some(proto::v0::pre::ReaderAuthorizationSignature {
            challenge: bob_pk_signature.challenge,
            response: bob_pk_signature.response,
        }),
        ..Default::default()
    };
    let tonic_request = create_authenticated_request(request, &pre_token).unwrap();

    let result = relay_service.start_pre(tonic_request).await;
    assert!(
        result.is_ok(),
        "a node outside the ring should be able to relay a PRE request: {:?}",
        result.err()
    );

    let response = result.unwrap().into_inner();
    use super::coordinator::PreReencryptResponse;
    let PreReencryptResponse::Direct(reply) =
        serde_json::from_slice(&response.encrypted_secret).unwrap()
    else {
        panic!("expected a direct PRE response")
    };
    let xnc_cmt_bytes = hex::decode(&reply.xnc_cmt).unwrap();
    let xnc_cmt = <PreImpl as ThresholdDealer>::PublicKey::from_bytes(&xnc_cmt_bytes)
        .expect("deserialize xnc_cmt");
    let decrypted_message = PreImpl::decrypt_secret(
        &aggregate_pk,
        &xnc_cmt,
        &bob_sk,
        &reply.secret,
        &reply.context,
    )
    .expect("decryption should succeed");
    assert_eq!(decrypted_message, secret_message);

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown routers");
    for path in &db_paths {
        cleanup_db(path);
    }
    cleanup_db(&test_db_path(&relay_db_name));
}

/// Helper function to wait for DKG completion and return the RingPayload
async fn wait_for_dkg_completion(
    network: &crate::helpers::test_helpers::ThreeNodeNetwork,
) -> RingPayload {
    let check_interval = Duration::from_millis(500);
    let max_wait = Duration::from_secs(60);
    let start = std::time::Instant::now();

    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");

    loop {
        // Check if ring payload has been posted to bulletin (indicates Phase 4 complete)
        let post = get_test_ring_post(dummy_bulletin);

        // Check if payload is non-empty (DKG complete, ring info posted to bulletin)
        if !post.payload.is_empty() {
            // Parse RingPayload from bulletin post
            let ring_payload: RingPayload = post.try_into().expect("parse RingPayload");

            println!("All nodes have computed the same aggregate public key!");
            return ring_payload;
        }

        if start.elapsed() > max_wait {
            panic!("DKG did not complete within {} seconds", max_wait.as_secs());
        }

        sleep(check_interval).await;
    }
}

/// End-to-end test: the document is supplied inline in the PRE request instead of being
/// posted to the bulletin first. Runs the same real 3-node cascade as
/// `test_delegated_dkg_then_pre_end_to_end` — each committee member independently resolves and
/// re-verifies the inline document via `check_document_id_binding` (`handle_reencrypt_request`)
/// rather than trusting the coordinator's word, then re-encryption and decryption proceed exactly
/// as with a bulletin-sourced document.
#[tokio::test]
#[serial_test::serial]
async fn test_pre_with_inline_document_end_to_end() {
    inline_document_round_trip(false).await;
}

#[tokio::test]
#[serial_test::serial]
async fn test_read_all_releases_pet_document_without_pet() {
    inline_document_round_trip(true).await;
}

/// Grants read_all at admission, then revokes it before the local committee member contributes.
#[derive(Default)]
struct ReadAllOnce(std::sync::atomic::AtomicBool);

#[async_trait::async_trait]
impl authz::r#trait::Authz for ReadAllOnce {
    async fn check(&self, bytes: Vec<u8>, _: &str) -> authz::error::Result<bool> {
        let request = authz::request::AccessCheckRequest::from_bytes(&bytes)?;
        Ok(match request.permission.as_str() {
            "read" => true,
            "read_all" => !self.0.swap(true, std::sync::atomic::Ordering::SeqCst),
            _ => false,
        })
    }

    async fn capture_evidence(&self, _: Vec<u8>, _: &str) -> authz::error::Result<Vec<u8>> {
        unreachable!()
    }

    async fn verify_evidence(
        &self,
        _: &[u8],
        _: Vec<u8>,
        _: &str,
    ) -> authz::error::Result<authz::r#trait::VerifiedEvidence> {
        unreachable!()
    }
}

async fn inline_document_round_trip(with_pet: bool) {
    use crypto::context::PetTagBinding;
    use crypto::r#trait::{Pet, PetTag};
    let db_name = if with_pet {
        "pre_read_all"
    } else {
        "pre_inline"
    };
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    let relay = TestKeyPair::new();
    let actor_id = "did:opk:alice";
    let mut network =
        setup_three_node_network_with_pre_and_trusted_relays(db_name, vec![relay.did_uri.clone()])
            .await;

    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);
    let dkg_token = relay
        .sign_for_actor(
            actor_id.to_string(),
            DkgClaims {
                ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
            },
            Duration::from_secs(60),
        )
        .expect("Failed to create JWT");
    let tonic_request = create_authenticated_request(
        StartDkgRequest {
            ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
        },
        &dkg_token,
    )
    .unwrap();
    node1_service
        .start_dkg(tonic_request)
        .await
        .expect("start_dkg should succeed");

    let mut ring_payload = wait_for_dkg_completion(&network).await;
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    let secret_message = b"Hello Bob! This one skips the bulletin entirely.";
    let mut ciphertext_context = generate_test_context(&ring_pk_bytes);
    let tag_witness = if with_pet {
        let (_, pet_pk) = crypto::helpers::generate_keypair().unwrap();
        let (r_tag, r_point) = crypto::helpers::generate_keypair().unwrap();
        let fingerprint = crypto::PetImpl::owner_fingerprint(b"alice").unwrap();
        let mask = crypto::helpers::mul_point(&pet_pk, &r_tag).unwrap();
        let masked = crypto::helpers::add_points(&fingerprint, &mask).unwrap();
        let pet_pk_bytes = CryptoSerialize::to_bytes(&pet_pk).unwrap();
        let tag = PetTag {
            ephemeral_point: CryptoSerialize::to_bytes(&r_point).unwrap(),
            masked_fingerprint: CryptoSerialize::to_bytes(&masked).unwrap(),
        };
        let bulletin = network.dummy_bulletin.as_ref().unwrap();
        let ring_id = get_test_ring_post(bulletin).id;
        ring_payload.requires_pet = true;
        ring_payload.pet_pk = Some(hex::encode(&pet_pk_bytes));
        bulletin
            .set_ring(ring_id.clone(), ring_payload.clone())
            .unwrap();
        ciphertext_context.permission = "read".into();
        ciphertext_context.pet_tag = Some(PetTagBinding {
            ring_id,
            pet_pk: pet_pk_bytes,
            ephemeral_point: tag.ephemeral_point.clone(),
            masked_fingerprint: tag.masked_fingerprint.clone(),
        });
        Some((r_tag, tag))
    } else {
        None
    };
    let (_enc_cmt, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).expect("Failed to serialize secret");

    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes =
        CryptoSerialize::to_bytes(&bob_pk).expect("Failed to serialize Bob's public key");

    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let ring_post = get_test_ring_post(dummy_bulletin);

    // Built the same way `setup_document_in_bulletin` would, but never posted anywhere —
    // object_id is computed locally instead of coming back from a bulletin write.
    let (pet_tag, pet_tag_proof, attachment) = if let Some((r_tag, tag)) = tag_witness {
        let binding = ciphertext_context.pet_tag.as_ref().unwrap();
        let digest = crypto::pet_context::tag_proof_digest(
            &tag.ephemeral_point,
            &tag.masked_fingerprint,
            &binding.pet_pk,
            &binding.ring_id,
            &ciphertext_context,
            &encrypted_secret,
            &proof,
        );
        let tag_proof = crypto::PetImpl::prove_tag_knowledge(&r_tag, &tag, &digest).unwrap();
        let attachment = proto::v0::pre::PetTagAttachment {
            ephemeral_point: tag.ephemeral_point.clone(),
            masked_fingerprint: tag.masked_fingerprint.clone(),
            knowledge_proof_challenge: tag_proof.challenge.clone(),
            knowledge_proof_response: tag_proof.response.clone(),
        };
        (
            Some(String::try_from(tag).unwrap()),
            Some(String::try_from(tag_proof).unwrap()),
            Some(attachment),
        )
    } else {
        (None, None, None)
    };
    let document = DocumentPayload {
        ring_id: ring_post.id.clone(),
        document: String::from_utf8(secret_bytes.clone())
            .unwrap_or_else(|_| hex::encode(&secret_bytes)),
        proof: String::try_from(proof.clone()).expect("serialize EncryptionProof"),
        policy_id: "test-policy".to_string(),
        resource: "test-resource".to_string(),
        permission: ciphertext_context.permission.clone(),
        tier: None,
        timestamp: None,
        pet_tag,
        pet_tag_proof,
    };
    if with_pet {
        use crate::pre::v0::helpers::{verify_encryption_binding, verify_tag_binding};
        verify_encryption_binding(
            &ciphertext_context,
            &encrypted_secret,
            document.proof.clone(),
        )
        .unwrap();
        verify_tag_binding(&ciphertext_context, &encrypted_secret, &document).unwrap();
        let mut untagged = ciphertext_context.clone();
        untagged.pet_tag = None;
        assert!(verify_tag_binding(&untagged, &encrypted_secret, &document).is_err());
        let mut tampered = document.clone();
        tampered.pet_tag_proof = None;
        assert!(verify_tag_binding(&ciphertext_context, &encrypted_secret, &tampered).is_err());
        let mut altered_secret = encrypted_secret.clone();
        altered_secret.encrypted_data[0] ^= 1;
        assert!(verify_encryption_binding(
            &ciphertext_context,
            &altered_secret,
            document.proof.clone()
        )
        .is_err());
        assert!(verify_tag_binding(&ciphertext_context, &altered_secret, &document).is_err());
    }
    let object_id = common::blockchain::orbis::generate_document_id(
        &document.ring_id,
        &document.document,
        &document.proof,
        &document.policy_id,
        &document.resource,
        &document.permission,
        document.tier.as_deref(),
        document.timestamp,
        document.pet_tag.as_deref(),
        document.pet_tag_proof.as_deref(),
    )
    .expect("generate object_id");
    // Confirm this test is actually exercising the inline path: nothing was ever posted here.
    assert!(
        dummy_bulletin
            .read(object_id.clone(), bulletin::r#trait::BulletinKind::Document)
            .await
            .is_err(),
        "the inline document must never have been posted to the bulletin"
    );

    let inline = proto::v0::pre::InlineDocument {
        ring_id: document.ring_id,
        encrypted_document: secret_bytes,
        enc_cmt: encrypted_secret.enc_cmt.clone(),
        policy_id: document.policy_id,
        resource: document.resource,
        permission: document.permission,
        challenge: proof.challenge,
        response: proof.response,
        tier: document.tier,
        timestamp: document.timestamp,
        pet_tag: attachment,
    };
    let signed_request = || {
        let pre_token = relay
            .sign_for_actor(
                actor_id.to_string(),
                PreClaims {
                    rdr_pk: bob_pk_bytes.clone(),
                    object_id: object_id.clone(),
                    derivation: None,
                    salt: None,
                },
                Duration::from_secs(60),
            )
            .expect("Failed to create PRE JWT");

        let (_, bob_pk_signature) = sign_pre_request(
            dummy_bulletin,
            &ring_payload,
            &pre_token,
            &object_id,
            &bob_sk,
            &bob_pk,
            None,
        );

        let request = StartPreRequest {
            rdr_pk: bob_pk_bytes.clone(),
            object_id: object_id.clone(),
            rdr_pk_signature: Some(proto::v0::pre::ReaderAuthorizationSignature {
                challenge: bob_pk_signature.challenge,
                response: bob_pk_signature.response,
            }),
            document: Some(inline.clone()),
            ..Default::default()
        };
        create_authenticated_request(request, &pre_token).unwrap()
    };
    if with_pet {
        let mut state = network.alice.app_state.clone();
        state.authz = Arc::new(ReadAllOnce::default());
        let service = PreServiceImpl::<DkgImpl, PreImpl>::with_routes(state, &network::V0);
        let err = service.start_pre(signed_request()).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err
            .message()
            .contains("PET exemption is no longer authorized"));
    }
    let service = PreServiceImpl::<DkgImpl, PreImpl>::with_routes(
        network.alice.app_state.clone(),
        &network::V0,
    );
    let response = service
        .start_pre(signed_request())
        .await
        .expect("PRE should succeed against an inline document")
        .into_inner();
    use super::coordinator::PreReencryptResponse;
    let PreReencryptResponse::Direct(reply) =
        serde_json::from_slice(&response.encrypted_secret).unwrap()
    else {
        panic!("expected a direct PRE response")
    };
    let xnc_cmt_bytes = hex::decode(&reply.xnc_cmt).unwrap();
    let xnc_cmt = <PreImpl as ThresholdDealer>::PublicKey::from_bytes(&xnc_cmt_bytes)
        .expect("Failed to deserialize xnc_cmt");
    let decrypted_message = PreImpl::decrypt_secret(
        &aggregate_pk,
        &xnc_cmt,
        &bob_sk,
        &reply.secret,
        &reply.context,
    )
    .expect("Decryption should succeed");
    assert_eq!(decrypted_message, secret_message);

    network.shutdown_routers().await.expect("shutdown routers");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test PRE with a larger secret
#[tokio::test]
#[serial_test::serial]
async fn test_pre_with_large_secret() {
    let db_name = "test_pre_with_large_secret";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Test with Large Secret ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    // Create authenticated request
    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Create a large secret (1KB)
    let large_secret: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
    println!("Large secret size: {} bytes", large_secret.len());

    // Alice encrypts
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, &large_secret, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Bob's keys using trait method
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    // PRE
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Create PRE JWT token
    let (pre_token, _) = test_keys
        .create_pre_jwt(bob_pk_bytes.clone(), &object_id, None, None)
        .expect("Failed to create PRE JWT");

    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    // Initiate re-encryption using threshold, total_nodes, and public_polynomial from bulletin
    let pre_response_bytes = pre_coordinator
        .initiate_reencryption(
            "large-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await
        .expect("PRE should succeed");

    let pre_response: PreResponse = serde_json::from_slice(&pre_response_bytes).unwrap();
    let PreResponse::Direct { xnc_cmt, secret } = pre_response else {
        panic!("expected a direct PRE response")
    };

    // Bob decrypts using trait methods
    let xnc_cmt_bytes = hex::decode(&xnc_cmt).unwrap();
    let xnc_cmt = <PreImpl as ThresholdDealer>::PublicKey::from_bytes(&xnc_cmt_bytes).unwrap();

    let decrypted = PreImpl::decrypt_secret(
        &aggregate_pk,
        &xnc_cmt,
        &bob_sk,
        &secret,
        &ciphertext_context,
    )
    .expect("Decryption should succeed");

    assert_eq!(
        decrypted, large_secret,
        "Large secret should match after PRE"
    );
    println!(
        "SUCCESS! Large secret ({} bytes) correctly encrypted, re-encrypted, and decrypted!",
        large_secret.len()
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test that PRE fails with wrong Bob private key
#[tokio::test]
#[serial_test::serial]
async fn test_pre_fails_with_wrong_key() {
    let db_name = "test_pre_fails_with_wrong_key";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Failure Test (Wrong Key) ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    // Create authenticated request
    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Alice encrypts
    let secret_message = b"Secret that should not be decrypted with wrong key";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Bob's real keys
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    // Wrong private key (Eve trying to decrypt)
    let (eve_sk, _eve_pk) = PreImpl::generate_keypair();

    // PRE to Bob's public key
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Create PRE JWT token
    let (pre_token, _) = test_keys
        .create_pre_jwt(bob_pk_bytes.clone(), &object_id, None, None)
        .expect("Failed to create PRE JWT");

    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    // Initiate re-encryption using threshold, total_nodes, and public_polynomial from bulletin
    let pre_response_bytes = pre_coordinator
        .initiate_reencryption(
            "wrong-key-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await
        .expect("PRE should succeed");

    let pre_response: PreResponse = serde_json::from_slice(&pre_response_bytes).unwrap();
    let PreResponse::Direct { xnc_cmt, secret } = pre_response else {
        panic!("expected a direct PRE response")
    };

    // Eve tries to decrypt with her key using trait methods
    let xnc_cmt_bytes = hex::decode(&xnc_cmt).unwrap();
    let xnc_cmt = <PreImpl as ThresholdDealer>::PublicKey::from_bytes(&xnc_cmt_bytes).unwrap();

    let decrypt_result = PreImpl::decrypt_secret(
        &aggregate_pk,
        &xnc_cmt,
        &eve_sk, // Wrong key!
        &secret,
        &ciphertext_context,
    );

    assert!(
        decrypt_result.is_err(),
        "Decryption with wrong key should fail"
    );
    println!("SUCCESS! Decryption correctly failed with wrong private key");

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test that PRE fails when an invalid JWT token is sent to peer nodes
#[tokio::test]
#[serial_test::serial]
async fn test_pre_fails_with_invalid_jwt_token() {
    let db_name = "test_pre_fails_with_invalid_jwt_token";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Failure Test (Invalid JWT Token) ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    // Create authenticated request
    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Alice encrypts
    let secret_message = b"Secret that should not be re-encrypted with bad token";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Bob's keys
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    // PRE with invalid token
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Use a completely invalid JWT token
    let invalid_token = "not-a-valid-jwt-token".to_string();

    let (reader_auth_context, bob_pk_signature) =
        plain_reader_auth_context_and_signature(&object_id, &bob_sk, &bob_pk);

    // Initiate re-encryption using threshold, total_nodes, and public_polynomial from bulletin
    let pre_result = pre_coordinator
        .initiate_reencryption(
            "invalid-token-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(invalid_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await;

    assert!(
        pre_result.is_err(),
        "PRE should fail with invalid JWT token"
    );

    let error = pre_result.unwrap_err();
    println!("PRE correctly failed with error: {}", error);
    // When peers reject due to invalid JWT, the initiator may surface either the
    // underlying auth failure or, after early verification/filtering, insufficient
    // verified shares.
    assert!(
        error.to_string().contains("Unauthorized")
            || error.to_string().contains("JWT")
            || error.to_string().contains("validation")
            || error.to_string().contains("Insufficient responses")
            || error.to_string().contains("Insufficient shares"),
        "Error should indicate authentication failure or insufficient verified shares due to peer rejection: {}",
        error
    );

    // Verify pre_response was cleaned up even though PRE failed
    // This tests the cleanup-on-error behavior added to initiate_reencryption
    let remaining_responses = network
        .alice
        .app_state
        .pre_response_state
        .get_responses("invalid-token-pre-request")
        .await;
    assert!(
        remaining_responses.is_none(),
        "pre_response should be cleaned up after PRE failure"
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test that PRE fails when the WebAuthn assertion claims a DID it doesn't actually
/// control — signed by a different P-256 key than the one `issuer_did` decodes to. Every
/// peer independently re-verifies the raw assertion bytes (never trusting the leader's word
/// that auth already passed, mirroring [`test_pre_fails_with_invalid_jwt_token`] for the
/// WebAuthn path), so this should fail the same way an invalid JWT does.
#[tokio::test]
#[serial_test::serial]
async fn test_pre_fails_with_forged_webauthn_assertion() {
    const WEBAUTHN_RP_ID: &str = "orbis-pre.test";
    const WEBAUTHN_ORIGIN: &str = "https://orbis-pre.test";

    let db_name = "test_pre_fails_with_forged_webauthn_assertion";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Failure Test (Forged WebAuthn Assertion) ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre_and_webauthn(
        true,
        true,
        db_name,
        WEBAUTHN_RP_ID,
        WEBAUTHN_ORIGIN,
    )
    .await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    // Create authenticated request
    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Alice encrypts
    let secret_message = b"Secret that should not be re-encrypted with a forged assertion";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Bob's keys
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    let (reader_auth_context, bob_pk_signature) =
        plain_reader_auth_context_and_signature(&object_id, &bob_sk, &bob_pk);

    // The assertion is built honestly around the real request (same object_id/rdr_pk a peer
    // will see in `PreRequestContext`) so the *only* thing wrong with it is the signing key —
    // isolating the test to the signature check, not an incidental mismatch.
    let mut claimed_scalar = [0u8; 32];
    claimed_scalar[31] = 92;
    let claimed_key = SigningKey::from_bytes((&claimed_scalar).into())
        .expect("small nonzero scalar is a valid P-256 key");
    let claimed_compressed_pubkey: [u8; 33] = claimed_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed P-256 point is 33 bytes");
    let claimed_issuer_did = authn::did_from_p256_public_key(&claimed_compressed_pubkey);

    let mut actual_signer_scalar = [0u8; 32];
    actual_signer_scalar[31] = 93;
    let actual_signer_key = SigningKey::from_bytes((&actual_signer_scalar).into())
        .expect("small nonzero scalar is a valid P-256 key");

    let issued_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs();
    let expiry = issued_at + 300;
    let nonce = [9u8; 16];
    let operation = PreOperation {
        object_id: object_id.clone(),
        rdr_pk: bob_pk_bytes.clone(),
        derivation: None,
        salt: None,
        issued_at,
        expiry,
        nonce,
    };
    let assertion = orbis_webauthn::build_test_assertion(
        &actual_signer_key,
        WEBAUTHN_RP_ID,
        WEBAUTHN_ORIGIN,
        &operation.canonical_bytes(),
    );
    let forged_evidence = orbis_webauthn::WebAuthnEvidence {
        issuer_did: claimed_issuer_did,
        authenticator_data: assertion.authenticator_data,
        client_data_json: assertion.client_data_json,
        signature: assertion.signature,
        issued_at,
        expiry,
        nonce: nonce.to_vec(),
    };

    // Initiate re-encryption using threshold, total_nodes, and public_polynomial from bulletin
    let pre_result = pre_coordinator
        .initiate_reencryption(
            "forged-webauthn-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: None,
                webauthn_assertion: Some(forged_evidence),
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await;

    assert!(
        pre_result.is_err(),
        "PRE should fail with forged WebAuthn assertion"
    );

    let error = pre_result.unwrap_err();
    println!("PRE correctly failed with error: {}", error);
    // When peers reject due to a forged assertion, the initiator may surface either the
    // underlying auth failure or, after early verification/filtering, insufficient
    // verified shares.
    assert!(
        error.to_string().contains("Unauthorized")
            || error.to_string().contains("WebAuthn")
            || error.to_string().contains("validation")
            || error.to_string().contains("Insufficient responses")
            || error.to_string().contains("Insufficient shares"),
        "Error should indicate authentication failure or insufficient verified shares due to peer rejection: {}",
        error
    );

    // Verify pre_response was cleaned up even though PRE failed
    let remaining_responses = network
        .alice
        .app_state
        .pre_response_state
        .get_responses("forged-webauthn-pre-request")
        .await;
    assert!(
        remaining_responses.is_none(),
        "pre_response should be cleaned up after PRE failure"
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test that PRE fails when JWT claims don't match the request parameters
#[tokio::test]
#[serial_test::serial]
async fn test_pre_fails_with_mismatched_jwt_claims() {
    let db_name = "test_pre_fails_with_mismatched_jwt_claims";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Failure Test (Mismatched JWT Claims) ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Alice encrypts
    let secret_message = b"Secret with mismatched claims";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Bob's keys
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    // PRE with token that has WRONG claims (different rdr_pk)
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Create a valid JWT but with wrong rdr_pk claim
    let wrong_rdr_pk = vec![0u8; 32]; // Zero bytes - doesn't match bob_pk_bytes

    let (mismatched_token, _) = test_keys
        .create_pre_jwt(
            wrong_rdr_pk, // Wrong rdr_pk - doesn't match bob_pk_bytes
            &object_id,
            None,
            None,
        )
        .expect("Failed to create JWT");

    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &mismatched_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    // Initiate re-encryption using threshold, total_nodes, and public_polynomial from bulletin
    let pre_result = pre_coordinator
        .initiate_reencryption(
            "mismatched-claims-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes, // Actual rdr_pk doesn't match JWT claim
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(mismatched_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await;

    assert!(
        pre_result.is_err(),
        "PRE should fail when JWT claims don't match request"
    );

    let error = pre_result.unwrap_err();
    println!("PRE correctly failed with error: {}", error);
    // When peers reject due to claim mismatch, the initiator may surface either the
    // underlying auth failure or, after early verification/filtering, insufficient
    // verified shares.
    assert!(
        error.to_string().contains("Unauthorized")
            || error.to_string().contains("rdr_pk")
            || error.to_string().contains("match")
            || error.to_string().contains("Insufficient responses")
            || error.to_string().contains("Insufficient shares"),
        "Error should indicate claim mismatch or insufficient verified shares due to peer rejection: {}",
        error
    );

    // Verify pre_response was cleaned up even though PRE failed
    let remaining_responses = network
        .alice
        .app_state
        .pre_response_state
        .get_responses("mismatched-claims-pre-request")
        .await;
    assert!(
        remaining_responses.is_none(),
        "pre_response should be cleaned up after PRE failure"
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

#[tokio::test]
#[serial_test::serial]
async fn test_start_pre_fails_missing_auth_header() {
    let db_name = "test_start_pre_fails_missing_auth_header";
    let db_path = test_db_path(db_name);
    let app_state = create_test_app_state_default(db_name).await;
    let service = PreServiceImpl::<DkgImpl, PreImpl>::with_routes(app_state, &network::V0);

    let request = StartPreRequest {
        rdr_pk: b"def456".to_vec(),
        object_id: "".to_string(),
        derivation: None,
        salt: None,
        valid_window: None,
        document: None,
        rdr_pk_signature: None,
        audit_target_object_id: None,
        webauthn_assertion: None,
        email_assertion: None,
        zk_ticket_assertion: None,
    };

    // Create request WITHOUT authentication header
    let tonic_request = Request::new(request);

    let result = service.start_pre(tonic_request).await;

    assert!(
        result.is_err(),
        "start_pre should fail when Authorization header is missing"
    );

    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Error code should be Unauthenticated for missing auth header"
    );

    assert!(
        status.message().contains("Unauthorized"),
        "Error message should indicate missing authorization: {}",
        status.message()
    );
    cleanup_db(&db_path);
}

#[tokio::test]
#[serial_test::serial]
async fn test_start_pre_fails_malformed_jwt() {
    let db_name = "test_start_pre_fails_malformed_jwt";
    let db_path = test_db_path(db_name);
    let app_state = create_test_app_state_default(db_name).await;
    let service = PreServiceImpl::<DkgImpl, PreImpl>::with_routes(app_state, &network::V0);

    let request = StartPreRequest {
        rdr_pk: b"def456".to_vec(),
        object_id: "".to_string(),
        derivation: None,
        salt: None,
        valid_window: None,
        document: None,
        rdr_pk_signature: None,
        audit_target_object_id: None,
        webauthn_assertion: None,
        email_assertion: None,
        zk_ticket_assertion: None,
    };

    // Create request with malformed JWT (not a valid JWT structure)
    let tonic_request = create_authenticated_request(request, "not-a-valid-jwt-token").unwrap();

    let result = service.start_pre(tonic_request).await;

    assert!(
        result.is_err(),
        "start_pre should fail with malformed JWT token"
    );

    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Error code should be Unauthenticated for malformed JWT"
    );
    cleanup_db(&db_path);
}

#[tokio::test]
#[serial_test::serial]
async fn test_start_pre_fails_wrong_signature() {
    let db_name = "test_start_pre_fails_wrong_signature";
    let db_path = test_db_path(db_name);
    let app_state = create_test_app_state_default(db_name).await;
    let service = PreServiceImpl::<DkgImpl, PreImpl>::with_routes(app_state, &network::V0);

    let object_id = "object_id_test".to_string();

    // Create a valid JWT with key_pair_1
    let key_pair_1 = TestKeyPair::new();
    let (valid_token, _) = key_pair_1
        .create_pre_jwt(b"def456".to_vec(), &object_id, None, None)
        .expect("Failed to create JWT");

    // Tamper with the signature by changing a character
    // JWT format: header.payload.signature
    let parts: Vec<&str> = valid_token.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT should have 3 parts");

    // Modify the signature portion to invalidate it
    let mut tampered_sig = parts[2].to_string();
    if let Some(c) = tampered_sig.pop() {
        // Change the last character to invalidate the signature
        let new_char = if c == 'A' { 'B' } else { 'A' };
        tampered_sig.push(new_char);
    }
    let tampered_token = format!("{}.{}.{}", parts[0], parts[1], tampered_sig);

    let request = StartPreRequest {
        rdr_pk: b"def456".to_vec(),
        object_id: "".to_string(),
        derivation: None,
        salt: None,
        valid_window: None,
        document: None,
        rdr_pk_signature: None,
        audit_target_object_id: None,
        webauthn_assertion: None,
        email_assertion: None,
        zk_ticket_assertion: None,
    };

    let tonic_request = create_authenticated_request(request, &tampered_token).unwrap();

    let result = service.start_pre(tonic_request).await;

    assert!(
        result.is_err(),
        "start_pre should fail with tampered JWT signature"
    );

    let status = result.unwrap_err();
    assert_eq!(
        status.code(),
        tonic::Code::Unauthenticated,
        "Error code should be Unauthenticated for invalid signature"
    );
    cleanup_db(&db_path);
}

/// A JWT is recorded by the `jti` guard only once `start_pre` reaches a
/// successful ACP decision — not merely for presenting a validly-signed
/// token. A request that fails earlier in the flow (no such document, so
/// `check_policy_access` is never reached) must not consume the guard's
/// capacity: retrying with the same token hits the same non-replay failure
/// again, not a replay rejection. This is what stops an authenticated-but-
/// never-authorized caller from burning the shared replay cache with tokens
/// that were always going to fail.
#[tokio::test]
#[serial_test::serial]
async fn test_start_pre_does_not_record_jti_before_authorization() {
    let db_name = "test_start_pre_does_not_record_jti_before_authorization";
    let db_path = test_db_path(db_name);
    let app_state = create_test_app_state_default(db_name).await;
    let service = PreServiceImpl::<DkgImpl, PreImpl>::with_routes(app_state, &network::V0);

    let rdr_pk = b"reader-pk".to_vec();
    let object_id = "replayed-object".to_string();
    let (token, _) = TestKeyPair::new()
        .create_pre_jwt(rdr_pk.clone(), &object_id, None, None)
        .expect("create PRE JWT");

    let make_request = || StartPreRequest {
        rdr_pk: rdr_pk.clone(),
        object_id: object_id.clone(),
        derivation: None,
        salt: None,
        valid_window: None,
        document: None,
        rdr_pk_signature: None,
        audit_target_object_id: None,
        webauthn_assertion: None,
        email_assertion: None,
        zk_ticket_assertion: None,
    };

    // First call: JWT and claims are valid, but the flow fails before
    // `check_policy_access` (no such document), so the jti guard is never
    // reached at all.
    let first = service
        .start_pre(create_authenticated_request(make_request(), &token).unwrap())
        .await
        .expect_err("no such document in the bulletin");
    assert!(
        !first.message().contains("already been used"),
        "first use must not be treated as a replay: {}",
        first.message()
    );

    // Same token again: since the first attempt never reached authorization,
    // nothing was recorded — this hits the same non-replay failure, not the
    // single-use guard.
    let second = service
        .start_pre(create_authenticated_request(make_request(), &token).unwrap())
        .await
        .expect_err("no such document in the bulletin, again");
    assert!(
        !second.message().contains("already been used"),
        "a token that never reached authorization must stay usable: {}",
        second.message()
    );

    cleanup_db(&db_path);
}

/// Test that PRE fails when wrong derivation is used for decryption
///
/// This test verifies that if Alice encrypts with derivation D1, and Bob tries
/// to decrypt using derivation D2, the decryption fails (AES-GCM auth failure).
#[tokio::test]
#[serial_test::serial]
async fn test_pre_fails_with_wrong_derivation() {
    let db_name = "test_pre_fails_with_wrong_derivation";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Failure Test (Wrong Derivation) ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Alice encrypts WITH derivation
    let secret_message = b"Secret encrypted with specific derivation";
    let correct_derivation = b"correct_derivation_path".to_vec();
    let wrong_derivation = b"wrong_derivation_path".to_vec();

    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) = PreImpl::encrypt_secret(
        &aggregate_pk,
        secret_message,
        Some(&correct_derivation),
        &ciphertext_context,
    )
    .expect("Encryption with derivation should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Bob's keys
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    // PRE with CORRECT derivation (re-encryption should work)
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Create PRE JWT token with CORRECT derivation
    let (pre_token, _) = test_keys
        .create_pre_jwt(
            bob_pk_bytes.clone(),
            &object_id,
            Some(correct_derivation.clone()),
            None,
        )
        .expect("Failed to create PRE JWT");

    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        Some(correct_derivation.clone()),
    );

    // Initiate re-encryption with CORRECT derivation
    let pre_response_bytes = pre_coordinator
        .initiate_reencryption(
            "correct-derivation-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes: ring_pk_bytes.clone(),
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes.clone(),
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes.clone(),
                rdr_pk_signature: bob_pk_signature,
                object_id: object_id.clone(),
                token_string: Some(pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: Some(correct_derivation.clone()),
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await
        .expect("PRE with correct derivation should succeed");

    let pre_response: PreResponse = serde_json::from_slice(&pre_response_bytes).unwrap();
    let PreResponse::Direct { xnc_cmt, secret } = pre_response else {
        panic!("expected a direct PRE response")
    };

    // Bob decrypts with CORRECT derivation - should succeed
    let xnc_cmt_bytes = hex::decode(&xnc_cmt).unwrap();
    let xnc_cmt = <PreImpl as ThresholdDealer>::PublicKey::from_bytes(&xnc_cmt_bytes).unwrap();

    // Compute correct derived_pk for decryption
    let correct_effective_pk =
        PreImpl::derive_public_key(&aggregate_pk, &correct_derivation).unwrap();

    let decrypt_result_correct = PreImpl::decrypt_secret(
        &correct_effective_pk,
        &xnc_cmt,
        &bob_sk,
        &secret,
        &ciphertext_context,
    );

    assert!(
        decrypt_result_correct.is_ok(),
        "Decryption with correct derivation should succeed"
    );
    assert_eq!(
        decrypt_result_correct.unwrap(),
        secret_message,
        "Decrypted message should match original"
    );
    println!("Decryption with correct derivation succeeded!");

    // Now try to decrypt with WRONG derivation - should fail
    let wrong_effective_pk = PreImpl::derive_public_key(&aggregate_pk, &wrong_derivation).unwrap();

    let decrypt_result_wrong = PreImpl::decrypt_secret(
        &wrong_effective_pk,
        &xnc_cmt,
        &bob_sk,
        &secret,
        &ciphertext_context,
    );

    assert!(
        decrypt_result_wrong.is_err(),
        "Decryption with wrong derivation should fail"
    );

    // Also verify that using no derivation (ring_pk directly) fails
    let decrypt_result_no_derivation = PreImpl::decrypt_secret(
        &aggregate_pk,
        &xnc_cmt,
        &bob_sk,
        &secret,
        &ciphertext_context,
    );

    assert!(
        decrypt_result_no_derivation.is_err(),
        "Decryption without derivation should fail when secret was encrypted with derivation"
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test that PRE fails when the document has a tampered encryption proof
///
/// This test verifies that if a document is stored in the bulletin with a
/// bad proof (e.g. tampered challenge bytes), the PRE nodes reject the
/// re-encryption request because policy binding verification fails.
#[tokio::test]
#[serial_test::serial]
async fn test_pre_fails_with_bad_proof() {
    let db_name = "test_pre_fails_with_bad_proof";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    println!("=== Starting PRE Failure Test (Bad Proof) ===\n");

    // Setup network
    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Run DKG
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);

    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };

    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");

    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;

    // Deserialize the aggregate public key from the ring payload
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // Alice encrypts
    let secret_message = b"Secret with tampered proof";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, mut proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    // Tamper with the proof by flipping a byte in the challenge
    if let Some(byte) = proof.challenge.first_mut() {
        *byte ^= 0xFF;
    }

    // Bob's keys
    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    // PRE
    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );
    let pre_peer_ids = peer_ids.clone();

    // Store the document in the bulletin with the TAMPERED proof
    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    // Create PRE JWT token
    let (pre_token, _) = test_keys
        .create_pre_jwt(bob_pk_bytes.clone(), &object_id, None, None)
        .expect("Failed to create PRE JWT");

    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    // Attempt re-encryption — should fail because proof verification fails on peer nodes
    let pre_result = pre_coordinator
        .initiate_reencryption(
            "bad-proof-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids: pre_peer_ids.clone(),
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await;

    assert!(
        pre_result.is_err(),
        "PRE should fail when document has a tampered proof"
    );

    let error = pre_result.unwrap_err();
    println!("PRE correctly failed with error: {}", error);
    // With early verification, peers that answer with a bad proof no longer count toward
    // the threshold, so the coordinator fails on insufficient verified shares.
    assert!(
        error.to_string().contains("Insufficient shares"),
        "Error should indicate insufficient verified shares: {}",
        error
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// Test that a responder whose local generation doesn't match the coordinator's pinned
/// snapshot (`PreRequestContext::pinned_public_polynomial`) rejects the request instead of
/// releasing a share from the wrong generation.
///
/// After a real DKG, Bob's and Charlie's on-disk `RingShareBundle.public_polynomial` are
/// overwritten with an unrelated (but well-formed) polynomial, simulating a node that has
/// locally rotated to a different generation than the one the coordinator resolved. Both
/// peers' responses are then rejected by `handle_reencrypt_request`'s pinned-generation
/// check, leaving only Alice's own (uncorrupted) local share — below threshold for a 3-node
/// ring, so the overall request fails with `InsufficientShares`, mirroring the assertion
/// style of `test_pre_fails_with_bad_proof` for a different per-peer rejection reason.
#[tokio::test]
#[serial_test::serial]
async fn test_pre_rejects_peers_with_mismatched_pinned_generation() {
    let db_name = "test_pre_rejects_peers_with_mismatched_pinned_generation";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);
    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };
    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");
    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let ring_payload = wait_for_dkg_completion(&network).await;
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    // An unrelated but well-formed polynomial — simulates Bob and Charlie having locally
    // rotated to a different generation than the one the coordinator resolved.
    let mut mismatched_dkg_node =
        DkgImpl::new(1, 1, 1, 99, DkgRole::Standard).expect("create mismatched DKG node");
    mismatched_dkg_node
        .generate_polynomial(DkgMode::Refresh)
        .expect("generate mismatched polynomial");
    let mismatched_pub_poly = mismatched_dkg_node
        .compute_public_polynomial()
        .expect("compute mismatched public polynomial");
    let mismatched_public_polynomial_hex =
        hex::encode(CryptoSerialize::to_bytes(&mismatched_pub_poly).expect("serialize"));

    for node in [&network.bob, &network.charlie] {
        let mut bundle = RingShareBundle::load(&node.app_state.local_storage, &aggregate_pk)
            .expect("load real ring share bundle");
        bundle.public_polynomial = mismatched_public_polynomial_hex.clone();
        bundle
            .save(&node.app_state.local_storage, &aggregate_pk)
            .expect("save corrupted ring share bundle");
    }

    let secret_message = b"Secret behind a pinned-generation mismatch";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );

    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");
    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    let (pre_token, _) = test_keys
        .create_pre_jwt(bob_pk_bytes.clone(), &object_id, None, None)
        .expect("Failed to create PRE JWT");
    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    let pre_result = pre_coordinator
        .initiate_reencryption(
            "pinned-generation-mismatch-pre-request".to_string(),
            RingConfig {
                ring_id: String::new(),
                ring_pk_bytes,
                peer_ids,
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await;

    let error = pre_result.expect_err(
        "PRE should fail: both network peers reject on pinned-generation mismatch, leaving \
         only Alice's own share",
    );
    assert!(
        error.to_string().contains("Insufficient shares"),
        "Error should indicate insufficient verified shares: {}",
        error
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

/// End-to-end test for the `pre_share_endpoints` delivery mode: after a real DKG,
/// every participant (the local relayer and both network peers) signs and uploads
/// its own envelope to a mocked Defra endpoint instead of returning a share
/// directly, and the coordinator assembles a `PreResponse::Stored` manifest from
/// their acks. Verifies not just that the pipeline reports success, but that each
/// node actually POSTed a genuinely signed, correctly-pinned envelope — inspected
/// directly from the mock server's recorded requests.
#[tokio::test]
#[serial_test::serial]
async fn test_pre_with_defra_stored_delivery_end_to_end() {
    let db_name = "test_pre_with_defra_stored_delivery_end_to_end";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];

    let mut network = setup_three_node_network_with_pre(true, true, true, db_name).await;
    let peer_ids = network.get_all_peer_ids();

    // Each participant gets its own docID, derived from its own node key in the
    // upload body — a real DefraDB content-addresses by document, so two
    // different participants' envelopes never collide on one locator. Needed
    // so the retrieval/recovery round trip added below can actually tell
    // participants' entries apart by locator, the same way a real deployment
    // would.
    struct StoreByParticipant;
    impl wiremock::Respond for StoreByParticipant {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("valid JSON body");
            let participant = body["participant"].as_str().expect("participant field");
            wiremock::ResponseTemplate::new(200).set_body_json([format!("bae-{participant}")])
        }
    }

    let mock_server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(format!(
            "/api/v0/collections/{}",
            pre_share::PRE_SHARE_COLLECTION
        )))
        .respond_with(StoreByParticipant)
        .mount(&mock_server)
        .await;

    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);
    let request = StartDkgRequest {
        ring_id: TEST_FRESH_DKG_RING_ID.to_string(),
    };
    let test_keys = TestKeyPair::new();
    let token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("Failed to create JWT");
    let result = node1_service
        .start_dkg(create_authenticated_request(request, &token).unwrap())
        .await;
    assert!(result.is_ok());

    let mut ring_payload = wait_for_dkg_completion(&network).await;
    let ring_pk_bytes = hex::decode(&ring_payload.ring_pk).expect("decode ring_pk hex");
    let aggregate_pk =
        <DkgImpl as Dkg>::PublicKey::from_bytes(&ring_pk_bytes).expect("deserialize public key");

    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("PRE tests require DummyBulletin");

    // Every responder resolves its own `RingPayload` independently from the bulletin
    // (`handle_reencrypt_request` -> `resolve_document_and_ring_payloads`) — the
    // `RingConfig.pre_share_endpoints` the initiator uses below only affects its own
    // view, so the bulletin-published ring payload must carry it too, exactly as a
    // real ring-config update would.
    let ring_post = get_test_ring_post(dummy_bulletin);
    ring_payload.pre_share_endpoints = vec![mock_server.uri()];
    dummy_bulletin
        .set_ring(ring_post.id.clone(), ring_payload.clone())
        .expect("update ring payload with pre_share_endpoints");

    let secret_message = b"Secret stored in Defra";
    let ciphertext_context = generate_test_context(&ring_pk_bytes);
    let (_, encrypted_secret, proof) =
        PreImpl::encrypt_secret(&aggregate_pk, secret_message, None, &ciphertext_context)
            .expect("Encryption should succeed");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).unwrap();

    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).unwrap();

    let pre_coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(network.alice.app_state.clone()),
        &::network::V0,
    );

    let object_id = setup_document_in_bulletin(dummy_bulletin, &secret_bytes, proof).await;

    let (pre_token, _) = test_keys
        .create_pre_jwt(bob_pk_bytes.clone(), &object_id, None, None)
        .expect("Failed to create PRE JWT");
    let (reader_auth_context, bob_pk_signature) = sign_pre_request(
        dummy_bulletin,
        &ring_payload,
        &pre_token,
        &object_id,
        &bob_sk,
        &bob_pk,
        None,
    );

    let request_id = "defra-stored-delivery-pre-request".to_string();
    let pre_result = pre_coordinator
        .initiate_reencryption(
            request_id.clone(),
            RingConfig {
                // Real ring ID (not the usual test shortcut of leaving this blank) —
                // each responder independently resolves its own `report_context.ring_id`
                // from the bulletin-published ring payload, and the new retrieval round
                // trip below cross-checks the manifest's `ring_id` against each fetched
                // envelope's own signed statement, so they must genuinely agree here.
                ring_id: ring_post.id.clone(),
                ring_pk_bytes: ring_pk_bytes.clone(),
                peer_ids,
                peer_node_keys: ring_payload.peer_node_keys.clone(),
                threshold: ring_payload.threshold as usize,
                total_participants: ring_payload.peer_node_keys.len(),
                public_polynomial_hex: RingPolyState::load_from_ring_pk_hex(
                    &network.alice.app_state.local_storage,
                    &ring_payload.ring_pk,
                )
                .expect("load RingPolyState")
                .public_polynomial,
                pre_share_endpoints: vec![mock_server.uri()],
            },
            secret_bytes,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some(pre_token),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(dummy_bulletin, &ring_payload, None, None),
            reader_auth_context,
            None,
        )
        .await
        .expect("Defra-backed PRE should succeed");

    let response: PreResponse =
        serde_json::from_slice(&pre_result).expect("deserialize PreResponse");
    let PreResponse::Stored(stored) = response else {
        panic!("expected a Stored response");
    };
    // At least threshold entries — may exceed it when extra acks arrive fast enough
    // to land in the post-early-exit sweep, matching `finalize_reencryption`'s own
    // "at least threshold" contract for the direct-delivery path.
    assert!(
        stored.entries.len() >= ring_payload.threshold as usize,
        "manifest should have at least threshold entries, got {}",
        stored.entries.len()
    );
    assert_eq!(stored.request_id, request_id);

    // Independently verify, for every entry that actually made it into the
    // manifest, that the corresponding POST really carried a genuinely signed,
    // correctly-pinned envelope — proves the pipeline's success report is backed by
    // real signatures, not just that it returned without error. Every participant
    // may have POSTed successfully (three, here), but only `entries.len()` of them
    // are guaranteed to appear in the manifest — the rest can be diverted to the
    // post-threshold background drain once ack-threshold completes early; see the
    // plan's "cleanup policy for in-flight uploads" note.
    let requests = mock_server
        .received_requests()
        .await
        .expect("requests recorded");
    assert!(
        requests.len() >= stored.entries.len(),
        "every manifest entry must have a corresponding POST"
    );
    for entry in &stored.entries {
        let request = requests
            .iter()
            .find(|request| {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("valid JSON body");
                body["participant"].as_str() == Some(entry.responder_node_key.as_str())
            })
            .unwrap_or_else(|| panic!("no POST found for entry {}", entry.responder_node_key));
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("valid JSON body");
        let envelope_json = body["envelope"].as_str().expect("envelope field");
        let envelope: pre_share::SignedStoredShareEnvelope =
            serde_json::from_str(envelope_json).expect("valid envelope JSON");
        envelope
            .verify(&entry.responder_node_key)
            .expect("envelope signature should verify");
        assert_eq!(
            envelope.envelope.pinned_public_polynomial,
            stored.pinned_public_polynomial
        );
        assert_eq!(envelope.envelope.statement.request_id, request_id);
        assert_eq!(envelope.envelope.statement.from_node_id, entry.from_node_id);
    }

    // Full reader-side round trip (Step 5 of the Defra PRE-Share Storage plan):
    // mount a GET responder for every participant's genuinely uploaded envelope
    // (so retrieval-by-locator actually works, the same way a real DefraDB
    // would), assemble the manifest the service layer would hand back
    // (`encode_pre_response` just adds `context`, already in scope here), and
    // confirm `pre_share::recover_from_manifest` — the exact function
    // `cli-tool`'s reader path calls — fetches, verifies, and recovers from
    // this *real* multi-node coordinator output, recovering the same
    // plaintext the direct-delivery path would.
    for request in &requests {
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("valid JSON body");
        let participant = body["participant"].as_str().expect("participant field");
        let envelope_json = body["envelope"]
            .as_str()
            .expect("envelope field")
            .to_string();
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!(
                "/api/v0/collections/{}/document/bae-{participant}",
                pre_share::PRE_SHARE_COLLECTION
            )))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "envelope": envelope_json,
                })),
            )
            .mount(&mock_server)
            .await;
    }

    let manifest = pre_share::PreShareRetrievalManifest {
        manifest_version: pre_share::PRE_SHARE_MANIFEST_VERSION,
        request_id: stored.request_id.clone(),
        ring_id: stored.ring_id.clone(),
        ring_pk: stored.ring_pk.clone(),
        threshold: stored.threshold,
        total_participants: stored.total_participants,
        pinned_public_polynomial: stored.pinned_public_polynomial.clone(),
        rdr_pk_bytes: stored.rdr_pk_bytes.clone(),
        object_id: stored.object_id.clone(),
        secret: stored.secret.clone(),
        context: ciphertext_context.clone(),
        pre_share_endpoints: stored.pre_share_endpoints.clone(),
        entries: stored.entries.clone(),
    };

    let recovered = pre_share::recover_from_manifest(&manifest, "")
        .await
        .expect(
            "recover_from_manifest should succeed against the real coordinator-produced manifest",
        );

    let decrypted = PreImpl::decrypt_secret(
        &aggregate_pk,
        &recovered.xnc_cmt,
        &bob_sk,
        &manifest.secret,
        &manifest.context,
    )
    .expect("decrypt_secret should succeed");
    assert_eq!(decrypted, secret_message);

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown");
    for path in &db_paths {
        cleanup_db(path);
    }
}

#[tokio::test]
#[serial_test::serial]
async fn test_local_pre_share_verification_failure_is_not_counted() {
    let db_name = "test_local_pre_share_verification_failure_is_not_counted";
    let db_path = test_db_path(db_name);
    let bulletin = Arc::new(DummyBulletin::new().await.unwrap());
    let app_state = crate::helpers::test_helpers::create_test_app_state_with_bulletin(
        true,
        bulletin.clone(),
        db_name,
    )
    .await;

    let mut dkg_node = DkgImpl::new(1, 1, 1, 42, DkgRole::Standard).expect("create DKG node");
    dkg_node
        .generate_polynomial(DkgMode::Fresh)
        .expect("generate polynomial");
    let pri_share = dkg_node
        .compute_secret_share()
        .expect("compute local secret share");
    let aggregate_pk = dkg_node
        .compute_aggregate_public_key()
        .expect("compute aggregate public key");

    let mut mismatched_dkg_node =
        DkgImpl::new(1, 1, 1, 43, DkgRole::Standard).expect("create mismatched DKG node");
    mismatched_dkg_node
        .generate_polynomial(DkgMode::Refresh)
        .expect("generate mismatched polynomial");
    let mismatched_pub_poly = mismatched_dkg_node
        .compute_public_polynomial()
        .expect("compute mismatched public polynomial");

    let share_bytes = CryptoSerialize::to_bytes(&pri_share).expect("serialize private share");
    let mismatched_pub_poly_bytes =
        CryptoSerialize::to_bytes(&mismatched_pub_poly).expect("serialize mismatched polynomial");
    let ring_pk_bytes =
        CryptoSerialize::to_bytes(&aggregate_pk).expect("serialize aggregate public key");
    let mismatched_public_polynomial_hex = hex::encode(&mismatched_pub_poly_bytes);

    RingShareBundle {
        share_bytes: Zeroizing::new(share_bytes),
        public_polynomial: mismatched_public_polynomial_hex.clone(),
        last_pss: 0,
    }
    .save(&app_state.local_storage, &aggregate_pk)
    .expect("save local ring share bundle");

    let (bob_sk, bob_pk) = PreImpl::generate_keypair();
    let bob_pk_bytes = CryptoSerialize::to_bytes(&bob_pk).expect("serialize reader public key");
    let (_, encrypted_secret, proof) = PreImpl::encrypt_secret(
        &aggregate_pk,
        b"local verification failure",
        None,
        &generate_test_context(&ring_pk_bytes),
    )
    .expect("encrypt secret");
    let secret_bytes = serde_json::to_vec(&encrypted_secret).expect("serialize secret");

    let ring_id = "local-verify-failure-ring";
    let ring = RingPayload {
        ring_pk: hex::encode(&ring_pk_bytes),
        ..Default::default()
    };
    bulletin.set_ring(ring_id.into(), ring.clone()).unwrap();
    let object_id = setup_document_in_bulletin(&bulletin, &secret_bytes, proof).await;
    let (reader_auth_context, bob_pk_signature) =
        plain_reader_auth_context_and_signature(&object_id, &bob_sk, &bob_pk);
    let request_id = "local-share-verify-failure".to_string();
    assert_eq!(
        app_state
            .pre_response_state
            .init_response_for_version(0, request_id.clone(), &[])
            .await,
        crate::helpers::response_manager::ResponseInitOutcome::Created,
        "response collection should initialize"
    );

    let peer_id = hex::encode(app_state.network.local_peer_id().as_bytes());
    let coordinator = PreCoordinator::<DkgImpl, PreImpl>::with_routes(
        Arc::new(app_state.clone()),
        &::network::V0,
    );
    let result = coordinator
        .initiate_reencryption_inner(
            request_id.clone(),
            RingConfig {
                ring_id: ring_id.into(),
                ring_pk_bytes,
                peer_ids: vec![peer_id],
                peer_node_keys: vec![app_state.node_key.clone()],
                threshold: 1,
                total_participants: 1,
                public_polynomial_hex: mismatched_public_polynomial_hex,
                pre_share_endpoints: vec![],
            },
            secret_bytes,
            1,
            true,
            0,
            PreRequestContext {
                rdr_pk_bytes: bob_pk_bytes,
                rdr_pk_signature: bob_pk_signature,
                object_id,
                token_string: Some("unused".to_string()),
                webauthn_assertion: None,
                email_assertion: None,
                zk_ticket_assertion: None,
                derivation: None,
                salt: None,
                valid_window: None,
                relay_statement: None,
                relay_signature: Vec::new(),
                document: None,
                audit_target_object_id: None,
                pet_evidence: None,
                // Overwritten by `initiate_reencryption_inner` before dispatch; these tests go
                // through the real `initiate_reencryption` entry point.
                pinned_public_polynomial: String::new(),
            },
            test_report_binding(&bulletin, &ring, None, None),
            reader_auth_context,
            None,
        )
        .await;

    app_state
        .pre_response_state
        .remove_response_for_version(0, &request_id)
        .await;

    match result {
        Err(PreError::InsufficientShares { got, need }) => {
            assert_eq!(got, 0, "unverified local share must not be counted");
            assert_eq!(need, 1);
        }
        other => panic!("expected InsufficientShares got=0 need=1, got {other:?}"),
    }

    cleanup_db(&db_path);
}

/// Regression test: check_policy_access must propagate authz denial as an error.
///
/// Before the fix, check_policy_access discarded the boolean returned by authz.check()
/// and always returned Ok(()), silently passing all policy checks.
#[tokio::test]
async fn test_check_policy_access_enforces_authz_denial() {
    struct DenyAuthZ;

    #[async_trait::async_trait]
    impl authz::r#trait::Authz for DenyAuthZ {
        async fn check(&self, _: Vec<u8>, _: &str) -> authz::error::Result<bool> {
            Ok(false)
        }
        async fn capture_evidence(&self, _: Vec<u8>, _: &str) -> authz::error::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        async fn verify_evidence(
            &self,
            _: &[u8],
            _: Vec<u8>,
            _: &str,
        ) -> authz::error::Result<authz::r#trait::VerifiedEvidence> {
            Ok(authz::r#trait::VerifiedEvidence {
                captured_at: 0,
                allowed: false,
            })
        }
    }

    let document_payload = DocumentPayload {
        ring_id: "ring-1".to_string(),
        document: "{}".to_string(),
        proof: "".to_string(),
        policy_id: "policy-1".to_string(),
        resource: "document".to_string(),
        permission: "read".to_string(),
        tier: None,
        timestamp: None,
        pet_tag: None,
        pet_tag_proof: None,
    };

    let result =
        check_policy_access(&DenyAuthZ, &document_payload, "obj-1", "did:key:test", None).await;

    assert!(result.is_err(), "denied authz should return Err");
    assert!(
        matches!(result.unwrap_err(), PreError::Unauthorized(_)),
        "denial should be PreError::Unauthorized"
    );
}

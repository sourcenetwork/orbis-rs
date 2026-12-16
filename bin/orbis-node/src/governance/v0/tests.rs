//! Governance (`StartRingUpdate`) end-to-end tests.

use crate::dkg::v0::service::DkgServiceImpl;
use crate::governance::v0::manifest::{
    GovernanceApprovalManifest, GOVERNANCE_MANIFEST_SCHEMA_VERSION,
};
use crate::governance::v0::service::GovernanceServiceImpl;
use crate::helpers::test_helpers::{
    cleanup_db, create_authenticated_request, create_test_app_state_with_bulletin,
    get_test_ring_post, setup_three_node_network_with_sign, test_db_path, TestKeyPair,
    ThreeNodeNetwork, TEST_FRESH_DKG_RING_ID,
};
use crate::ring_state::RingPolyState;
use bulletin::r#trait::{Bulletin, RingPayload};
use crypto::DkgImpl;
use crypto::SignImpl;
use proto::v0::dkg::{dkg_service_server::DkgService, StartDkgRequest};
use proto::v0::governance::{governance_service_server::GovernanceService, StartRingUpdateRequest};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, Duration};

/// Polls the bulletin for `TEST_FRESH_DKG_RING_ID`'s finalized ring payload.
/// Each protocol's own test module keeps its own copy of this helper (see
/// `sign::v0::tests`/`pre::v0::tests`) rather than sharing one across a
/// private module boundary.
async fn wait_for_dkg_completion(network: &ThreeNodeNetwork) -> RingPayload {
    let check_interval = Duration::from_millis(500);
    let max_wait = Duration::from_secs(60);
    let start = std::time::Instant::now();

    let dummy_bulletin = network
        .dummy_bulletin
        .as_ref()
        .expect("requires DummyBulletin");

    loop {
        let post = get_test_ring_post(dummy_bulletin);
        if !post.payload.is_empty() {
            let ring_payload: RingPayload = post.try_into().expect("parse RingPayload");
            return ring_payload;
        }
        if start.elapsed() > max_wait {
            panic!("DKG did not complete within {} seconds", max_wait.as_secs());
        }
        sleep(check_interval).await;
    }
}

/// Writes the same operator-approval manifest to every one of `nodes`' own
/// `governance_base_path` -- one file per node, since each ring member
/// reads only its own local approval, never another's.
fn install_manifest_everywhere(
    nodes: &[&std::path::Path],
    ring_id: &str,
    proposal_id: &str,
    manifest: &GovernanceApprovalManifest,
) {
    for base in nodes {
        let ring_dir = base.join(ring_id);
        std::fs::create_dir_all(&ring_dir).expect("create governance manifest dir");
        std::fs::write(
            ring_dir.join(format!("{proposal_id}.json")),
            serde_json::to_vec(manifest).expect("serialize governance manifest"),
        )
        .expect("write governance manifest");
    }
}

/// Regression test for the bug where a node that is not itself a ring
/// member -- a pure relay -- could not coordinate a ring self-governance
/// update, because `start_ring_update` used to load the ring's public
/// polynomial only from this node's own local storage, which a non-member
/// never has. This drives the real `start_ring_update` gRPC entrypoint from
/// a fourth node that is not in the ring's `peer_node_keys` at all and
/// never had any local ring state seeded for it, proving the fix
/// (`helpers::ring::resolve_ring_poly_state`): the relay resolves the
/// polynomial over the network instead, every real member independently
/// approves the proposal via its own local manifest, and the resulting
/// threshold-signed update is accepted on-chain.
///
/// Unlike Sign/PRE, governance's `start_ring_update` never calls
/// `build_signed_relay_statement` at all -- see that function's call sites
/// -- so there's no second, committee-membership-only gate to additionally
/// relax here; the polynomial fix alone is enough for a non-member to
/// coordinate a ring update end to end.
#[tokio::test]
#[serial_test::serial]
async fn test_relay_node_not_in_ring_can_start_ring_update() {
    let db_name = "test_relay_node_not_in_ring_can_start_ring_update";
    let db_paths = [
        test_db_path(&format!("{}_1", db_name)),
        test_db_path(&format!("{}_2", db_name)),
        test_db_path(&format!("{}_3", db_name)),
    ];
    let relay_db_name = format!("{}_relay", db_name);

    let mut network = setup_three_node_network_with_sign(true, true, true, db_name).await;

    // Run DKG among alice/bob/charlie only -- the relay node built below is
    // never part of this ring.
    let node1_service =
        DkgServiceImpl::<DkgImpl>::with_routes(network.alice.app_state.clone(), &network::V0);
    let test_keys = TestKeyPair::new();
    let dkg_token = test_keys
        .create_dkg_jwt(TEST_FRESH_DKG_RING_ID)
        .expect("create DKG JWT");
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

    let real_ring_payload = wait_for_dkg_completion(&network).await;

    // Governance manifests are only ever looked up under a canonical
    // lowercase-hex ring/proposal id (`is_canonical_hex_id`), unlike this
    // fixture's own human-readable `TEST_FRESH_DKG_RING_ID`. Re-post the
    // exact same real, DKG'd committee (same ring_pk, same peer_node_keys,
    // same threshold -- so every peer's own local share/polynomial still
    // resolves correctly) under a fresh canonical id instead of trying to
    // rename the fixture's own ring.
    let ring_id = hex::encode(Sha256::digest(b"governance-relay-test-ring"));
    let proposal_id = hex::encode(Sha256::digest(b"governance-relay-test-proposal"));
    let ring_payload = RingPayload {
        ring_pk: real_ring_payload.ring_pk.clone(),
        ..real_ring_payload
    };
    let dummy_bulletin = network
        .dummy_bulletin
        .clone()
        .expect("requires DummyBulletin");
    dummy_bulletin
        .set_ring(ring_id.clone(), ring_payload.clone())
        .expect("seed governance-relay-test ring");

    let update = serde_json::json!({"SetPssInterval": 90_000});
    let expected_sequence = ring_payload.block_number_nonce;
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let manifest = GovernanceApprovalManifest {
        schema_version: GOVERNANCE_MANIFEST_SCHEMA_VERSION,
        deployment_id: 1,
        deployment_root: "00".repeat(32),
        ring_id: ring_id.clone(),
        expected_sequence,
        expires_at,
        update: update.clone(),
    };
    install_manifest_everywhere(
        &[
            &network.alice.app_state.governance_base_path,
            &network.bob.app_state.governance_base_path,
            &network.charlie.app_state.governance_base_path,
        ],
        &ring_id,
        &proposal_id,
        &manifest,
    );

    // Build the fourth node: its own fresh network and local storage,
    // sharing the same bulletin as alice/bob/charlie, but registered
    // nowhere as a ring member -- no `peer_node_keys` entry, and (checked
    // below) no local `RingShareBundle`/`RingPolyState` of its own. It also
    // gets no governance manifest: it only coordinates the signing round,
    // it never approves the proposal itself.
    let relay_app_state =
        create_test_app_state_with_bulletin(true, dummy_bulletin.clone(), &relay_db_name).await;
    assert!(
        RingPolyState::load_from_ring_pk_hex(&relay_app_state.local_storage, &ring_payload.ring_pk)
            .is_err(),
        "the relay must not have any local ring state for this ring"
    );
    let relay_service =
        GovernanceServiceImpl::<DkgImpl, SignImpl>::with_routes(relay_app_state, &network::V0);

    // `start_ring_update` is intentionally unauthenticated at this layer --
    // see its own doc comment: coordinating is not approving, so a bogus
    // caller just fails to collect a valid signature.
    let request = tonic::Request::new(StartRingUpdateRequest {
        ring_id: ring_id.clone(),
        proposal_id: proposal_id.clone(),
        update: serde_json::to_vec(&update).unwrap(),
        expected_sequence,
        expires_at,
    });

    let result = relay_service.start_ring_update(request).await;
    assert!(
        result.is_ok(),
        "a node outside the ring should be able to coordinate a ring update: {:?}",
        result.err()
    );
    let tx_hash = result.unwrap().into_inner().tx_hash;
    assert_eq!(tx_hash, format!("dummy-governance-tx-{ring_id}"));

    let updated_post = dummy_bulletin
        .read(ring_id.clone(), bulletin::r#trait::BulletinKind::Ring)
        .await
        .expect("read updated ring");
    let updated_payload = RingPayload::try_from(updated_post).expect("parse updated ring payload");
    assert_eq!(
        updated_payload.block_number_nonce,
        expected_sequence + 1,
        "a successful update must advance the ring's sequence"
    );

    network
        .shutdown_routers()
        .await
        .expect("Failed to shutdown routers");
    for path in &db_paths {
        cleanup_db(path);
    }
    cleanup_db(&test_db_path(&relay_db_name));
}

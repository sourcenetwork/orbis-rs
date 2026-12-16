use super::*;
use bulletin::error::BulletinError;
use bulletin::r#trait::{BulletinPost, BulletinReportSubmission, RingFinalizationStatus};
use std::sync::atomic::{AtomicUsize, Ordering};

struct ReadbackBulletin {
    ring: RingPayload,
    lost_post_reply: bool,
    read_failures: usize,
    stalled_read: bool,
    pending_statuses: usize,
    posts: AtomicUsize,
    reads: AtomicUsize,
    status_reads: AtomicUsize,
}

impl Default for ReadbackBulletin {
    fn default() -> Self {
        Self {
            ring: RingPayload {
                ring_pk: "pk".into(),
                requires_pet: true,
                pet_pk: Some("pet-pk".into()),
                ..Default::default()
            },
            lost_post_reply: false,
            read_failures: 0,
            stalled_read: false,
            pending_statuses: 0,
            posts: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            status_reads: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Bulletin for ReadbackBulletin {
    async fn post(
        &self,
        kind: BulletinWriteKind,
        _payload: Vec<u8>,
    ) -> bulletin::error::Result<String> {
        assert_eq!(kind, BulletinWriteKind::Finalize);
        self.posts.fetch_add(1, Ordering::SeqCst);
        if self.lost_post_reply {
            Err(BulletinError::ChainError(
                "finalization reply was lost".into(),
            ))
        } else {
            Ok("ring".into())
        }
    }

    async fn read(&self, id: String, kind: BulletinKind) -> bulletin::error::Result<BulletinPost> {
        assert!(matches!(kind, BulletinKind::Ring));
        let attempt = self.reads.fetch_add(1, Ordering::SeqCst);
        if self.stalled_read {
            std::future::pending::<()>().await;
        }
        if attempt < self.read_failures {
            return Err(BulletinError::ChainError("temporary read failure".into()));
        }
        Ok(BulletinPost {
            id,
            payload: serde_json::to_vec(&self.ring).unwrap(),
        })
    }

    async fn ring_finalization_status(
        &self,
        _id: String,
    ) -> bulletin::error::Result<RingFinalizationStatus> {
        let read = self.status_reads.fetch_add(1, Ordering::SeqCst);
        Ok(RingFinalizationStatus {
            ring_pk: if read < self.pending_statuses {
                String::new()
            } else {
                "pk".into()
            },
            confirmation_node_keys: None,
        })
    }

    async fn update(
        &self,
        _id: String,
        _signature_scheme: String,
        _signature: Vec<u8>,
    ) -> bulletin::error::Result<()> {
        unreachable!()
    }

    async fn submit_report(
        &self,
        _submission: BulletinReportSubmission,
    ) -> bulletin::error::Result<()> {
        unreachable!()
    }

    async fn set_zk_ticket_auth(
        &self,
        _object_id: String,
        _payload: bulletin::r#trait::ZkTicketAuthPayload,
        _expected_revision: u64,
    ) -> bulletin::error::Result<u64> {
        unreachable!()
    }

    async fn retire_zk_ticket_auth(
        &self,
        _object_id: String,
        _expected_revision: u64,
    ) -> bulletin::error::Result<()> {
        unreachable!()
    }

    async fn zk_ticket_auth(
        &self,
        _object_id: String,
    ) -> bulletin::error::Result<Option<bulletin::r#trait::ZkTicketAuthRecord>> {
        unreachable!()
    }

    async fn accepted_report_session(
        &self,
        _ring_id: &str,
        _report_type: &str,
        _origin_protocol: &str,
        _accused_node_key: &str,
        _session_id: &str,
    ) -> bulletin::error::Result<bool> {
        unreachable!()
    }

    fn chain_id(&self) -> String {
        unreachable!()
    }

    fn ring_reshare_finalize_sign_bytes(
        &self,
        _chain_id: &str,
        _ring_id: &str,
        _ring_pk: &str,
        _current_ring_sha256: Vec<u8>,
        _finalized_ring_sha256: Vec<u8>,
        _block_number_nonce: u64,
    ) -> bulletin::error::Result<Vec<u8>> {
        unreachable!()
    }
}

async fn finalize(bulletin: &ReadbackBulletin, pet_pk: Option<&str>) -> Result<usize> {
    let payload = RingFinalizationPayload {
        ring_id: "ring".into(),
        ring_pk: "pk".into(),
        pet_pk: pet_pk.map(str::to_string),
    };
    post_and_verify_fresh_ring_finalization(
        bulletin,
        "node-key",
        "ring",
        "pk",
        pet_pk,
        payload.try_into().unwrap(),
    )
    .await
}

#[tokio::test]
async fn matching_pair_recovers_a_lost_finalization_reply() {
    let bulletin = ReadbackBulletin {
        lost_post_reply: true,
        ..Default::default()
    };
    assert_eq!(finalize(&bulletin, Some("pet-pk")).await.unwrap(), 0);
    assert_eq!(bulletin.posts.load(Ordering::SeqCst), 1);
    assert_eq!(bulletin.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn matching_main_key_does_not_acknowledge_a_different_pet_state() {
    for (main_pk, requires_pet, pet_pk) in [
        ("pk", true, Some("other-pet-pk")),
        ("pk", true, None),
        ("pk", false, Some("pet-pk")),
        ("other-main-pk", true, Some("pet-pk")),
    ] {
        let bulletin = ReadbackBulletin {
            ring: RingPayload {
                ring_pk: main_pk.into(),
                requires_pet,
                pet_pk: pet_pk.map(str::to_string),
                ..Default::default()
            },
            lost_post_reply: true,
            ..Default::default()
        };
        let error = finalize(&bulletin, Some("pet-pk")).await.unwrap_err();
        assert!(error.to_string().contains("expected main and PET key pair"));
        assert_eq!(bulletin.posts.load(Ordering::SeqCst), 1);
        assert_eq!(bulletin.reads.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn transient_pet_read_failure_uses_the_existing_retry_path() {
    let bulletin = ReadbackBulletin {
        read_failures: 1,
        ..Default::default()
    };
    assert_eq!(finalize(&bulletin, Some("pet-pk")).await.unwrap(), 0);
    assert_eq!(bulletin.posts.load(Ordering::SeqCst), 1);
    assert_eq!(bulletin.reads.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn persistent_pet_read_failure_stops_at_the_existing_retry_limit() {
    let bulletin = ReadbackBulletin {
        read_failures: usize::MAX,
        ..Default::default()
    };
    let error = finalize(&bulletin, Some("pet-pk")).await.unwrap_err();
    assert!(error.to_string().contains("temporary read failure"));
    assert_eq!(bulletin.posts.load(Ordering::SeqCst), 1);
    assert_eq!(
        bulletin.reads.load(Ordering::SeqCst),
        FINALIZATION_PERSISTENCE_RETRY_LIMIT + 1
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_pet_read_respects_the_existing_completion_deadline() {
    let bulletin = ReadbackBulletin {
        stalled_read: true,
        ..Default::default()
    };
    let error = finalize(&bulletin, Some("pet-pk")).await.unwrap_err();
    assert!(error
        .to_string()
        .contains("Timed out verifying finalized PET key"));
    assert_eq!(bulletin.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn pet_waits_for_finalization_without_confirmation_counts() {
    let bulletin = ReadbackBulletin {
        pending_statuses: 1,
        ..Default::default()
    };
    assert_eq!(finalize(&bulletin, Some("pet-pk")).await.unwrap(), 0);
    assert_eq!(bulletin.status_reads.load(Ordering::SeqCst), 2);
    assert_eq!(bulletin.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ordinary_finalization_does_not_read_the_full_ring() {
    let bulletin = ReadbackBulletin {
        lost_post_reply: true,
        read_failures: usize::MAX,
        ..Default::default()
    };
    assert_eq!(finalize(&bulletin, None).await.unwrap(), 0);
    assert_eq!(bulletin.posts.load(Ordering::SeqCst), 1);
    assert_eq!(bulletin.reads.load(Ordering::SeqCst), 0);
}

/// Exercises [`finalize_pet_ring_if_pet_already_done`] and
/// [`finalize_pet_ring_if_main_already_done`] themselves (the two directions
/// of the symmetric "whichever ceremony finishes second on this node is the
/// one that posts" check), rather than the lower-level retry/verify logic
/// above. Needs a real `DkgCoordinator` with local storage, so these use
/// `DummyBulletin` through the normal test `AppState`, unlike `ReadbackBulletin`.
mod symmetric_finalize {
    use super::super::*;
    use crate::dkg::v0::coordinator::DkgCoordinator;
    use crate::helpers::test_helpers::{
        cleanup_db, create_test_app_state_with_bulletin, test_db_path,
    };
    use bulletin::dummy::DummyBulletin;
    use crypto::r#trait::{Dkg, DkgMode, DkgRole};
    use crypto::DkgImpl;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    /// A single-node (n=1, t=1) Fresh ceremony needs zero peer commitments —
    /// `compute_public_polynomial`'s own check is `total_nodes - 1` received
    /// commitments, which is 0 here — so this is a real, validly-shaped and
    /// backend-agnostic `D::PubPoly` (decodes through
    /// `pub_poly_constant_term_bytes` exactly like production data), without
    /// running a multi-node ceremony or depending on which crypto backend
    /// feature is active.
    fn single_node_public_polynomial_hex() -> String {
        let mut node = DkgImpl::new(1, 1, 1, 1, DkgRole::Standard).expect("new single-node DKG");
        node.generate_polynomial(DkgMode::Fresh)
            .expect("generate polynomial");
        let pub_poly = node
            .compute_public_polynomial()
            .expect("compute public polynomial");
        hex::encode(CryptoSerialize::to_bytes(&pub_poly).expect("serialize polynomial"))
    }

    fn test_bundle() -> RingShareBundle {
        RingShareBundle {
            share_bytes: Zeroizing::new(vec![1, 2, 3]),
            public_polynomial: single_node_public_polynomial_hex(),
            last_pss: 0,
        }
    }

    fn pending_ring_payload() -> RingPayload {
        RingPayload {
            ring_pk: String::new(),
            requires_pet: true,
            pet_pk: None,
            peer_node_keys: vec!["only-node".to_string()],
            threshold: 1,
            ..Default::default()
        }
    }

    async fn read_ring_payload(bulletin: &DummyBulletin, ring_id: &str) -> RingPayload {
        let post = bulletin
            .read(ring_id.to_string(), BulletinKind::Ring)
            .await
            .expect("read ring");
        RingPayload::try_from(post).expect("parse ring")
    }

    /// Mirrors Fresh's own completion: its `FreshPet` sibling already landed
    /// locally (bundle present under the PET namespace), so the combined
    /// finalize goes out now, pairing the sibling's PET key with the main
    /// key this call is told about directly (matching the real call site,
    /// which passes its own just-computed `main_ring_pk_bytes`).
    #[tokio::test]
    async fn pet_side_finalizes_once_main_already_landed() {
        let db_name = "symmetric_finalize_pet_side_first";
        let db_path = test_db_path(db_name);
        let ring_id = "ring";

        let bulletin = Arc::new(DummyBulletin::default());
        bulletin
            .set_ring(ring_id.to_string(), pending_ring_payload())
            .expect("seed pending ring");
        let app_state =
            Arc::new(create_test_app_state_with_bulletin(true, bulletin.clone(), db_name).await);
        let coord = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        test_bundle()
            .save_by_pet_ring_key(&app_state.local_storage, ring_id)
            .expect("seed PET bundle");

        let main_ring_pk_bytes = vec![9u8, 9, 9, 9];
        finalize_pet_ring_if_pet_already_done(&coord, ring_id, &main_ring_pk_bytes)
            .await
            .expect("combined finalize once the PET sibling is already present");

        let payload = read_ring_payload(&bulletin, ring_id).await;
        assert_eq!(payload.ring_pk, hex::encode(&main_ring_pk_bytes));
        assert!(payload.pet_pk.is_some());

        cleanup_db(&db_path);
    }

    /// The symmetric direction: `FreshPet`'s completion finds the main key's
    /// `Fresh` ceremony already landed locally (a `RingIndexEntry` plus its
    /// bundle), so it posts the combined finalize using *its own* just-known
    /// PET key together with the main key it re-derives from the stored
    /// bundle — not a value handed to it directly.
    #[tokio::test]
    async fn main_side_finalizes_once_pet_already_landed() {
        let db_name = "symmetric_finalize_main_side_first";
        let db_path = test_db_path(db_name);
        let ring_id = "ring";

        let bulletin = Arc::new(DummyBulletin::default());
        bulletin
            .set_ring(ring_id.to_string(), pending_ring_payload())
            .expect("seed pending ring");
        let app_state =
            Arc::new(create_test_app_state_with_bulletin(true, bulletin.clone(), db_name).await);
        let coord = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        let main_storage_key = "main-storage-key";
        test_bundle()
            .save_by_ring_key(&app_state.local_storage, main_storage_key)
            .expect("seed main bundle");
        add_ring_index_entry(&app_state, main_storage_key, ring_id.to_string())
            .await
            .expect("seed ring index");

        let pet_pk_bytes = vec![7u8, 7, 7, 7];
        finalize_pet_ring_if_main_already_done(&coord, ring_id, &pet_pk_bytes)
            .await
            .expect("combined finalize once the main sibling is already present");

        let payload = read_ring_payload(&bulletin, ring_id).await;
        assert!(!payload.ring_pk.is_empty());
        assert_eq!(payload.pet_pk, Some(hex::encode(&pet_pk_bytes)));

        cleanup_db(&db_path);
    }

    /// Neither ceremony has finished locally yet on either side: both checks
    /// must be a pure no-op, never a premature or partial post.
    #[tokio::test]
    async fn neither_side_posts_when_sibling_not_ready() {
        let db_name = "symmetric_finalize_neither_ready";
        let db_path = test_db_path(db_name);
        let ring_id = "ring";

        let bulletin = Arc::new(DummyBulletin::default());
        bulletin
            .set_ring(ring_id.to_string(), pending_ring_payload())
            .expect("seed pending ring");
        let app_state =
            Arc::new(create_test_app_state_with_bulletin(true, bulletin.clone(), db_name).await);
        let coord = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        finalize_pet_ring_if_pet_already_done(&coord, ring_id, &[1, 2, 3])
            .await
            .expect("no-op while the PET sibling is not ready yet");
        finalize_pet_ring_if_main_already_done(&coord, ring_id, &[4, 5, 6])
            .await
            .expect("no-op while the main sibling is not ready yet");

        let payload = read_ring_payload(&bulletin, ring_id).await;
        assert!(
            payload.ring_pk.is_empty(),
            "neither ceremony has a sibling present yet, so nothing should post"
        );

        cleanup_db(&db_path);
    }

    /// Models both ceremonies completing on this node at once: both sides'
    /// bundles are present *before* either check runs, so both checks find
    /// their sibling and both post the identical combined payload. Confirms
    /// the "no lock needed" argument's fallback claim — a redundant double
    /// post is safe, not just a missed-signal impossibility — by actually
    /// running both posts, not just reasoning about ordering.
    #[tokio::test]
    async fn near_simultaneous_completion_on_both_sides_is_idempotent() {
        let db_name = "symmetric_finalize_near_simultaneous";
        let db_path = test_db_path(db_name);
        let ring_id = "ring";

        let bulletin = Arc::new(DummyBulletin::default());
        bulletin
            .set_ring(ring_id.to_string(), pending_ring_payload())
            .expect("seed pending ring");
        let app_state =
            Arc::new(create_test_app_state_with_bulletin(true, bulletin.clone(), db_name).await);
        let coord = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        let main_polynomial_hex = single_node_public_polynomial_hex();
        let pet_polynomial_hex = single_node_public_polynomial_hex();
        let main_ring_pk_bytes = pub_poly_constant_term_bytes::<DkgImpl>(&main_polynomial_hex)
            .expect("evaluate seeded main polynomial");
        let pet_pk_bytes = pub_poly_constant_term_bytes::<DkgImpl>(&pet_polynomial_hex)
            .expect("evaluate seeded PET polynomial");

        let main_storage_key = "main-storage-key";
        RingShareBundle {
            share_bytes: Zeroizing::new(vec![1, 2, 3]),
            public_polynomial: main_polynomial_hex,
            last_pss: 0,
        }
        .save_by_ring_key(&app_state.local_storage, main_storage_key)
        .expect("seed main bundle");
        add_ring_index_entry(&app_state, main_storage_key, ring_id.to_string())
            .await
            .expect("seed ring index");
        RingShareBundle {
            share_bytes: Zeroizing::new(vec![4, 5, 6]),
            public_polynomial: pet_polynomial_hex,
            last_pss: 0,
        }
        .save_by_pet_ring_key(&app_state.local_storage, ring_id)
        .expect("seed PET bundle");

        // Fresh's own completion, as if it ran first ...
        finalize_pet_ring_if_pet_already_done(&coord, ring_id, &main_ring_pk_bytes)
            .await
            .expect("fresh side's own check");
        // ... then FreshPet's own completion, finding the ring already
        // finalized by the call above with the exact same (ring_pk, pet_pk)
        // pair it would itself have posted.
        finalize_pet_ring_if_main_already_done(&coord, ring_id, &pet_pk_bytes)
            .await
            .expect("fresh-pet side's own check must tolerate the already-finalized ring");

        let payload = read_ring_payload(&bulletin, ring_id).await;
        assert_eq!(payload.ring_pk, hex::encode(&main_ring_pk_bytes));
        assert_eq!(payload.pet_pk, Some(hex::encode(&pet_pk_bytes)));

        cleanup_db(&db_path);
    }
}

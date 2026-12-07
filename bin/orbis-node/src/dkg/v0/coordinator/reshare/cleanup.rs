use std::sync::Arc;

use bulletin::r#trait::{BulletinKind, RingPayload};
use crypto::r#trait::Dkg;

use crate::app_state::AppState;
use crate::constants::{
    RESHARE_BULLETIN_CONFIRM_POLL_INTERVAL, RESHARE_BULLETIN_CONFIRM_TIMEOUT,
    RESHARE_PET_COMPLETION_POLL_INTERVAL, RESHARE_PET_COMPLETION_WAIT_TIMEOUT,
};
use crate::dkg::v0::helpers::peer_node_keys_match;
use crate::dkg::v0::session_state::TopicTaskDisposition;
use crate::dkg::v0::transport::AttemptKey;
use crate::ring_state::PendingReshareBundle;
use local_storage::r#trait::LocalStorageKeys;

use super::bulletin_update::ReshareReadinessInfo;

/// What kind of node is waiting for this reshare to finalize on the bulletin,
/// and what it should do once that's observed (or times out).
pub(crate) enum ReshareCleanupOutcome {
    /// A pure old-committee node being replaced out. Its old material is
    /// deleted once its exclusion from the finalized committee is confirmed
    /// — unaffected by this fix, unchanged from the prior behavior.
    DepartingDealer,
    /// A continuing or newly-joining member of the new committee, holding a
    /// staged (not-yet-persisted) `RingShareBundle`. Promoted to disk only if
    /// the bulletin confirms with exactly the expected new committee/threshold;
    /// otherwise discarded without ever touching disk.
    ContinuingCommittee(ReshareReadinessInfo),
}

pub fn spawn_bulletin_finalized_cleanup<D>(
    app_state: Arc<AppState<D>>,
    ring_key: Option<String>,
    attempt: AttemptKey,
    bulletin_post_id: Option<String>,
    outcome: ReshareCleanupOutcome,
) where
    D: Dkg + Clone + Send + Sync + 'static,
{
    tokio::spawn(async move {
        wait_for_reshare_bulletin_finalized(
            app_state,
            ring_key,
            attempt,
            bulletin_post_id,
            outcome,
        )
        .await;
    });
}

async fn wait_for_local_pet_bundle<D>(
    app_state: &AppState<D>,
    attempt: AttemptKey,
    ring_id: &str,
    info: &ReshareReadinessInfo,
    confirmed_payload: &RingPayload,
) -> Option<PendingReshareBundle>
where
    D: Dkg + Clone + Send + Sync + 'static,
{
    let deadline = tokio::time::Instant::now() + RESHARE_PET_COMPLETION_WAIT_TIMEOUT;
    loop {
        if app_state
            .dkg_session_state
            .with_attempt_state(attempt, |_| ())
            .await
            .is_err()
        {
            return None;
        }
        match PendingReshareBundle::load_pet(&app_state.local_storage, ring_id) {
            Ok(Some(pending))
                if pending.bulletin_post_id == ring_id
                    && peer_node_keys_match(
                        &pending.expected_new_committee,
                        &info.expected_new_committee,
                    )
                    && pending.expected_new_threshold == info.expected_new_threshold =>
            {
                match app_state
                    .bulletin
                    .read(ring_id.to_string(), BulletinKind::Ring)
                    .await
                {
                    Ok(post) => match serde_json::from_slice::<RingPayload>(&post.payload) {
                        Ok(payload) if payload == *confirmed_payload => return Some(pending),
                        _ => return None,
                    },
                    Err(error) => tracing::warn!(
                        session_id = attempt.session_id(),
                        ring_id,
                        %error,
                        "Reshare: failed to recheck confirmation before local promotion"
                    ),
                }
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(
                    session_id = attempt.session_id(),
                    ring_id,
                    %error,
                    "Reshare: failed to read staged local PET bundle"
                );
                return None;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(RESHARE_PET_COMPLETION_POLL_INTERVAL).await;
    }
}

/// Holds the PSS ring claim until node 1 has posted the updated `RingPayload`,
/// then releases the claim and removes the session.
async fn wait_for_reshare_bulletin_finalized<D>(
    app_state: Arc<AppState<D>>,
    ring_key: Option<String>,
    attempt: AttemptKey,
    bulletin_post_id: Option<String>,
    outcome: ReshareCleanupOutcome,
) where
    D: Dkg + Clone + Send + Sync + 'static,
{
    let session_id = attempt.session_id();
    // Stashed before the moving `if let` below consumes `bulletin_post_id` —
    // for a `requires_pet` ring this doubles as the PET checking key's own
    // storage key (`ring_id`, same value as the main key's bulletin post id
    // for a reshare — see `SessionKind::ResharePet`'s doc comment).
    let ring_id_for_pet = bulletin_post_id.clone();
    let mut finalized_payload = None;
    if let Some(post_id) = bulletin_post_id {
        let deadline = tokio::time::Instant::now() + RESHARE_BULLETIN_CONFIRM_TIMEOUT;
        loop {
            if app_state
                .dkg_session_state
                .with_attempt_state(attempt, |_| ())
                .await
                .is_err()
            {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!(
                    session_id = session_id,
                    "Reshare: timed out waiting for bulletin confirmation, releasing PSS claim"
                );
                break;
            }
            match app_state
                .bulletin
                .read(post_id.clone(), BulletinKind::Ring)
                .await
            {
                Ok(post) => {
                    if let Ok(payload) = serde_json::from_slice::<RingPayload>(&post.payload)
                        .inspect_err(|error| {
                            tracing::warn!(
                                session_id = session_id,
                                error = %error,
                                "Reshare: failed to deserialize bulletin payload while waiting for confirmation"
                            );
                        })
                    {
                        if payload.new_peer_node_keys.is_none() && payload.new_threshold.is_none() {
                            tracing::debug!(
                                session_id = session_id,
                                "Reshare: bulletin confirmed updated, releasing PSS claim"
                            );
                            finalized_payload = Some(payload);
                            break;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        session_id = session_id,
                        error = %e,
                        "Reshare: failed to read bulletin while waiting for confirmation"
                    );
                }
            }
            tokio::time::sleep(RESHARE_BULLETIN_CONFIRM_POLL_INTERVAL).await;
        }
    }

    // Known only once `finalized_payload` is populated — on a timeout it
    // stays `false`, but the timeout branches below never touch PET state
    // anyway (same "leave it for a future restart's own chance" reasoning
    // as the main bundle), so this is never actually needed there.
    let requires_pet = finalized_payload.as_ref().is_some_and(|p| p.requires_pet);

    if let Some(key) = ring_key {
        if app_state
            .dkg_session_state
            .with_attempt_state(attempt, |_| ())
            .await
            .is_err()
        {
            return;
        }
        match outcome {
            ReshareCleanupOutcome::DepartingDealer => {
                let finalized_exclusion = finalized_payload.as_ref().is_some_and(|payload| {
                    !payload
                        .peer_node_keys
                        .iter()
                        .any(|node_key| node_key == &app_state.node_key)
                });
                if finalized_exclusion {
                    if let Err(error) = super::super::ring_storage::delete_departed_ring_material(
                        &app_state, session_id, &key,
                    )
                    .await
                    {
                        tracing::error!(
                            session_id,
                            ring_key = %key,
                            %error,
                            "Reshare Dealer: failed finalized stale-material cleanup"
                        );
                    }
                    if requires_pet {
                        if let Some(ring_id) = ring_id_for_pet.as_deref() {
                            match crate::ring_state::delete_with_retries(
                                &app_state.local_storage,
                                LocalStorageKeys::PetRingKey(ring_id.to_string()),
                            )
                            .await
                            {
                                Ok(()) => tracing::info!(
                                    session_id,
                                    ring_id,
                                    "Reshare Dealer: deleted departed PET checking-key material"
                                ),
                                Err(error) => tracing::error!(
                                    session_id,
                                    ring_id,
                                    %error,
                                    "Reshare Dealer: failed to delete departed PET checking-key material"
                                ),
                            }
                        }
                    }
                } else {
                    tracing::warn!(
                        session_id,
                        ring_key = %key,
                        "Reshare Dealer: final committee exclusion was not observed; preserving old material"
                    );
                }
                app_state
                    .dkg_session_state
                    .unmark_ring_pss_for_attempt(&key, attempt)
                    .await;
                app_state
                    .dkg_session_state
                    .complete_transport_attempt(attempt, TopicTaskDisposition::DetachCurrent)
                    .await;
            }
            ReshareCleanupOutcome::ContinuingCommittee(info) => {
                // Both a successful finalize AND a (future) cancel clear
                // `new_peer_node_keys`/`new_threshold` identically — the only
                // way to tell them apart is whether the resulting committee
                // and threshold actually match what this node staged.
                let should_promote = finalized_payload.as_ref().is_some_and(|payload| {
                    peer_node_keys_match(&payload.peer_node_keys, &info.expected_new_committee)
                        && payload.threshold == info.expected_new_threshold
                });
                // Only a clean promotion or a genuine discard means the disk-persisted
                // restart-insurance copy has done its job. A failed (or unresolved) promotion
                // attempt below deliberately leaves it in place, so a future startup's
                // reconciliation gets its own independent attempt at the exact same write —
                // which may succeed once whatever caused this one to fail has cleared.
                let mut pending_bundle_resolved = false;
                let mut pet_pending_bundle_resolved = false;
                // Bulletin confirmation proves the publisher staged its PET bundle;
                // each other member may still be completing its own PET Phase 4.
                let pending_pet = match (
                    should_promote,
                    requires_pet,
                    ring_id_for_pet.as_deref(),
                    finalized_payload.as_ref(),
                ) {
                    (true, true, Some(ring_id), Some(payload)) => {
                        wait_for_local_pet_bundle(&app_state, attempt, ring_id, &info, payload)
                            .await
                    }
                    _ => None,
                };
                let promotion_ready = !requires_pet || pending_pet.is_some();
                if should_promote && promotion_ready {
                    match app_state
                        .dkg_session_state
                        .peek_staged_reshare_bundle(&info.ready_key)
                        .await
                    {
                        Some(bundle) => {
                            match bundle.save_by_ring_key(&app_state.local_storage, &key) {
                                Ok(()) => {
                                    app_state
                                        .dkg_session_state
                                        .mark_reshare_promoted(&info.ready_key)
                                        .await;
                                    tracing::info!(
                                        session_id,
                                        ring_key = %key,
                                        "Reshare: promoted staged bundle after chain confirmation"
                                    );
                                    pending_bundle_resolved = true;
                                }
                                Err(error) => {
                                    // Chain confirmed the reshare, but the local write failed:
                                    // this node is now locally-stale-but-chain-confirmed. No
                                    // automatic retry within this run — matches the existing
                                    // Fresh-DKG precedent of preferring a diagnosable gap over
                                    // new retry machinery. The map entry is deliberately left
                                    // `Staged` (not marked promoted) so this isn't silently
                                    // reported as resolved.
                                    //
                                    // The transport attempt still completes normally below
                                    // (the ceremony itself succeeded), so this counter is the
                                    // only signal distinguishing this from a clean promotion.
                                    crate::metrics::record_reshare_promotion_write_failure();
                                    tracing::error!(
                                        session_id,
                                        ring_key = %key,
                                        %error,
                                        "Reshare: chain confirmed but writing the promoted bundle to \
                                         local storage failed; this node's local share is now stale \
                                         relative to the chain-recognized committee. Operator \
                                         investigation required."
                                    );
                                }
                            }
                        }
                        None => {
                            tracing::error!(
                                session_id,
                                ring_key = %key,
                                "Reshare: chain confirmed but no staged bundle was found to \
                                 promote (already promoted, or an internal invariant was violated)"
                            );
                        }
                    }
                    if let (true, Some(ring_id), Some(pending)) = (
                        pending_bundle_resolved,
                        ring_id_for_pet.as_deref(),
                        pending_pet,
                    ) {
                        match pending
                            .bundle
                            .save_by_pet_ring_key(&app_state.local_storage, ring_id)
                        {
                            Ok(()) => {
                                tracing::info!(
                                    session_id,
                                    ring_id,
                                    "Reshare: promoted staged PET bundle after bulletin confirmation"
                                );
                                pet_pending_bundle_resolved = true;
                            }
                            Err(error) => {
                                tracing::error!(
                                    session_id,
                                    ring_id,
                                    %error,
                                    "Reshare: failed to promote local PET bundle; retaining pending recovery material"
                                );
                            }
                        }
                    }
                } else if should_promote {
                    tracing::error!(
                        session_id,
                        ring_key = %key,
                        "Reshare: local PET promotion not ready; preserving active pair and pending recovery material"
                    );
                } else if let Some(payload) = finalized_payload.as_ref() {
                    // A genuine, confirmed mismatch: we know for certain the bulletin
                    // resolved to something other than what this node staged (a real
                    // cancel, or a different reshare entirely) — nothing left to wait for.
                    tracing::warn!(
                        session_id,
                        ring_key = %key,
                        observed_peer_node_keys = ?payload.peer_node_keys,
                        observed_threshold = payload.threshold,
                        "Reshare: bulletin confirmation did not match this node's expected new \
                         committee/threshold; discarding staged bundle, old share on disk is \
                         preserved"
                    );
                    pending_bundle_resolved = true;
                    pet_pending_bundle_resolved = requires_pet;
                } else {
                    // Timed out: we simply stopped watching, not that the bulletin
                    // resolved to something else — it may still finalize to exactly
                    // what was staged. Leave the disk-persisted restart-insurance copy
                    // in place so a future startup's reconciliation gets its own,
                    // independent chance to observe that.
                    tracing::warn!(
                        session_id,
                        ring_key = %key,
                        "Reshare: timed out waiting for bulletin confirmation; discarding staged \
                         bundle locally, old share on disk is preserved. Pending-restart copy is \
                         kept in case the bulletin still finalizes to what was staged."
                    );
                }
                if pending_bundle_resolved {
                    if let Err(error) =
                        PendingReshareBundle::clear(&app_state.local_storage, &key).await
                    {
                        tracing::warn!(
                            session_id,
                            ring_key = %key,
                            %error,
                            "Reshare: failed to clear pending-restart bundle"
                        );
                    }
                }
                if pet_pending_bundle_resolved {
                    if let Some(ring_id) = ring_id_for_pet.as_deref() {
                        if let Err(error) =
                            PendingReshareBundle::clear_pet(&app_state.local_storage, ring_id).await
                        {
                            tracing::warn!(
                                session_id,
                                ring_id,
                                %error,
                                "Reshare: failed to clear pending-restart PET bundle"
                            );
                        }
                    }
                }
                app_state
                    .dkg_session_state
                    .unmark_ring_pss_for_attempt(&key, attempt)
                    .await;
                if should_promote && promotion_ready {
                    app_state
                        .dkg_session_state
                        .complete_transport_attempt(attempt, TopicTaskDisposition::DetachCurrent)
                        .await;
                } else {
                    // completed=false reuses `finish_removed_session`'s existing prune of
                    // this exact `reshare_signature_ready` entry, and correctly records
                    // this outcome as abandoned rather than completed in metrics.
                    app_state
                        .dkg_session_state
                        .abort_transport_attempt(attempt, TopicTaskDisposition::DetachCurrent)
                        .await;
                }
            }
        }
        return;
    }
    app_state
        .dkg_session_state
        .complete_transport_attempt(attempt, TopicTaskDisposition::DetachCurrent)
        .await;
}

#[cfg(test)]
mod tests {
    mod paired_promotion;

    use super::*;
    use crate::dkg::v0::session_state::ReshareSignatureReadyKey;
    use crate::helpers::test_helpers::{
        cleanup_db, create_test_app_state_with_bulletin, test_db_path,
    };
    use crate::ring_state::RingShareBundle;
    use bulletin::dummy::DummyBulletin;
    use crypto::r#trait::DkgRole;
    use crypto::DkgImpl;
    use zeroize::Zeroizing;

    const RING_KEY: &str = "test-ring-pk";
    const POST_ID: &str = "test-ring-post";

    fn old_bundle() -> RingShareBundle {
        RingShareBundle {
            share_bytes: Zeroizing::new(vec![1, 1, 1]),
            public_polynomial: "old-poly".to_string(),
            last_pss: 1,
        }
    }

    fn staged_new_bundle() -> RingShareBundle {
        RingShareBundle {
            share_bytes: Zeroizing::new(vec![2, 2, 2]),
            public_polynomial: "new-poly".to_string(),
            last_pss: 2,
        }
    }

    fn ready_key(session_id: u128) -> ReshareSignatureReadyKey {
        ReshareSignatureReadyKey {
            ring_key: RING_KEY.to_string(),
            session_id,
            attempt_id: AttemptKey::test(session_id).attempt_id,
            ring_id: POST_ID.to_string(),
            current_ring_sha256: "current".to_string(),
            finalized_ring_sha256: "finalized".to_string(),
        }
    }

    fn ring_payload(
        peer_node_keys: Vec<String>,
        threshold: u32,
        new_peer_node_keys: Option<Vec<String>>,
        new_threshold: Option<u32>,
    ) -> RingPayload {
        RingPayload {
            upgrade_info: Default::default(),
            ring_pk: RING_KEY.to_string(),
            peer_node_keys,
            new_peer_node_keys,
            new_threshold,
            threshold,
            pss_interval: 0,
            block_number_nonce: 0,
            policy_id: None,
            trusted_auth_relay_dids: None,
            reporting: Default::default(),
            requires_pet: false,
            pet_pk: None,
            pre_share_endpoints: vec![],
        }
    }

    /// Builds a live, attempt-registered session with `staged_new_bundle()`
    /// already staged under `ready_key(session_id)`, and `old_bundle()`
    /// pre-seeded on disk under `RING_KEY` — mirroring exactly the state a
    /// continuing (DealerReceiver) node is in right after Phase 4 stages its
    /// new share but before chain confirmation. Returns the concrete
    /// `DummyBulletin` handle too, so tests can seed `RingPayload`s directly
    /// via `set_ring` (the trait-object `AppState::bulletin` field doesn't
    /// expose that test-only method).
    async fn setup(
        db_name: &str,
        session_id: u128,
    ) -> (Arc<AppState<DkgImpl>>, Arc<DummyBulletin>, String) {
        let db_path = test_db_path(db_name);
        let dummy_bulletin = Arc::new(DummyBulletin::new().await.expect("dummy bulletin"));
        let app_state = Arc::new(
            create_test_app_state_with_bulletin(true, dummy_bulletin.clone(), db_name).await,
        );

        let attempt = AttemptKey::test(session_id);
        let node = *DkgImpl::new(1, 1, 2, 0, DkgRole::DealerReceiver)
            .expect("construct DealerReceiver DkgImpl for test session");
        assert_eq!(
            app_state
                .dkg_session_state
                .create_session(session_id, node, 2, |state| {
                    state.transport.lifecycle =
                        crate::dkg::v0::session_state::TransportLifecycle::Reserved { attempt };
                })
                .await,
            crate::dkg::v0::session_state::CreateSessionOutcome::Created
        );

        old_bundle()
            .save_by_ring_key(&app_state.local_storage, RING_KEY)
            .expect("seed old bundle on disk");

        let key = ready_key(session_id);
        assert!(
            app_state
                .dkg_session_state
                .mark_reshare_signature_ready_for_attempt(attempt, key.clone(), staged_new_bundle())
                .await,
            "staging the new bundle against a live attempt must succeed"
        );

        // Mirrors the disk write `prepare_reshare_update` performs right after the
        // in-memory staging above, so tests can exercise the restart-recovery clear.
        // Matches every test's own `ReshareReadinessInfo.expected_new_committee` /
        // `expected_new_threshold` below.
        PendingReshareBundle {
            bundle: staged_new_bundle(),
            bulletin_post_id: POST_ID.to_string(),
            old_peer_node_keys: vec!["old-a".to_string(), "old-c".to_string()],
            expected_new_committee: vec!["old-a".to_string(), "new-b".to_string()],
            expected_new_threshold: 1,
        }
        .save(&app_state.local_storage, RING_KEY)
        .expect("seed pending reshare bundle for restart-recovery test");

        (app_state, dummy_bulletin, db_path)
    }

    fn disk_bundle(app_state: &AppState<DkgImpl>) -> RingShareBundle {
        RingShareBundle::load_by_ring_key(&app_state.local_storage, RING_KEY)
            .expect("bundle must still be present on disk")
    }

    fn assert_pending_bundle_cleared(app_state: &AppState<DkgImpl>) {
        assert!(
            PendingReshareBundle::load(&app_state.local_storage, RING_KEY)
                .expect("pending reshare bundle lookup must not error")
                .is_none(),
            "pending-restart bundle must be cleared once the live wait resolves"
        );
    }

    fn assert_pending_bundle_retained(app_state: &AppState<DkgImpl>) {
        assert!(
            PendingReshareBundle::load(&app_state.local_storage, RING_KEY)
                .expect("pending reshare bundle lookup must not error")
                .is_some(),
            "pending-restart bundle must survive a timeout — the bulletin was never \
             actually observed to resolve, so it may still finalize to what was staged"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_discards_staged_bundle_and_preserves_old_one() {
        let session_id = 9001;
        let (app_state, dummy_bulletin, db_path) =
            setup("reshare_cleanup_timeout_discard", session_id).await;
        let attempt = AttemptKey::test(session_id);

        // The bulletin never clears new_peer_node_keys/new_threshold — this
        // reshare simply never gets chain-confirmed within the timeout.
        dummy_bulletin
            .set_ring(
                POST_ID.to_string(),
                ring_payload(
                    vec!["old-a".to_string()],
                    1,
                    Some(vec!["old-a".to_string(), "new-b".to_string()]),
                    Some(1),
                ),
            )
            .expect("seed pending ring payload");

        let info = ReshareReadinessInfo {
            ready_key: ready_key(session_id),
            expected_new_committee: vec!["old-a".to_string(), "new-b".to_string()],
            expected_new_threshold: 1,
        };
        wait_for_reshare_bulletin_finalized(
            app_state.clone(),
            Some(RING_KEY.to_string()),
            attempt,
            Some(POST_ID.to_string()),
            ReshareCleanupOutcome::ContinuingCommittee(info.clone()),
        )
        .await;

        assert_eq!(disk_bundle(&app_state).public_polynomial, "old-poly");
        assert!(
            app_state
                .dkg_session_state
                .reshare_signature_ready_material(
                    &info.ready_key.ring_key,
                    info.ready_key.session_id,
                    &info.ready_key.ring_id,
                    &info.ready_key.current_ring_sha256,
                    &info.ready_key.finalized_ring_sha256,
                )
                .await
                .is_none(),
            "a discarded (timed-out) marker must not authorize a later sign request"
        );
        assert_pending_bundle_retained(&app_state);

        cleanup_db(&db_path);
    }

    #[tokio::test]
    async fn mismatched_confirmation_discards_staged_bundle_and_preserves_old_one() {
        let session_id = 9002;
        let (app_state, dummy_bulletin, db_path) =
            setup("reshare_cleanup_mismatch_discard", session_id).await;
        let attempt = AttemptKey::test(session_id);

        // Bulletin clears the pending fields, but reverts to the OLD
        // committee — exactly what a cancel (or a superseded reshare) would
        // produce. This must resolve on the very first poll, no timeout wait.
        dummy_bulletin
            .set_ring(
                POST_ID.to_string(),
                ring_payload(vec!["old-a".to_string()], 1, None, None),
            )
            .expect("seed cancelled-back-to-old ring payload");

        let info = ReshareReadinessInfo {
            ready_key: ready_key(session_id),
            expected_new_committee: vec!["old-a".to_string(), "new-b".to_string()],
            expected_new_threshold: 1,
        };
        wait_for_reshare_bulletin_finalized(
            app_state.clone(),
            Some(RING_KEY.to_string()),
            attempt,
            Some(POST_ID.to_string()),
            ReshareCleanupOutcome::ContinuingCommittee(info),
        )
        .await;

        assert_eq!(disk_bundle(&app_state).public_polynomial, "old-poly");
        assert_pending_bundle_cleared(&app_state);

        cleanup_db(&db_path);
    }

    #[tokio::test]
    async fn matching_confirmation_promotes_staged_bundle() {
        let session_id = 9003;
        let (app_state, dummy_bulletin, db_path) =
            setup("reshare_cleanup_promote", session_id).await;
        let attempt = AttemptKey::test(session_id);

        dummy_bulletin
            .set_ring(
                POST_ID.to_string(),
                ring_payload(
                    vec!["old-a".to_string(), "new-b".to_string()],
                    1,
                    None,
                    None,
                ),
            )
            .expect("seed confirmed new-committee ring payload");

        let info = ReshareReadinessInfo {
            ready_key: ready_key(session_id),
            expected_new_committee: vec!["old-a".to_string(), "new-b".to_string()],
            expected_new_threshold: 1,
        };
        wait_for_reshare_bulletin_finalized(
            app_state.clone(),
            Some(RING_KEY.to_string()),
            attempt,
            Some(POST_ID.to_string()),
            ReshareCleanupOutcome::ContinuingCommittee(info.clone()),
        )
        .await;

        assert_eq!(disk_bundle(&app_state).public_polynomial, "new-poly");

        // A late/retried co-signer request for the same statement must still
        // authorize after promotion, now correctly falling back to disk.
        let material = app_state
            .dkg_session_state
            .reshare_signature_ready_material(
                &info.ready_key.ring_key,
                info.ready_key.session_id,
                &info.ready_key.ring_id,
                &info.ready_key.current_ring_sha256,
                &info.ready_key.finalized_ring_sha256,
            )
            .await
            .expect("promoted marker must still authorize a late sign request");
        assert!(
            material.is_none(),
            "a promoted marker must signal disk fallback, not a stale staged bundle"
        );
        assert_pending_bundle_cleared(&app_state);

        cleanup_db(&db_path);
    }
}

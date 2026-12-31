use std::future::Future;
use std::time::Duration;

use bulletin::r#trait::{BulletinKind, RingPayload};
use crypto::r#trait::DkgRole;
use crypto::SignImpl;
use crypto::THRESHOLD_SIGNATURE_SCHEME;

use crate::constants::{
    RESHARE_PET_COMPLETION_POLL_INTERVAL, RESHARE_PET_COMPLETION_WAIT_TIMEOUT,
    RESHARE_SIGNATURE_MAX_ATTEMPTS, RESHARE_SIGNATURE_RETRY_DELAY,
};
use crate::dkg::v0::error::{DkgError, Result};
use crate::dkg::v0::helpers::{
    derive_reshare_pet_session_id, effective_new_peer_node_keys, peer_node_keys_match,
    pending_reshare_bundle_matches_round,
};
use crate::dkg::v0::messages::SessionKind;
use crate::dkg::v0::network::coordinate_reshare_pet;
use crate::dkg::v0::session_state::ReshareSignatureReadyKey;
use crate::dkg::v0::transport::AttemptKey;
use crate::helpers::ring::RingConfig;
use crate::ring_state::{PendingReshareBundle, RingShareBundle};
use crate::sign::v0::coordinator::{SignCoordinator, SignResponse, SigningOptions};
use crate::sign::v0::error::SignError;
use crate::sign::v0::helpers::{
    finalized_ring_payload_reshare_sign_state_sha256_hex,
    ring_payload_reshare_sign_state_sha256_hex, ring_reshare_update_message,
};
use crate::sign::v0::messages::{
    RingReshareUpdateContext, RingReshareUpdateStatement, SignContext, RING_RESHARE_UPDATE_DOMAIN,
};

use super::super::types::{CoordinatorDkg, CoordinatorReportSigner};
use super::super::{attempt_state_error, DkgCoordinator};

#[derive(Clone)]
struct PreparedReshareUpdate {
    ready_key: ReshareSignatureReadyKey,
    sorted_new_peer_node_keys: Vec<String>,
    new_route_peer_ids: Vec<String>,
    new_committee_size: usize,
    ring_id: String,
    current_ring_sha256: String,
    finalized_ring_sha256: String,
    block_number_nonce: u64,
    chain_id: String,
    /// From the freshly-read current `RingPayload` — determines whether
    /// node 1 must gate signing on `ResharePet` also completing (see
    /// `update_bulletin_if_selector`'s `requires_pet` branch).
    requires_pet: bool,
    /// The ring's old/current committee, as read from the same current
    /// `RingPayload` — needed to derive `ResharePet`'s deterministic
    /// session id when `requires_pet` is true.
    old_peer_node_keys: Vec<String>,
}

/// What a non-Dealer Reshare node needs to promote or discard its own staged
/// bundle once `wait_for_reshare_bulletin_finalized` observes the bulletin's
/// pending-reshare fields clear. Produced for every such node (not just node
/// 1), since promotion/discard is a per-node decision made independently.
#[derive(Clone)]
pub(crate) struct ReshareReadinessInfo {
    pub(crate) ready_key: ReshareSignatureReadyKey,
    pub(crate) expected_new_committee: Vec<String>,
    pub(crate) expected_new_threshold: u32,
}

#[allow(clippy::too_many_arguments)]
pub async fn update_bulletin_if_selector<D>(
    coord: &DkgCoordinator<D>,
    attempt: AttemptKey,
    kind: &SessionKind,
    dkg_role: DkgRole,
    storage_key: &str,
    ring_pk_bytes: &[u8],
    pub_poly_bytes: &[u8],
    reshare_new_peer_node_keys: Option<&[String]>,
    reshare_bulletin_post_id: Option<&str>,
    reshare_staged_bundle: Option<RingShareBundle>,
) -> Result<Option<ReshareReadinessInfo>>
where
    D: CoordinatorDkg + Send + Sync,
    SignImpl: CoordinatorReportSigner<D>,
{
    let session_id = attempt.session_id();
    let SessionKind::Reshare {
        ring_pk_hex,
        new_peer_node_keys,
        new_threshold,
        ..
    } = kind
    else {
        return Ok(None);
    };

    let prepared_update = if dkg_role == DkgRole::Dealer {
        None
    } else {
        let staged_bundle = reshare_staged_bundle.ok_or_else(|| {
            DkgError::InvalidState(
                "Reshare: non-Dealer node reached bulletin update without a staged bundle"
                    .to_string(),
            )
        })?;
        Some(
            prepare_reshare_update(
                coord,
                attempt,
                storage_key,
                new_peer_node_keys,
                *new_threshold,
                reshare_new_peer_node_keys,
                reshare_bulletin_post_id,
                staged_bundle,
            )
            .await?,
        )
    };

    let readiness_info = prepared_update
        .as_ref()
        .map(|prepared| ReshareReadinessInfo {
            ready_key: prepared.ready_key.clone(),
            expected_new_committee: prepared.sorted_new_peer_node_keys.clone(),
            expected_new_threshold: *new_threshold,
        });

    let reshare_new_node_id = reshare_new_node_id(
        coord,
        reshare_new_peer_node_keys.unwrap_or(new_peer_node_keys),
    );

    if reshare_new_node_id != 1 {
        return Ok(readiness_info);
    }

    let Some(prepared) = prepared_update else {
        return Err(DkgError::ProtocolError(
            "Reshare: node 1 selected to update bulletin without ready update state".to_string(),
        ));
    };

    if prepared.requires_pet {
        // Atomicity gate: the ring's independent PET checking key must
        // reshare along with the main key, either both commit or neither
        // does. `ResharePet` runs on the exact same old/new committees, so
        // we (already established as the canonical new-committee leader
        // above) trigger it directly rather than going through the general
        // PSS scheduler path, and defer signing the main update until it's
        // done. Calling `coordinate_reshare_pet` rather than
        // `start_reshare_pet`: the latter's front door requires the caller
        // to be a member of the *old* committee (correct for the general
        // PSS-triggered path, where any current member may need to forward
        // to the real new leader), but we already know we're the canonical
        // new-committee leader here, even if we were never in the old one.
        //
        // Checked first, before triggering: `pss_ring` now also starts
        // `ResharePet` early, alongside the main `Reshare` (see
        // `start_reshare_pet`), so by the time this gate runs the PET
        // reshare has very often already finished and cleaned up its
        // transport attempt — `coordinate_reshare_pet`'s own dedup only
        // checks for a *live* attempt, so calling it unconditionally here
        // would start a needless second preparation round, and if that one
        // fails (e.g. old dealers slower to respond a second time), this
        // whole tick would defer even though the correct bundle is already
        // staged and `wait_for_reshare_pet_staged` below would have found
        // it immediately. Same match `wait_for_reshare_pet_staged` applies,
        // including the old-committee check: new committee/threshold alone
        // isn't enough to rule out a stale bundle left staged from an
        // abandoned, different-lineage transition that happened to target
        // the same new committee/threshold — see
        // `pending_reshare_bundle_matches_round`.
        let already_staged = matches!(
            PendingReshareBundle::load_pet(&coord.app_state.local_storage, &prepared.ring_id),
            Ok(Some(ref pending))
                if pending_reshare_bundle_matches_round(
                    pending,
                    &prepared.old_peer_node_keys,
                    &prepared.sorted_new_peer_node_keys,
                    *new_threshold,
                )
        );
        if !already_staged {
            if let Err(error) = coordinate_reshare_pet(
                coord.app_state.clone(),
                coord.routes,
                prepared.ring_id.clone(),
            )
            .await
            {
                // `AlreadyCompleted` means the precheck above raced the real
                // completion and lost -- by the time `coordinate_reshare_pet`
                // took its own, later look, the bundle was already staged
                // for this exact round (see `ceremony_start.rs`'s own
                // matching check). That's not a failure to recover from:
                // fall through to `wait_for_reshare_pet_staged` below, which
                // will find it immediately, instead of deferring this whole
                // tick over a race the gate itself already lost safely.
                if !matches!(error, DkgError::AlreadyCompleted(_)) {
                    tracing::warn!(
                        session_id = session_id,
                        ring_id = %prepared.ring_id,
                        %error,
                        "Reshare: failed to trigger the ring's PET checking-key reshare; \
                         not posting the main bulletin update this tick"
                    );
                    return Ok(readiness_info);
                }
            }
        }
        let pet_session_id = derive_reshare_pet_session_id(
            &prepared.ring_id,
            &prepared.old_peer_node_keys,
            &prepared.sorted_new_peer_node_keys,
            *new_threshold,
        )?;
        if !wait_for_reshare_pet_staged(
            coord,
            &prepared.ring_id,
            pet_session_id,
            &prepared.old_peer_node_keys,
            &prepared.sorted_new_peer_node_keys,
            *new_threshold,
        )
        .await
        {
            tracing::warn!(
                session_id = session_id,
                ring_id = %prepared.ring_id,
                "Reshare: PET checking-key reshare did not complete within the wait window; \
                 not posting the main bulletin update this tick — the next PSS tick retries \
                 the whole reshare, main key and PET both"
            );
            return Ok(readiness_info);
        }
    }

    sign_and_post_reshare_update(
        coord,
        attempt,
        session_id,
        ring_pk_hex,
        ring_pk_bytes,
        pub_poly_bytes,
        *new_threshold,
        prepared,
    )
    .await?;

    Ok(readiness_info)
}

/// Collect the threshold signature over the reshare update statement and
/// post it — the part of the update only new-committee node 1 ever performs.
/// Split out from `update_bulletin_if_selector` so a `requires_pet` ring can
/// defer this call until `ResharePet` has also completed, without
/// duplicating it.
#[allow(clippy::too_many_arguments)]
async fn sign_and_post_reshare_update<D>(
    coord: &DkgCoordinator<D>,
    attempt: AttemptKey,
    session_id: u128,
    ring_pk_hex: &str,
    ring_pk_bytes: &[u8],
    pub_poly_bytes: &[u8],
    new_threshold: u32,
    prepared: PreparedReshareUpdate,
) -> Result<()>
where
    D: CoordinatorDkg + Send + Sync,
    SignImpl: CoordinatorReportSigner<D>,
{
    let statement = RingReshareUpdateStatement {
        domain: RING_RESHARE_UPDATE_DOMAIN.to_string(),
        session_id,
        chain_id: prepared.chain_id,
        ring_pk: hex::encode(ring_pk_bytes),
        ring_id: prepared.ring_id.clone(),
        current_ring_sha256: prepared.current_ring_sha256,
        finalized_ring_sha256: prepared.finalized_ring_sha256,
        block_number_nonce: prepared.block_number_nonce,
    };
    let message_to_sign = ring_reshare_update_message(&*coord.app_state.bulletin, &statement)
        .map_err(|e| {
            DkgError::Serialization(format!(
                "Reshare: failed to serialize ring update statement: {}",
                e
            ))
        })?;
    let sign_coordinator =
        SignCoordinator::<D, SignImpl>::with_routes(coord.app_state.clone(), coord.routes);
    let ring_config = RingConfig {
        ring_id: prepared.ring_id.clone(),
        ring_pk_bytes: ring_pk_bytes.to_vec(),
        peer_ids: prepared.new_route_peer_ids,
        peer_node_keys: prepared.sorted_new_peer_node_keys,
        threshold: new_threshold as usize,
        total_participants: prepared.new_committee_size,
        public_polynomial_hex: hex::encode(pub_poly_bytes),
        pre_share_endpoints: vec![],
    };
    let sign_context =
        SignContext::RingReshareUpdate(Box::new(RingReshareUpdateContext { statement }));

    let response_bytes = collect_reshare_update_signature_with_retry(
        session_id,
        RESHARE_SIGNATURE_RETRY_DELAY,
        |request_id| {
            sign_coordinator.initiate_signing(
                request_id,
                ring_config.clone(),
                message_to_sign.clone(),
                sign_context.clone(),
                SigningOptions::default(),
            )
        },
    )
    .await
    .map_err(|e| {
        DkgError::Crypto(format!(
            "Reshare: failed to collect threshold signature for RingPayload update: {}",
            e
        ))
    })?;
    let sign_response: SignResponse = serde_json::from_slice(&response_bytes).map_err(|e| {
        DkgError::Deserialization(format!(
            "Reshare: failed to parse threshold signature response: {}",
            e
        ))
    })?;

    if sign_response.signature.is_empty() {
        return Err(DkgError::Crypto(
            "Reshare: threshold signature response was empty".to_string(),
        ));
    }

    let signature_bytes = hex::decode(&sign_response.signature).map_err(|e| {
        DkgError::Crypto(format!(
            "Reshare: failed to decode threshold signature hex: {}",
            e
        ))
    })?;
    coord
        .app_state
        .dkg_session_state
        .with_attempt_state(attempt, |_| ())
        .await
        .map_err(|error| attempt_state_error(attempt, error))?;
    coord
        .app_state
        .bulletin
        .update(
            prepared.ring_id.clone(),
            THRESHOLD_SIGNATURE_SCHEME.to_string(),
            signature_bytes,
        )
        .await
        .map_err(|e| DkgError::Bulletin(format!("Reshare: failed to update RingPayload: {}", e)))?;

    tracing::info!(
        ring_pk = %ring_pk_hex,
        ring_id = %prepared.ring_id,
        new_threshold = new_threshold,
        new_committee_size = prepared.new_committee_size,
        signature_len = sign_response.signature.len(),
        "Reshare: Successfully updated RingPayload on bulletin"
    );

    Ok(())
}

/// Poll for `ResharePet`'s own staged bundle rather than its in-memory
/// session phase: `complete_transport_attempt` removes a session from
/// `states` essentially atomically with completion, so polling phase
/// directly would race a genuine completion into looking identical to
/// "session never existed" if the poll lands just after removal. The
/// durable `PendingReshareBundle::save_pet` write (`phase4.rs`'s
/// `complete_reshare_pet_phase4`) has no such window — Stage 2's own
/// ceremony tests already rely on polling it the same way.
async fn wait_for_reshare_pet_staged<D>(
    coord: &DkgCoordinator<D>,
    ring_id: &str,
    pet_session_id: u128,
    expected_old_committee: &[String],
    expected_new_committee: &[String],
    expected_new_threshold: u32,
) -> bool
where
    D: CoordinatorDkg,
{
    let deadline = tokio::time::Instant::now() + RESHARE_PET_COMPLETION_WAIT_TIMEOUT;
    loop {
        if let Ok(Some(pending)) =
            PendingReshareBundle::load_pet(&coord.app_state.local_storage, ring_id)
        {
            if pending_reshare_bundle_matches_round(
                &pending,
                expected_old_committee,
                expected_new_committee,
                expected_new_threshold,
            ) {
                return true;
            }
        }
        if coord
            .app_state
            .dkg_session_state
            .failed_session(&pet_session_id)
            .await
            .is_some()
        {
            return false;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(RESHARE_PET_COMPLETION_POLL_INTERVAL).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn prepare_reshare_update<D>(
    coord: &DkgCoordinator<D>,
    attempt: AttemptKey,
    storage_key: &str,
    new_peer_node_keys: &[String],
    new_threshold: u32,
    reshare_new_peer_node_keys: Option<&[String]>,
    reshare_bulletin_post_id: Option<&str>,
    staged_bundle: RingShareBundle,
) -> Result<PreparedReshareUpdate>
where
    D: CoordinatorDkg,
{
    let session_id = attempt.session_id();
    let sorted_new_peer_node_keys = reshare_new_peer_node_keys
        .map(|peers| peers.to_vec())
        .unwrap_or_else(|| new_peer_node_keys.to_vec());
    let new_committee_size = sorted_new_peer_node_keys.len();
    let new_route_peer_ids =
        new_committee_peer_ids_from_session(coord, attempt, new_committee_size).await?;
    let ring_id = reshare_bulletin_post_id.ok_or_else(|| {
        DkgError::Bulletin("Reshare: missing ring id for updated RingPayload".to_string())
    })?;

    let current_post = coord
        .app_state
        .bulletin
        .read(ring_id.to_string(), BulletinKind::Ring)
        .await
        .map_err(|e| {
            DkgError::Bulletin(format!(
                "Reshare: failed to read current RingPayload before signing: {}",
                e
            ))
        })?;

    let current_ring_payload: RingPayload =
        serde_json::from_slice(&current_post.payload).map_err(|e| {
            DkgError::Deserialization(format!(
                "Reshare: failed to parse current RingPayload before signing: {}",
                e
            ))
        })?;
    let payload_new_peer_node_keys = effective_new_peer_node_keys(&current_ring_payload);
    let payload_new_threshold = current_ring_payload
        .new_threshold
        .unwrap_or(current_ring_payload.threshold);
    if !peer_node_keys_match(payload_new_peer_node_keys, &sorted_new_peer_node_keys) {
        return Err(DkgError::ProtocolError(format!(
            "Reshare: current RingPayload new_peer_node_keys {:?} do not match session new_peer_node_keys {:?}",
            payload_new_peer_node_keys, sorted_new_peer_node_keys
        )));
    }
    if payload_new_threshold != new_threshold {
        return Err(DkgError::ProtocolError(format!(
            "Reshare: current RingPayload new_threshold {} does not match session new_threshold {}",
            payload_new_threshold, new_threshold
        )));
    }
    let current_ring_sha256 = ring_payload_reshare_sign_state_sha256_hex(&current_ring_payload);
    let finalized_ring_sha256 =
        finalized_ring_payload_reshare_sign_state_sha256_hex(&current_ring_payload);
    let chain_id = coord.app_state.bulletin.chain_id();

    let ready_key = ReshareSignatureReadyKey {
        ring_key: storage_key.to_string(),
        session_id,
        attempt_id: attempt.attempt_id,
        ring_id: ring_id.to_string(),
        current_ring_sha256: current_ring_sha256.clone(),
        finalized_ring_sha256: finalized_ring_sha256.clone(),
    };
    if !coord
        .app_state
        .dkg_session_state
        .mark_reshare_signature_ready_for_attempt(attempt, ready_key.clone(), staged_bundle.clone())
        .await
    {
        return Err(DkgError::StaleAttempt {
            ceremony_id: session_id,
        });
    }

    // Restart insurance: the staged bundle above only lives in memory until this
    // node's own bulletin-confirmation wait promotes it. Persist a copy to disk so
    // a restart in that window can recover via startup reconciliation instead of
    // losing the share outright. Best-effort — never fail the reshare over this
    // side write.
    //
    // Compared against the ring's committee/threshold on reconciliation, not a
    // full-payload hash: `finalized_ring_sha256` (used below for the chain-signed
    // statement) covers `block_number_nonce`, which real finalization changes in a
    // way this node can't predict ahead of time — a hash computed now would never
    // match the hash of the actual post-finalization payload.
    let pending = PendingReshareBundle {
        bundle: staged_bundle,
        bulletin_post_id: ring_id.to_string(),
        old_peer_node_keys: current_ring_payload.peer_node_keys.clone(),
        expected_new_committee: sorted_new_peer_node_keys.clone(),
        expected_new_threshold: new_threshold,
    };
    if let Err(error) = pending.save(&coord.app_state.local_storage, storage_key) {
        tracing::warn!(
            session_id,
            ring_key = %storage_key,
            %error,
            "Reshare: failed to persist pending bundle for restart recovery"
        );
    }

    Ok(PreparedReshareUpdate {
        ready_key,
        sorted_new_peer_node_keys,
        new_route_peer_ids,
        new_committee_size,
        ring_id: ring_id.to_string(),
        current_ring_sha256,
        finalized_ring_sha256,
        block_number_nonce: current_ring_payload.block_number_nonce,
        chain_id,
        requires_pet: current_ring_payload.requires_pet,
        old_peer_node_keys: current_ring_payload.peer_node_keys.clone(),
    })
}

async fn new_committee_peer_ids_from_session<D>(
    coord: &DkgCoordinator<D>,
    attempt: AttemptKey,
    new_committee_size: usize,
) -> Result<Vec<String>>
where
    D: CoordinatorDkg,
{
    let peer_ids = coord
        .app_state
        .dkg_session_state
        .with_attempt_state(attempt, |state| {
            (1..=new_committee_size as u32)
                .filter_map(|node_id| {
                    state
                        .routing
                        .reshare_new_node_id_to_peer_id
                        .get(&node_id)
                        .cloned()
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|error| attempt_state_error(attempt, error))?;

    if peer_ids.len() != new_committee_size {
        return Err(DkgError::ProtocolError(format!(
            "Reshare: new committee routing map has {} entries, expected {}",
            peer_ids.len(),
            new_committee_size
        )));
    }

    Ok(peer_ids)
}

fn reshare_new_node_id<D>(coord: &DkgCoordinator<D>, reshare_new_peer_node_keys: &[String]) -> u32
where
    D: CoordinatorDkg,
{
    reshare_new_peer_node_keys
        .iter()
        .position(|node_key| node_key == &coord.app_state.node_key)
        .map(|i| (i + 1) as u32)
        .unwrap_or(0)
}

fn is_retryable_reshare_signature_error(error: &SignError) -> bool {
    matches!(
        error,
        SignError::ReshareInProgress | SignError::InsufficientShares { .. } | SignError::Timeout(_)
    )
}

async fn collect_reshare_update_signature_with_retry<F, Fut>(
    session_id: u128,
    retry_delay: Duration,
    mut sign_attempt: F,
) -> std::result::Result<Vec<u8>, SignError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = std::result::Result<Vec<u8>, SignError>>,
{
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let request_id = format!("reshare-update-{}-{}", session_id, attempt);
        let result = sign_attempt(request_id).await;
        if let Err(error) = &result {
            if attempt < RESHARE_SIGNATURE_MAX_ATTEMPTS
                && is_retryable_reshare_signature_error(error)
            {
                tracing::warn!(
                    session_id = session_id,
                    attempt = attempt,
                    error = %error,
                    "Reshare: threshold signature not ready yet, retrying"
                );
                tokio::time::sleep(retry_delay).await;
                continue;
            }
        }
        return result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::test_helpers::{cleanup_db, create_test_app_state_default, test_db_path};
    use std::cell::RefCell;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    /// A matching staged bundle already present must be observed on the very
    /// first poll — no need to wait out any part of
    /// `RESHARE_PET_COMPLETION_WAIT_TIMEOUT`.
    #[tokio::test]
    async fn wait_for_reshare_pet_staged_returns_true_when_matching_bundle_already_present() {
        let db_name = "wait_for_reshare_pet_staged_success";
        let db_path = test_db_path(db_name);
        let app_state = Arc::new(create_test_app_state_default(db_name).await);
        let coordinator = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        let ring_id = "pet-ring";
        let expected_old_committee = vec!["old-a".to_string(), "old-b".to_string()];
        let expected_new_committee = vec!["a".to_string(), "b".to_string()];
        let expected_new_threshold = 1u32;

        PendingReshareBundle {
            bundle: RingShareBundle {
                share_bytes: Zeroizing::new(vec![9, 9, 9]),
                public_polynomial: "poly".to_string(),
                last_pss: 0,
            },
            bulletin_post_id: ring_id.to_string(),
            old_peer_node_keys: expected_old_committee.clone(),
            expected_new_committee: expected_new_committee.clone(),
            expected_new_threshold,
        }
        .save_pet(&app_state.local_storage, ring_id)
        .expect("seed staged PET bundle");

        let staged = wait_for_reshare_pet_staged(
            &coordinator,
            ring_id,
            12345,
            &expected_old_committee,
            &expected_new_committee,
            expected_new_threshold,
        )
        .await;
        assert!(
            staged,
            "must observe the already-staged matching bundle on the first poll"
        );

        cleanup_db(&db_path);
    }

    /// A staged bundle for a *different* transition (stale, from some
    /// unrelated or superseded attempt) must not be mistaken for this one —
    /// mirrors `reshare/cleanup.rs`'s own `should_promote` committee/threshold
    /// match, since a wrong-shaped match here would wrongly let node 1 sign
    /// and post the main update while the PET checking key resharing to
    /// something else entirely.
    #[tokio::test(start_paused = true)]
    async fn wait_for_reshare_pet_staged_ignores_a_mismatched_bundle() {
        let db_name = "wait_for_reshare_pet_staged_mismatch";
        let db_path = test_db_path(db_name);
        let app_state = Arc::new(create_test_app_state_default(db_name).await);
        let coordinator = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        let ring_id = "pet-ring";
        PendingReshareBundle {
            bundle: RingShareBundle {
                share_bytes: Zeroizing::new(vec![9, 9, 9]),
                public_polynomial: "poly".to_string(),
                last_pss: 0,
            },
            bulletin_post_id: ring_id.to_string(),
            old_peer_node_keys: vec!["old-a".to_string(), "old-b".to_string()],
            expected_new_committee: vec!["x".to_string(), "y".to_string()],
            expected_new_threshold: 2,
        }
        .save_pet(&app_state.local_storage, ring_id)
        .expect("seed staged PET bundle for an unrelated transition");

        let staged = wait_for_reshare_pet_staged(
            &coordinator,
            ring_id,
            12345,
            &["old-a".to_string(), "old-b".to_string()],
            &["a".to_string(), "b".to_string()],
            1,
        )
        .await;
        assert!(
            !staged,
            "a bundle staged for a different committee/threshold must not count as ready"
        );

        cleanup_db(&db_path);
    }

    /// A staged bundle whose new committee/threshold happen to match, but
    /// whose *old* committee doesn't — e.g. a bundle left over from an
    /// abandoned reshare that started from a different old committee and
    /// happened to target the same new committee/threshold this live
    /// transition also targets. Must not count as ready: its shares were
    /// generated against an independent random polynomial from a different
    /// ceremony, not interchangeable with this transition's.
    #[tokio::test(start_paused = true)]
    async fn wait_for_reshare_pet_staged_ignores_a_bundle_with_mismatched_old_committee() {
        let db_name = "wait_for_reshare_pet_staged_old_committee_mismatch";
        let db_path = test_db_path(db_name);
        let app_state = Arc::new(create_test_app_state_default(db_name).await);
        let coordinator = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        let ring_id = "pet-ring";
        PendingReshareBundle {
            bundle: RingShareBundle {
                share_bytes: Zeroizing::new(vec![9, 9, 9]),
                public_polynomial: "poly".to_string(),
                last_pss: 0,
            },
            bulletin_post_id: ring_id.to_string(),
            old_peer_node_keys: vec!["stale-old-a".to_string(), "stale-old-b".to_string()],
            expected_new_committee: vec!["a".to_string(), "b".to_string()],
            expected_new_threshold: 1,
        }
        .save_pet(&app_state.local_storage, ring_id)
        .expect("seed staged PET bundle for an abandoned, different-lineage transition");

        let staged = wait_for_reshare_pet_staged(
            &coordinator,
            ring_id,
            12345,
            &["live-old-a".to_string(), "live-old-b".to_string()],
            &["a".to_string(), "b".to_string()],
            1,
        )
        .await;
        assert!(
            !staged,
            "a bundle staged from a different old committee must not count as ready even if \
             the new committee/threshold happen to match"
        );

        cleanup_db(&db_path);
    }

    /// No bundle ever appears: give up once `RESHARE_PET_COMPLETION_WAIT_TIMEOUT`
    /// elapses rather than waiting forever.
    #[tokio::test(start_paused = true)]
    async fn wait_for_reshare_pet_staged_times_out_without_a_bundle() {
        let db_name = "wait_for_reshare_pet_staged_timeout";
        let db_path = test_db_path(db_name);
        let app_state = Arc::new(create_test_app_state_default(db_name).await);
        let coordinator = DkgCoordinator::with_routes(app_state.clone(), &::network::V0);

        let staged = wait_for_reshare_pet_staged(
            &coordinator,
            "pet-ring-never-staged",
            999,
            &["old-a".to_string(), "old-b".to_string()],
            &["a".to_string(), "b".to_string()],
            1,
        )
        .await;
        assert!(
            !staged,
            "must give up once the wait window elapses with no matching bundle"
        );

        cleanup_db(&db_path);
    }

    #[tokio::test]
    async fn reshare_signature_retry_uses_unique_request_ids() {
        let calls = RefCell::new(Vec::new());
        let response = collect_reshare_update_signature_with_retry(
            42,
            Duration::from_millis(0),
            |request_id| {
                let attempt = {
                    let mut calls = calls.borrow_mut();
                    calls.push(request_id);
                    calls.len()
                };
                async move {
                    if attempt < 3 {
                        Err(SignError::ReshareInProgress)
                    } else {
                        Ok(vec![7, 8, 9])
                    }
                }
            },
        )
        .await
        .expect("third retry should succeed");

        assert_eq!(response, vec![7, 8, 9]);
        assert_eq!(
            calls.into_inner(),
            vec![
                "reshare-update-42-1".to_string(),
                "reshare-update-42-2".to_string(),
                "reshare-update-42-3".to_string(),
            ]
        );
    }
}

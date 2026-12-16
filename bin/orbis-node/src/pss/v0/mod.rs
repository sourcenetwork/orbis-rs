//! PSS (Proactive Secret Sharing) — automatic refresh and reshare scheduler
//!
//! Periodically checks every known ring and initiates a PSS ceremony when due.
//!
//! ## Refresh
//! When the bulletin `RingPayload` has no `new_peer_node_keys` or `new_threshold`, a
//! **refresh** ceremony runs once the ring's `pss_interval` has elapsed since the
//! last ceremony.  Same secret, new shares, same committee (zero constant term).
//!
//! ## Reshare
//! When the bulletin `RingPayload` carries `new_peer_node_keys` or `new_threshold` the ring
//! has been designated for committee rotation.  The scheduler bypasses the interval
//! check and immediately initiates a **reshare** (`SessionKind::Reshare`).
//! Fallback rules (agreed on construction):
//! - `new_peer_node_keys` absent → use current `peer_node_keys` (same committee, threshold change only).
//! - `new_threshold` absent → use current `threshold` (committee change only).
//!
//! Phase 4 posts the updated `RingPayload` with `new_peer_node_keys = None` so subsequent
//! ticks revert to the normal refresh cadence.
//!
//! Reshare: every current member may forward a pending reshare to the lowest
//! canonical next-committee signing key. The receiver leader authenticates the
//! forwarder, rereads Vera, and creates the attempt. There is
//! intentionally no receiver-leader failover for reshare in protocol v0,
//! because every next-committee receiver is required regardless of who
//! triggers the attempt.
//!
//! Refresh: every current member may trigger a due ceremony, but nonleaders
//! forward to the one canonical current-committee leader. The leader
//! authenticates the requester and coalesces concurrent triggers into one
//! deterministic ceremony and random attempt. An unavailable leader is
//! retried; no other member takes over.
//!
//! All rings carry a `pss_interval` (seconds); `0` means immediately due.
//! Reshare is always triggered regardless of elapsed time.

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "redb"))]
mod pet_refresh_tests;

mod divergence;
// Internal glue: `divergence`'s items are `pub(super)` (visible to this module
// and its descendants); this brings them into scope here so `tests` (a sibling
// descendant of this module) can reach them via `super::super::<item>`, and so
// this module can call `warn_on_protocol_version_divergence` directly.
#[allow(unused_imports)]
use divergence::*;

use crate::app_state::AppState;
use crate::constants::{PSS_GRACE_PERIOD_SECS, PSS_RING_CONCURRENCY_LIMIT};
use crate::dkg::v0::error::DkgError;
use crate::dkg::v0::helpers::{peer_node_keys_match, ring_payload_matches_ring_key};
use crate::dkg::v0::network::{
    start_refresh, start_refresh_pet, start_reshare, start_reshare_pet, RefreshStartOutcome,
    ReshareStartOutcome,
};
use crate::helpers::auth::current_unix_time;
use crate::helpers::protocol_version::{installed_versions_label, resolve_ring_protocol_decision};
use crate::ring_state::{PendingReshareBundle, RingIndexEntry, RingShareBundle};
use bulletin::error::BulletinError;
use bulletin::r#trait::{BulletinKind, BulletinWriteKind, RingCancellationPayload, RingPayload};
use crypto::r#trait::Dkg;
use crypto::{GroupAffine, PolynomialCommitmentImpl, PubPolyImpl, ScalarField as Fr};
use local_storage::r#trait::{LocalStorage, LocalStorageKeys};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub struct PssSchedulerHandle {
    shutdown_tx: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl PssSchedulerHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.task.await;
    }
}

/// Spawn a background task that periodically checks rings for due PSS ceremonies.
///
/// `check_interval` controls how often the scheduler wakes up to inspect all known
/// rings.  Each ring's own `pss_interval` (from the bulletin `RingPayload`) determines
/// whether a refresh is actually triggered on that tick; reshare bypasses this check.
///
/// Setting `check_interval` to zero disables the scheduler entirely.
pub fn spawn_pss_scheduler<D>(
    app_state: Arc<AppState<D>>,
    check_interval: Duration,
) -> Option<PssSchedulerHandle>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    if check_interval.is_zero() {
        tracing::info!("PSS scheduler disabled (check_interval = 0)");
        return None;
    }

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(check_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // skip the initial immediate tick at t=0
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    tracing::debug!("PSS scheduler: shutdown requested");
                    break;
                }
                _ = ticker.tick() => {
                    tracing::debug!("PSS scheduler: tick");
                    let _ = pss_all_rings(&app_state).await.inspect_err(|error| {
                        tracing::error!(error = %error, "PSS scheduler: error");
                    });
                }
            }
        }
    });
    Some(PssSchedulerHandle { shutdown_tx, task })
}

/// Iterate over every known ring and trigger a PSS ceremony when due.
///
/// Runs up to [`PSS_RING_CONCURRENCY_LIMIT`] rings' checks concurrently
/// rather than one at a time: a ring whose check becomes full ceremony
/// coordination can legitimately block for a couple of minutes waiting on
/// the committee's activation barrier (`coordinate_prepared_inner`'s own
/// `DKG_PREPARATION_TIMEOUT`, which already cleans up properly on its own
/// timeout — deliberately not re-wrapped in an extra timeout here, since
/// cancelling that future early via `tokio::time::timeout` would skip its
/// abort/cleanup path instead of running it). Sequential processing would
/// let one such ring serialize in front of every ring later in the index.
async fn pss_all_rings<D>(app_state: &Arc<AppState<D>>) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let ring_index = read_ring_index(&app_state.local_storage)?;
    if ring_index.is_empty() {
        tracing::debug!("PSS: ring index empty, nothing to check");
        return Ok(());
    }

    warn_on_protocol_version_divergence(app_state, &ring_index).await;

    let mut pending = ring_index.into_iter();
    let mut in_flight = tokio::task::JoinSet::new();
    for entry in pending.by_ref().take(PSS_RING_CONCURRENCY_LIMIT) {
        spawn_pss_ring_check(&mut in_flight, app_state.clone(), entry);
    }
    while let Some(joined) = in_flight.join_next().await {
        if let Some(entry) = pending.next() {
            spawn_pss_ring_check(&mut in_flight, app_state.clone(), entry);
        }
        report_pss_ring_outcome(joined);
    }
    Ok(())
}

fn spawn_pss_ring_check<D>(
    set: &mut tokio::task::JoinSet<(String, Result<(), DkgError>)>,
    app_state: Arc<AppState<D>>,
    entry: RingIndexEntry,
) where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    set.spawn(async move {
        let ring_pk_str = entry.ring_pk_str.clone();
        let result = pss_ring(&app_state, &entry).await;
        (ring_pk_str, result)
    });
}

fn report_pss_ring_outcome(
    joined: std::result::Result<(String, Result<(), DkgError>), tokio::task::JoinError>,
) {
    match joined {
        Ok((_, Ok(()))) => {}
        Ok((ring_pk_str, Err(error))) => {
            tracing::error!(
                ring_pk_str = %ring_pk_str,
                error = %error,
                "PSS: ceremony failed for ring"
            );
        }
        Err(join_error) => {
            tracing::error!(error = %join_error, "PSS: ring check task panicked");
        }
    }
}

/// Log the outcome of starting (or forwarding) the main reshare ceremony.
fn log_reshare_start_outcome(ring_id: &str, outcome: ReshareStartOutcome) {
    match outcome {
        ReshareStartOutcome::Started(ceremony_id, attempt_id) => {
            tracing::info!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %ring_id,
                "PSS: reshare session initiated by canonical leader"
            );
        }
        ReshareStartOutcome::AlreadyActive(ceremony_id, attempt_id) => {
            tracing::debug!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                "PSS: canonical reshare attempt remains active"
            );
        }
        ReshareStartOutcome::Forwarded(ceremony_id, attempt_id) => {
            tracing::info!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %ring_id,
                "PSS: reshare start accepted by canonical next-committee leader"
            );
        }
    }
}

/// Log the outcome of the ring's independent PET checking-key reshare,
/// started concurrently with the main reshare above. Never propagated as an
/// error: `bulletin_update.rs`'s atomicity gate independently triggers and
/// waits for this same ceremony before the main reshare's new-committee
/// leader posts its bulletin update, so a failure here only loses the head
/// start this early trigger exists to provide, not correctness.
fn log_reshare_pet_start_result(ring_id: &str, result: Result<ReshareStartOutcome, DkgError>) {
    match result {
        Ok(ReshareStartOutcome::Started(ceremony_id, attempt_id)) => {
            tracing::info!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %ring_id,
                "PSS: reshare PET session initiated by canonical leader"
            );
        }
        Ok(ReshareStartOutcome::AlreadyActive(ceremony_id, attempt_id)) => {
            tracing::debug!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                "PSS: canonical reshare PET attempt remains active"
            );
        }
        Ok(ReshareStartOutcome::Forwarded(ceremony_id, attempt_id)) => {
            tracing::info!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %ring_id,
                "PSS: reshare PET start accepted by canonical next-committee leader"
            );
        }
        Err(error) => {
            tracing::warn!(
                ring_id = %ring_id,
                %error,
                "PSS: early reshare PET start failed; the main reshare's own \
                 atomicity gate will retry it once it reaches that point"
            );
        }
    }
}

/// Check one ring and dispatch to `trigger_reshare` or `trigger_refresh` as appropriate.
async fn pss_ring<D>(app_state: &Arc<AppState<D>>, entry: &RingIndexEntry) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let post_id = &entry.bulletin_post_id;
    let ring_pk_str = &entry.ring_pk_str;

    let ring_post = match app_state
        .bulletin
        .read(post_id.clone(), BulletinKind::Ring)
        .await
    {
        Ok(post) => post,
        Err(BulletinError::NotFound { .. }) => {
            return cleanup_missing_pending_ring(app_state, entry).await;
        }
        Err(error) => {
            return Err(DkgError::ProtocolError(format!(
                "failed to read protocol state for ring {}: {}",
                post_id, error
            )));
        }
    };
    let ring_payload = RingPayload::try_from(ring_post).map_err(|error| {
        DkgError::ProtocolError(format!(
            "malformed ring payload for ring {}: {}",
            post_id, error
        ))
    })?;
    let (protocol_routes, _, _) =
        resolve_ring_protocol_decision(post_id, &ring_payload).map_err(DkgError::ProtocolError)?;

    if ring_payload.ring_pk.is_empty() {
        return cleanup_pending_fresh_ring_if_due(app_state, entry, &ring_payload).await;
    }

    if !ring_payload_matches_ring_key(ring_pk_str, &ring_payload.ring_pk) {
        return Err(DkgError::Storage(format!(
            "PSS: bulletin post ring_pk mismatch (expected={}, got={})",
            ring_pk_str, ring_payload.ring_pk
        )));
    }

    // Reshare takes priority over refresh when the bulletin signals a committee transition.
    let is_reshare =
        ring_payload.new_peer_node_keys.is_some() || ring_payload.new_threshold.is_some();

    if ring_payload.peer_node_keys.is_empty() {
        return Err(DkgError::InvalidInput(format!(
            "PSS: ring {} has an empty committee",
            ring_pk_str
        )));
    }

    if !ring_payload
        .peer_node_keys
        .iter()
        .any(|node_key| node_key == &app_state.node_key)
    {
        if !is_reshare {
            return reconcile_finalized_removed_member(app_state, entry, ring_payload.requires_pet)
                .await;
        }
        return Err(DkgError::Unauthorized(format!(
            "PSS: local node {} is not a current member of ring {}",
            app_state.node_key, ring_pk_str
        )));
    }

    // Dispatch to the correct protocol implementation based on the ring's effective version.
    // Add a new arm here when a v1/ folder is introduced.
    match protocol_routes.version {
        0 => {
            if is_reshare {
                // A `requires_pet` ring's independent PET checking key
                // reshares on the exact same old/new committees (see
                // `start_reshare_pet`'s doc comment). Starting both here,
                // concurrently, rather than only after the main reshare
                // reaches its own bulletin-update step, is what lets them
                // run in parallel instead of doubling reshare latency —
                // mirrors `SessionKind::FreshPet`'s own design.
                // `bulletin_update.rs`'s atomicity gate still independently
                // triggers and waits for the PET reshare before signing the
                // main update, so a failure to start it early here is not
                // fatal to this PSS tick: it only loses the head start.
                if ring_payload.requires_pet {
                    let (main_result, pet_result) = tokio::join!(
                        start_reshare(
                            app_state.clone(),
                            protocol_routes,
                            entry.bulletin_post_id.clone(),
                            entry.ring_pk_str.clone(),
                        ),
                        start_reshare_pet(
                            app_state.clone(),
                            protocol_routes,
                            entry.bulletin_post_id.clone(),
                        ),
                    );
                    log_reshare_pet_start_result(&entry.bulletin_post_id, pet_result);
                    log_reshare_start_outcome(&entry.bulletin_post_id, main_result?);
                    return Ok(());
                }
                log_reshare_start_outcome(
                    &entry.bulletin_post_id,
                    start_reshare(
                        app_state.clone(),
                        protocol_routes,
                        entry.bulletin_post_id.clone(),
                        entry.ring_pk_str.clone(),
                    )
                    .await?,
                );
                return Ok(());
            }

            // Refresh: also check that enough time has elapsed since the last ceremony.
            let pss_interval_secs = ring_payload.pss_interval;
            let now_secs = current_unix_time().map_err(DkgError::SystemTime)?;
            let last_refresh_secs =
                RingShareBundle::load_by_ring_key(&app_state.local_storage, ring_pk_str)
                    .map(|b| b.last_pss)
                    .unwrap_or(0);
            let elapsed = now_secs.saturating_sub(last_refresh_secs);
            let main_result = if elapsed + PSS_GRACE_PERIOD_SECS < pss_interval_secs {
                tracing::debug!(
                    post_id = %post_id,
                    elapsed_secs = elapsed,
                    pss_interval_secs = pss_interval_secs,
                    "PSS: refresh not yet due"
                );
                Ok(())
            } else {
                trigger_refresh(
                    app_state,
                    entry,
                    &ring_payload,
                    protocol_routes,
                    elapsed.saturating_sub(pss_interval_secs.saturating_sub(PSS_GRACE_PERIOD_SECS)),
                )
                .await
            };

            // The PET checking key's own refresh runs on a fully independent
            // clock (separate `last_pss`, no chaining either direction — see
            // `SessionKind::RefreshPet`'s doc comment) — attempted regardless
            // of the main key's own outcome just above.
            let pet_result =
                check_and_trigger_refresh_pet(app_state, entry, &ring_payload, protocol_routes)
                    .await;

            main_result.and(pet_result)
        }
        v => Err(DkgError::ProtocolError(format!(
            "ring {} requires unsupported protocol version {}; installed versions: {}",
            post_id,
            v,
            installed_versions_label()
        ))),
    }
}

/// `requires_pet` gates the PET-material cleanup below: this path previously
/// only ever
/// deleted the main key's live bundle, never the PET checking key's live
/// share or either namespace's pending bundle. A node that missed the live,
/// confirmation-driven cleanup (`reshare/cleanup.rs`'s `DepartingDealer`
/// branch — e.g. it was offline when the reshare that excluded it
/// finalized) would otherwise retain every one of these indefinitely: no
/// remaining `RingIndex` entry means nothing will ever revisit this ring
/// again to clean them up. Retaining a departed member's old PET share is
/// exactly the kind of accumulating exposure PSS erasure exists to prevent
/// — a later compromise of enough such former members could still
/// reconstruct the (unchanged-by-reshare) PET secret from shares of a
/// superseded generation.
async fn reconcile_finalized_removed_member<D>(
    app_state: &Arc<AppState<D>>,
    entry: &RingIndexEntry,
    requires_pet: bool,
) -> Result<(), DkgError>
where
    D: Dkg + Clone + 'static,
{
    if app_state
        .dkg_session_state
        .is_ring_pss_active(&entry.ring_pk_str)
        .await
    {
        return Ok(());
    }
    let _guard = app_state.ring_index_lock.lock().await;
    app_state
        .local_storage
        .delete(LocalStorageKeys::RingKey(entry.ring_pk_str.clone()))
        .map_err(|error| {
            DkgError::Storage(format!(
                "PSS: failed to securely remove stale finalized ring bundle: {error}"
            ))
        })?;
    if let Err(error) =
        PendingReshareBundle::clear(&app_state.local_storage, &entry.ring_pk_str).await
    {
        tracing::warn!(
            ring_pk = %entry.ring_pk_str,
            %error,
            "PSS: failed to clear stale pending reshare bundle after finalized committee removal"
        );
    }
    if requires_pet {
        app_state
            .local_storage
            .delete(LocalStorageKeys::PetRingKey(entry.bulletin_post_id.clone()))
            .map_err(|error| {
                DkgError::Storage(format!(
                    "PSS: failed to securely remove stale finalized PET ring bundle: {error}"
                ))
            })?;
        if let Err(error) =
            PendingReshareBundle::clear_pet(&app_state.local_storage, &entry.bulletin_post_id).await
        {
            tracing::warn!(
                ring_id = %entry.bulletin_post_id,
                %error,
                "PSS: failed to clear stale pending PET reshare bundle after finalized committee removal"
            );
        }
    }
    remove_ring_index_entry(&app_state.local_storage, entry)?;
    tracing::info!(
        ring_id = %entry.bulletin_post_id,
        ring_pk = %entry.ring_pk_str,
        requires_pet,
        "PSS: reconciled stale local material after finalized committee removal"
    );
    Ok(())
}

async fn cleanup_pending_fresh_ring_if_due<D>(
    app_state: &Arc<AppState<D>>,
    entry: &RingIndexEntry,
    ring_payload: &RingPayload,
) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let post_id = &entry.bulletin_post_id;
    let ring_pk_str = &entry.ring_pk_str;
    let pss_interval_secs = ring_payload.pss_interval;

    let now_secs = current_unix_time().map_err(DkgError::SystemTime)?;
    let elapsed_secs = now_secs.saturating_sub(entry.indexed_at_secs);

    if elapsed_secs < pss_interval_secs {
        tracing::debug!(
            ring_id = %post_id,
            ring_pk_str = %ring_pk_str,
            elapsed_secs = elapsed_secs,
            pss_interval_secs = pss_interval_secs,
            "PSS: pending fresh DKG cleanup not yet due"
        );
        return Ok(());
    }

    let has_local_bundle = app_state
        .local_storage
        .contains(LocalStorageKeys::RingKey(ring_pk_str.clone()))
        .map_err(|e| {
            DkgError::Storage(format!(
                "PSS: failed to check pending fresh DKG bundle: {}",
                e
            ))
        })?;

    if has_local_bundle {
        tracing::warn!(
            ring_id = %post_id,
            ring_pk_str = %ring_pk_str,
            elapsed_secs = elapsed_secs,
            pss_interval_secs = pss_interval_secs,
            "PSS: pending fresh DKG has a local share bundle; preserving state while bulletin finalization is pending"
        );
        return Ok(());
    }

    let payload = RingCancellationPayload {
        ring_id: post_id.clone(),
    };
    let payload_bytes: Vec<u8> = payload.try_into().map_err(|error| {
        DkgError::Serialization(format!(
            "PSS: failed to serialize pending ring cancellation: {}",
            error
        ))
    })?;
    let _ = app_state
        .bulletin
        .post(BulletinWriteKind::CancelPendingRing, payload_bytes)
        .await
        .inspect_err(|error| {
            tracing::warn!(
                ring_id = %post_id,
                ring_pk_str = %ring_pk_str,
                elapsed_secs = elapsed_secs,
                pss_interval_secs = pss_interval_secs,
                error = %error,
                "PSS: failed to cancel stale pending fresh DKG on bulletin; continuing local cleanup"
            );
        });

    tracing::warn!(
        ring_id = %post_id,
        ring_pk_str = %ring_pk_str,
        elapsed_secs = elapsed_secs,
        pss_interval_secs = pss_interval_secs,
        "PSS: cancelled stale pending fresh DKG on bulletin"
    );

    let _guard = app_state.ring_index_lock.lock().await;
    remove_ring_index_entry(&app_state.local_storage, entry)?;

    tracing::warn!(
        ring_id = %post_id,
        ring_pk_str = %ring_pk_str,
        elapsed_secs = elapsed_secs,
        pss_interval_secs = pss_interval_secs,
        "PSS: cleaned up dangling pending fresh DKG index entry"
    );

    Ok(())
}

async fn cleanup_missing_pending_ring<D>(
    app_state: &Arc<AppState<D>>,
    entry: &RingIndexEntry,
) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let has_local_bundle = app_state
        .local_storage
        .contains(LocalStorageKeys::RingKey(entry.ring_pk_str.clone()))
        .map_err(|error| {
            DkgError::Storage(format!(
                "PSS: failed to check bundle for missing bulletin ring: {}",
                error
            ))
        })?;
    if has_local_bundle {
        tracing::warn!(
            ring_id = %entry.bulletin_post_id,
            ring_pk_str = %entry.ring_pk_str,
            "PSS: bulletin ring is missing but a local share bundle exists; preserving local state"
        );
        return Ok(());
    }

    let _guard = app_state.ring_index_lock.lock().await;
    remove_ring_index_entry(&app_state.local_storage, entry)?;
    tracing::warn!(
        ring_id = %entry.bulletin_post_id,
        ring_pk_str = %entry.ring_pk_str,
        "PSS: removed dangling local index for a ring already missing from the bulletin"
    );
    Ok(())
}

fn remove_ring_index_entry(
    storage: &impl LocalStorage,
    entry: &RingIndexEntry,
) -> Result<(), DkgError> {
    let mut ring_index = read_ring_index(storage)?;
    ring_index.retain(|candidate| {
        candidate.ring_pk_str != entry.ring_pk_str
            || candidate.bulletin_post_id != entry.bulletin_post_id
    });
    let bytes = serde_json::to_vec(&ring_index).map_err(|e| {
        DkgError::Serialization(format!("PSS: failed to serialize RingIndex: {}", e))
    })?;
    storage
        .set(LocalStorageKeys::RingIndex, bytes)
        .map_err(|e| {
            DkgError::Storage(format!(
                "PSS: failed to write RingIndex after pending cleanup: {}",
                e
            ))
        })
}

fn read_ring_index(storage: &impl LocalStorage) -> Result<Vec<RingIndexEntry>, DkgError> {
    storage
        .get(LocalStorageKeys::RingIndex)
        .map_err(|e| DkgError::Storage(format!("PSS: failed to read RingIndex: {}", e)))?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|e| {
                DkgError::Storage(format!("PSS: failed to deserialize RingIndex: {}", e))
            })
        })
        .transpose()
        .map(|index| index.unwrap_or_default())
}

/// One-shot startup check: for every ring with a `PendingReshareBundle` and/or
/// (for a `requires_pet` ring) a PET-checking-key pending bundle left over from a
/// restart that happened before its live confirmation wait
/// (`wait_for_reshare_bulletin_finalized`) resolved, read the ring's current bulletin state
/// once and promote or discard each bundle independently. No retry loop — if the bulletin
/// can't be read or parsed right now, both entries are left as-is and reconsidered on the
/// next startup.
///
/// The two bundles are reconciled independently rather than the PET one being gated on the
/// main one's presence: a restart
/// can land between the main bundle's own promotion/clear and the PET bundle's, leaving only
/// the PET entry pending — that case must still be reconciled on a later startup, not skipped
/// because the main lookup already returned `None`.
pub async fn reconcile_pending_reshares<D>(app_state: &Arc<AppState<D>>) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let ring_index = read_ring_index(&app_state.local_storage)?;
    for entry in &ring_index {
        let main_pending =
            match PendingReshareBundle::load(&app_state.local_storage, &entry.ring_pk_str) {
                Ok(pending) => pending,
                Err(error) => {
                    tracing::warn!(
                        ring_pk_str = %entry.ring_pk_str,
                        %error,
                        "PSS: failed to read pending reshare bundle at startup"
                    );
                    None
                }
            };
        let pet_pending =
            match PendingReshareBundle::load_pet(&app_state.local_storage, &entry.bulletin_post_id)
            {
                Ok(pending) => pending,
                Err(error) => {
                    tracing::warn!(
                        ring_id = %entry.bulletin_post_id,
                        %error,
                        "PSS: failed to read pending PET reshare bundle at startup"
                    );
                    None
                }
            };
        if main_pending.is_none() && pet_pending.is_none() {
            continue;
        }

        let ring_post = match app_state
            .bulletin
            .read(entry.bulletin_post_id.clone(), BulletinKind::Ring)
            .await
        {
            Ok(post) => post,
            Err(error) => {
                tracing::warn!(
                    ring_pk_str = %entry.ring_pk_str,
                    %error,
                    "PSS: could not confirm pending reshare bundle at startup; leaving for next startup"
                );
                continue;
            }
        };
        let ring_payload = match RingPayload::try_from(ring_post) {
            Ok(payload) => payload,
            Err(error) => {
                tracing::warn!(
                    ring_pk_str = %entry.ring_pk_str,
                    %error,
                    "PSS: failed to parse bulletin payload for pending reshare bundle at startup; leaving for next startup"
                );
                continue;
            }
        };

        if ring_payload.new_peer_node_keys.is_some() || ring_payload.new_threshold.is_some() {
            // This ring's reshare (this one, or a different one entirely) hasn't
            // finalized on the bulletin yet — we can't yet tell whether it will
            // resolve to what was staged. Leave both pending entries in place and
            // recheck on a future startup once it has, rather than guessing now.
            tracing::debug!(
                ring_pk_str = %entry.ring_pk_str,
                "PSS: pending reshare bundle's ring has not finalized on the bulletin yet; leaving for next startup"
            );
            continue;
        }

        if let Some(pending) = main_pending {
            // Mirrors `wait_for_reshare_bulletin_finalized`'s own `should_promote` check
            // exactly (committee + threshold), not a full-payload hash — see
            // `PendingReshareBundle`'s doc comment for why a hash can't work here.
            let matches_staged_expectation = peer_node_keys_match(
                &ring_payload.peer_node_keys,
                &pending.expected_new_committee,
            ) && ring_payload.threshold
                == pending.expected_new_threshold;
            let mut resolved = false;
            if matches_staged_expectation {
                match pending
                    .bundle
                    .save_by_ring_key(&app_state.local_storage, &entry.ring_pk_str)
                {
                    Ok(()) => {
                        tracing::info!(
                            ring_pk_str = %entry.ring_pk_str,
                            "PSS: promoted pending reshare bundle found on startup"
                        );
                        resolved = true;
                    }
                    Err(error) => {
                        tracing::error!(
                            ring_pk_str = %entry.ring_pk_str,
                            %error,
                            "PSS: failed to promote pending reshare bundle on startup"
                        );
                    }
                }
            } else {
                tracing::warn!(
                    ring_pk_str = %entry.ring_pk_str,
                    "PSS: discarding pending reshare bundle on startup; bulletin does not match staged state"
                );
                resolved = true;
            }
            if resolved {
                if let Err(error) =
                    PendingReshareBundle::clear(&app_state.local_storage, &entry.ring_pk_str).await
                {
                    tracing::warn!(
                        ring_pk_str = %entry.ring_pk_str,
                        %error,
                        "PSS: failed to clear pending reshare bundle after startup reconciliation"
                    );
                }
            }
        }

        if let Some(pending) = pet_pending {
            let matches_staged_expectation = peer_node_keys_match(
                &ring_payload.peer_node_keys,
                &pending.expected_new_committee,
            ) && ring_payload.threshold
                == pending.expected_new_threshold;
            let mut resolved = false;
            if matches_staged_expectation {
                match pending
                    .bundle
                    .save_by_pet_ring_key(&app_state.local_storage, &entry.bulletin_post_id)
                {
                    Ok(()) => {
                        tracing::info!(
                            ring_id = %entry.bulletin_post_id,
                            "PSS: promoted pending PET reshare bundle found on startup"
                        );
                        resolved = true;
                    }
                    Err(error) => {
                        tracing::error!(
                            ring_id = %entry.bulletin_post_id,
                            %error,
                            "PSS: failed to promote pending PET reshare bundle on startup"
                        );
                    }
                }
            } else {
                tracing::warn!(
                    ring_id = %entry.bulletin_post_id,
                    "PSS: discarding pending PET reshare bundle on startup; bulletin does not match staged state"
                );
                resolved = true;
            }
            if resolved {
                if let Err(error) = PendingReshareBundle::clear_pet(
                    &app_state.local_storage,
                    &entry.bulletin_post_id,
                )
                .await
                {
                    tracing::warn!(
                        ring_id = %entry.bulletin_post_id,
                        %error,
                        "PSS: failed to clear pending PET reshare bundle after startup reconciliation"
                    );
                }
            }
        }
    }
    Ok(())
}

/// Initiate a Refresh ceremony (same secret, new shares, same committee).
async fn trigger_refresh<D>(
    app_state: &Arc<AppState<D>>,
    entry: &RingIndexEntry,
    ring_payload: &RingPayload,
    protocol_routes: &'static network::ProtocolRoutes,
    scheduler_delay_secs: u64,
) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let outcome = start_refresh(
        app_state.clone(),
        protocol_routes,
        entry.bulletin_post_id.clone(),
        entry.ring_pk_str.clone(),
    )
    .await?;
    let (ceremony_id, attempt_id) = match outcome {
        RefreshStartOutcome::Started(ceremony_id, attempt_id) => (ceremony_id, attempt_id),
        RefreshStartOutcome::AlreadyActive(ceremony_id, attempt_id) => {
            tracing::debug!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %entry.bulletin_post_id,
                "PSS: canonical refresh attempt remains active"
            );
            return Ok(());
        }
        RefreshStartOutcome::NotDue => {
            tracing::debug!(
                ring_id = %entry.bulletin_post_id,
                "PSS: refresh became not due while scheduler state was being resolved"
            );
            return Ok(());
        }
        RefreshStartOutcome::Forwarded(ceremony_id, attempt_id) => {
            tracing::info!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %entry.bulletin_post_id,
                "PSS: refresh start accepted by the canonical leader"
            );
            return Ok(());
        }
    };
    crate::metrics::record_pss_scheduler_delay(scheduler_delay_secs as f64);
    tracing::info!(
        session_id = ceremony_id.0,
        attempt_id = %hex::encode(attempt_id.0),
        ring_id = %entry.bulletin_post_id,
        threshold = ring_payload.threshold,
        "PSS: refresh session initiated locally"
    );
    Ok(())
}

/// Independent, parallel due-check for the ring's PET checking key — entirely
/// decoupled from the main key's own refresh clock just above (separate
/// schedule, separate `last_pss`, no coupling either direction; see
/// `SessionKind::RefreshPet`'s doc comment for why). A no-op for a ring that
/// doesn't require PET, or whose PET key hasn't finalized yet.
async fn check_and_trigger_refresh_pet<D>(
    app_state: &Arc<AppState<D>>,
    entry: &RingIndexEntry,
    ring_payload: &RingPayload,
    protocol_routes: &'static network::ProtocolRoutes,
) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    if !ring_payload.requires_pet || ring_payload.pet_pk.is_none() {
        return Ok(());
    }
    let post_id = &entry.bulletin_post_id;
    let pss_interval_secs = ring_payload.pss_interval;
    let now_secs = current_unix_time().map_err(DkgError::SystemTime)?;
    let last_refresh_secs =
        RingShareBundle::load_by_pet_ring_key(&app_state.local_storage, post_id)
            .map(|b| b.last_pss)
            .unwrap_or(0);
    let elapsed = now_secs.saturating_sub(last_refresh_secs);
    if elapsed + PSS_GRACE_PERIOD_SECS < pss_interval_secs {
        tracing::debug!(
            post_id = %post_id,
            elapsed_secs = elapsed,
            pss_interval_secs = pss_interval_secs,
            "PSS: PET refresh not yet due"
        );
        return Ok(());
    }

    trigger_refresh_pet(
        app_state,
        entry,
        ring_payload,
        protocol_routes,
        elapsed.saturating_sub(pss_interval_secs.saturating_sub(PSS_GRACE_PERIOD_SECS)),
    )
    .await
}

/// Same as [`trigger_refresh`], for the ring's independent PET checking key.
async fn trigger_refresh_pet<D>(
    app_state: &Arc<AppState<D>>,
    entry: &RingIndexEntry,
    ring_payload: &RingPayload,
    protocol_routes: &'static network::ProtocolRoutes,
    scheduler_delay_secs: u64,
) -> Result<(), DkgError>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = GroupAffine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let outcome = start_refresh_pet(
        app_state.clone(),
        protocol_routes,
        entry.bulletin_post_id.clone(),
    )
    .await?;
    let (ceremony_id, attempt_id) = match outcome {
        RefreshStartOutcome::Started(ceremony_id, attempt_id) => (ceremony_id, attempt_id),
        RefreshStartOutcome::AlreadyActive(ceremony_id, attempt_id) => {
            tracing::debug!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %entry.bulletin_post_id,
                "PSS: canonical PET refresh attempt remains active"
            );
            return Ok(());
        }
        RefreshStartOutcome::NotDue => {
            tracing::debug!(
                ring_id = %entry.bulletin_post_id,
                "PSS: PET refresh became not due while scheduler state was being resolved"
            );
            return Ok(());
        }
        RefreshStartOutcome::Forwarded(ceremony_id, attempt_id) => {
            tracing::info!(
                session_id = ceremony_id.0,
                attempt_id = %hex::encode(attempt_id.0),
                ring_id = %entry.bulletin_post_id,
                "PSS: PET refresh start accepted by the canonical leader"
            );
            return Ok(());
        }
    };
    crate::metrics::record_pss_scheduler_delay(scheduler_delay_secs as f64);
    tracing::info!(
        session_id = ceremony_id.0,
        attempt_id = %hex::encode(attempt_id.0),
        ring_id = %entry.bulletin_post_id,
        threshold = ring_payload.threshold,
        "PSS: PET refresh session initiated locally"
    );
    Ok(())
}

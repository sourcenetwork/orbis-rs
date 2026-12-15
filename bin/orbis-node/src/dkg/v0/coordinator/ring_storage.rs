use crate::app_state::AppState;
use crate::constants::{
    FINALIZATION_COMPLETION_TIMEOUT, FINALIZATION_PERSISTENCE_RETRY_CAP,
    FINALIZATION_PERSISTENCE_RETRY_INITIAL, FINALIZATION_PERSISTENCE_RETRY_LIMIT,
    FINALIZATION_STATUS_POLL_INTERVAL, MAX_LOCAL_RINGS_PER_NODE,
};
use crate::dkg::v0::error::{DkgError, Result};
use crate::dkg::v0::messages::SessionKind;
use crate::dkg::v0::session_state::DkgPhase;
use crate::dkg::v0::transport::AttemptKey;
use crate::helpers::auth::current_unix_time;
use crate::ring_state::{RingIndexEntry, RingShareBundle};
use bulletin::r#trait::{
    Bulletin, BulletinKind, BulletinWriteKind, RingFinalizationPayload, RingPayload,
};
use crypto::r#trait::{CryptoDeserialize, Dkg, PubPoly as PubPolyTrait};
use crypto::CryptoSerialize;
use local_storage::r#trait::{LocalStorage, LocalStorageKeys};
use std::sync::Arc;
use tokio::time::{sleep, timeout_at, Instant};

use super::{attempt_state_error, types::CoordinatorDkg, DkgCoordinator};

pub async fn cleanup_departing_dealer<D>(
    coord: &DkgCoordinator<D>,
    attempt: AttemptKey,
    ring_key: Option<String>,
) -> Result<()>
where
    D: CoordinatorDkg,
{
    let session_id = attempt.session_id();
    let bulletin_post_id = coord
        .app_state
        .dkg_session_state
        .with_attempt_state(attempt, |state| {
            state
                .reshare
                .params
                .as_ref()
                .map(|params| params.bulletin_post_id.clone())
                .or_else(|| match &state.kind {
                    SessionKind::Reshare {
                        bulletin_post_id, ..
                    } => Some(bulletin_post_id.clone()),
                    _ => None,
                })
        })
        .await
        .map_err(|error| attempt_state_error(attempt, error))?;
    coord
        .app_state
        .dkg_session_state
        .update_phase_for_attempt(attempt, DkgPhase::Phase4Complete)
        .await
        .map_err(|error| attempt_state_error(attempt, error))?;
    super::reshare::cleanup::spawn_bulletin_finalized_cleanup(
        coord.app_state.clone(),
        ring_key,
        attempt,
        bulletin_post_id,
        super::reshare::cleanup::ReshareCleanupOutcome::DepartingDealer,
    );
    tracing::info!(
        session_id = session_id,
        "Reshare Dealer: share distribution complete; retaining old material until Vera finalization"
    );

    Ok(())
}

pub(crate) async fn delete_departed_ring_material<D>(
    app_state: &Arc<AppState<D>>,
    session_id: u128,
    ring_key: &str,
) -> Result<()>
where
    D: Dkg + Clone + 'static,
{
    let _guard = app_state.ring_index_lock.lock().await;
    // Remove the index entry before the bundle it points to: if a failure
    // between the two steps leaves one of them done and the other not, an
    // orphaned bundle (harmless — just unreferenced material left on disk)
    // is preferable to an index entry pointing at material that no longer
    // exists.
    remove_ring_index_entry(&app_state.local_storage, ring_key)?;
    crate::ring_state::delete_with_retries(
        &app_state.local_storage,
        LocalStorageKeys::RingKey(ring_key.to_string()),
    )
    .await
    .map_err(|error| {
        DkgError::Storage(format!(
            "Reshare Dealer: failed to delete finalized departed share bundle for ring {ring_key}: {error}"
        ))
    })?;
    tracing::info!(
        session_id,
        ring_key,
        "Reshare Dealer: removed stale material after finalized committee exclusion"
    );
    Ok(())
}

pub async fn add_ring_index_entry<D>(
    app_state: &Arc<AppState<D>>,
    storage_key: &str,
    bulletin_post_id: String,
) -> Result<()>
where
    D: CoordinatorDkg,
{
    let _guard = app_state.ring_index_lock.lock().await;

    let mut ring_index = read_ring_index(&app_state.local_storage, "RingIndex")?;
    let now_secs = current_unix_time().map_err(DkgError::SystemTime)?;

    // Upsert: update bulletin_post_id on an existing entry (e.g. DealerReceiver after reshare),
    // or push a new one for first-time entries.
    if let Some(entry) = ring_index.iter_mut().find(|e| e.ring_pk_str == storage_key) {
        entry.bulletin_post_id = bulletin_post_id;
    } else {
        ensure_local_ring_capacity(&ring_index, storage_key)?;
        // This push is where the node's managed-ring count increases:
        // `RingIndex.len()` is the durable count PSS scans and the cap bounds.
        ring_index.push(RingIndexEntry {
            ring_pk_str: storage_key.to_string(),
            bulletin_post_id,
            indexed_at_secs: now_secs,
        });
    }

    let index_bytes = serde_json::to_vec(&ring_index)
        .map_err(|e| DkgError::Serialization(format!("Failed to serialize RingIndex: {}", e)))?;
    app_state
        .local_storage
        .set(LocalStorageKeys::RingIndex, index_bytes)
        .map_err(|e| DkgError::Storage(format!("Failed to store RingIndex: {}", e)))?;

    Ok(())
}

pub async fn preflight_new_ring_capacity<D>(
    app_state: &Arc<AppState<D>>,
    storage_key: &str,
) -> Result<()>
where
    D: CoordinatorDkg,
{
    let _guard = app_state.ring_index_lock.lock().await;
    let ring_index = read_ring_index(&app_state.local_storage, "RingIndex")?;
    ensure_local_ring_capacity(&ring_index, storage_key)
}

/// Confirm the completed fresh ring against the pre-created ring on the bulletin.
///
/// Only ever called for an ordinary (non-`requires_pet`) ring. A `requires_pet`
/// ring's main key is held locally instead — see `post_fresh_pet_ring_finalization`,
/// which submits both keys together once the PET ceremony also completes.
pub async fn post_fresh_ring_finalization<D>(
    coord: &DkgCoordinator<D>,
    ring_id: &str,
    ring_pk_bytes: &[u8],
) -> Result<()>
where
    D: Dkg + Clone + 'static,
{
    let ring_pk = hex::encode(ring_pk_bytes);

    let payload = RingFinalizationPayload {
        ring_id: ring_id.to_string(),
        ring_pk: ring_pk.clone(),
        pet_pk: None,
    };
    let payload_bytes: Vec<u8> = payload.try_into().map_err(|e| {
        DkgError::Serialization(format!(
            "Failed to serialize fresh ring finalization payload: {}",
            e
        ))
    })?;

    let persistence_retries = post_and_verify_fresh_ring_finalization(
        coord.app_state.bulletin.as_ref(),
        &coord.app_state.node_key,
        ring_id,
        &ring_pk,
        None,
        payload_bytes,
    )
    .await?;

    tracing::info!(
        ring_pk = %ring_pk,
        ring_id = %ring_id,
        persistence_retries = persistence_retries,
        "DKG Coordinator: Successfully confirmed fresh DKG on bulletin"
    );

    Ok(())
}

/// Confirm a `requires_pet` ring's completed PET checking-key ceremony,
/// submitting it *together* with the ring's main key in one combined
/// `MsgFinalizeRing` — never two separate finalize rounds. `main_ring_pk_hex`
/// is this node's own local record of its main-key ceremony's result
/// (re-derived by the caller from `local_ring_pk_by_ring_id`'s stored bundle,
/// never taken from the wire — every peer must use its own
/// independently-computed value here, not one relayed by whichever peer led
/// the PET ceremony's `SessionInit`).
pub async fn post_fresh_pet_ring_finalization<D>(
    coord: &DkgCoordinator<D>,
    ring_id: &str,
    main_ring_pk_hex: &str,
    pet_pk_bytes: &[u8],
) -> Result<()>
where
    D: Dkg + Clone + 'static,
{
    let pet_pk = hex::encode(pet_pk_bytes);

    let payload = RingFinalizationPayload {
        ring_id: ring_id.to_string(),
        ring_pk: main_ring_pk_hex.to_string(),
        pet_pk: Some(pet_pk.clone()),
    };
    let payload_bytes: Vec<u8> = payload.try_into().map_err(|e| {
        DkgError::Serialization(format!(
            "Failed to serialize fresh PET ring finalization payload: {}",
            e
        ))
    })?;

    let persistence_retries = post_and_verify_fresh_ring_finalization(
        coord.app_state.bulletin.as_ref(),
        &coord.app_state.node_key,
        ring_id,
        main_ring_pk_hex,
        Some(&pet_pk),
        payload_bytes,
    )
    .await?;

    tracing::info!(
        ring_pk = %main_ring_pk_hex,
        pet_pk = %pet_pk,
        ring_id = %ring_id,
        persistence_retries = persistence_retries,
        "DKG Coordinator: Successfully confirmed fresh PET DKG on bulletin"
    );

    Ok(())
}

/// Look up this node's own local record of a ring's main key by `ring_id`,
/// via its `RingIndex` (populated by `add_ring_index_entry` when the main
/// key's own `Fresh` ceremony completed). Returns `None` if this node has no
/// such record — e.g. its own main-key ceremony hasn't completed here yet,
/// which [`finalize_pet_ring_if_main_already_done`] (called from the PET
/// ceremony's own Phase 4 completion) treats as "nothing to do yet", not an
/// error: `Fresh` and `FreshPet` run independently and in parallel, so which
/// of the two finishes first on a given node is not determined.
pub fn local_ring_pk_by_ring_id(
    storage: &impl LocalStorage,
    ring_id: &str,
) -> Result<Option<String>> {
    let ring_index = read_ring_index(storage, "RingIndex")?;
    Ok(ring_index
        .into_iter()
        .find(|entry| entry.bulletin_post_id == ring_id)
        .map(|entry| entry.ring_pk_str))
}

/// Called from the main key's own `Fresh` completion, once it knows its own
/// `main_ring_pk_bytes`: if this node's independent `FreshPet` ceremony for
/// the same ring has *already* finished locally — its bundle is already on
/// disk under the PET namespace, written unconditionally by `FreshPet`'s own
/// completion before this could ever run — both halves are now present on
/// this node, so submit the combined finalize immediately. If not, there is
/// nothing more to do here: `Fresh` and `FreshPet` run independently and in
/// parallel (see `dkg/v0/service.rs`'s `start_dkg`), so whichever of the two
/// finishes *second* on this node is the one that finds both halves present
/// and acts — see [`finalize_pet_ring_if_main_already_done`] for the
/// symmetric check on the PET side.
///
/// Deliberately no lock between this and the PET-side check: each side
/// durably persists its own marker (this function's caller already wrote
/// the `RingIndexEntry` [`local_ring_pk_by_ring_id`] reads; `FreshPet`'s
/// caller already wrote the bundle [`RingShareBundle::try_load_by_pet_ring_key`]
/// reads) *before* running its own check — plain program order, not
/// synchronization. `redb` commits a write transaction before `set_encrypted`
/// returns, and a committed write is immediately visible to any later read
/// transaction, so there is no staleness window to race against. A missed
/// signal would need this check to run before `FreshPet`'s own persist *and*
/// `FreshPet`'s check to run before this side's own persist — chaining both
/// sides' own persist-before-check order would then require this call to
/// precede itself in real time, which is impossible. Whichever side's check
/// runs last is therefore guaranteed to observe the other's write; if both
/// happen to run after both persists, both post — already idempotent (see
/// `post_fresh_pet_ring_finalization`'s retry loop), just redundant.
pub async fn finalize_pet_ring_if_pet_already_done<D>(
    coord: &DkgCoordinator<D>,
    ring_id: &str,
    main_ring_pk_bytes: &[u8],
) -> Result<()>
where
    D: CoordinatorDkg,
{
    let Some(pet_bundle) =
        RingShareBundle::try_load_by_pet_ring_key(&coord.app_state.local_storage, ring_id)
            .map_err(DkgError::Storage)?
    else {
        return Ok(());
    };
    let pet_pk_bytes = pub_poly_constant_term_bytes::<D>(&pet_bundle.public_polynomial)?;
    post_fresh_pet_ring_finalization(
        coord,
        ring_id,
        &hex::encode(main_ring_pk_bytes),
        &pet_pk_bytes,
    )
    .await
}

/// Called from the PET checking key's own `FreshPet` completion, once it
/// knows its own `pet_pk_bytes` — the symmetric check to
/// [`finalize_pet_ring_if_pet_already_done`], from the other side. If this
/// node's own main-key `Fresh` ceremony has already finished locally (found
/// via [`local_ring_pk_by_ring_id`]), submit the combined finalize now,
/// using *this node's own* independently-computed main key, re-derived from
/// its stored bundle — never one relayed over the wire by whichever peer led
/// either ceremony's `SessionInit`. If not, there's nothing more to do:
/// whichever ceremony finishes second on this node is the one that acts. See
/// [`finalize_pet_ring_if_pet_already_done`]'s doc comment for why this
/// needs no lock against the other side's check.
pub async fn finalize_pet_ring_if_main_already_done<D>(
    coord: &DkgCoordinator<D>,
    ring_id: &str,
    pet_pk_bytes: &[u8],
) -> Result<()>
where
    D: CoordinatorDkg,
{
    let Some(main_ring_pk_str) = local_ring_pk_by_ring_id(&coord.app_state.local_storage, ring_id)?
    else {
        return Ok(());
    };
    let main_bundle =
        RingShareBundle::load_by_ring_key(&coord.app_state.local_storage, &main_ring_pk_str)
            .map_err(DkgError::Bulletin)?;
    let main_ring_pk_bytes = pub_poly_constant_term_bytes::<D>(&main_bundle.public_polynomial)?;
    post_fresh_pet_ring_finalization(
        coord,
        ring_id,
        &hex::encode(&main_ring_pk_bytes),
        pet_pk_bytes,
    )
    .await
}

/// Decode a stored hex-encoded public polynomial and evaluate it at index 0
/// — the ring's public key — re-serialized to bytes. Shared by both
/// directions of the `requires_pet` combined-finalize check above.
fn pub_poly_constant_term_bytes<D: CoordinatorDkg>(public_polynomial_hex: &str) -> Result<Vec<u8>> {
    let poly_bytes = hex::decode(public_polynomial_hex).map_err(|e| {
        DkgError::Deserialization(format!("failed to decode stored public polynomial: {}", e))
    })?;
    let pub_poly = <D::PubPoly>::from_bytes(&poly_bytes).map_err(|e| {
        DkgError::Deserialization(format!(
            "failed to deserialize stored public polynomial: {}",
            e
        ))
    })?;
    CryptoSerialize::to_bytes(&pub_poly.eval(0))
        .map_err(|e| DkgError::Serialization(format!("failed to serialize public key: {}", e)))
}

async fn post_and_verify_fresh_ring_finalization(
    bulletin: &(dyn Bulletin + Send + Sync),
    node_key: &str,
    ring_id: &str,
    ring_pk: &str,
    pet_pk: Option<&str>,
    payload_bytes: Vec<u8>,
) -> Result<usize> {
    let mut post_error = bulletin
        .post(BulletinWriteKind::Finalize, payload_bytes.clone())
        .await
        .err()
        .map(|e| DkgError::Bulletin(format!("Failed to finalize ring: {}", e)));

    let mut persistence_retries = 0usize;
    let mut status_retries = 0usize;
    let mut retry_delay = FINALIZATION_PERSISTENCE_RETRY_INITIAL;
    let deadline = Instant::now() + FINALIZATION_COMPLETION_TIMEOUT;
    let mut persisted_confirmations = 0usize;
    loop {
        if Instant::now() >= deadline {
            return Err(DkgError::Bulletin(format!(
                "Ring {ring_id} did not collect every FinalizeRing confirmation within {} seconds; last observed {persisted_confirmations} confirmations",
                FINALIZATION_COMPLETION_TIMEOUT.as_secs()
            )));
        }

        let mut status = bulletin.ring_finalization_status(ring_id.to_string()).await;
        if let (Ok(current), Some(expected_pet_pk)) = (&status, pet_pk) {
            if current.ring_pk == ring_pk {
                // A main-key confirmation alone cannot acknowledge the independent PET key,
                // including when a failed post was actually a conflicting confirmation.
                let readback = async {
                    let post = bulletin
                        .read(ring_id.to_string(), BulletinKind::Ring)
                        .await?;
                    RingPayload::try_from(post)
                };
                match timeout_at(deadline, readback).await {
                    Ok(Ok(ring)) => {
                        if ring.ring_pk != ring_pk
                            || !ring.requires_pet
                            || ring.pet_pk.as_deref() != Some(expected_pet_pk)
                        {
                            return Err(DkgError::Bulletin(format!(
                                "Ring {ring_id} finalized state does not match the expected main and PET key pair"
                            )));
                        }
                    }
                    Ok(Err(error)) => status = Err(error),
                    Err(_) => {
                        return Err(DkgError::Bulletin(format!(
                            "Timed out verifying finalized PET key for ring {ring_id}"
                        )));
                    }
                }
            }
        }

        match status {
            Ok(status) if status.ring_pk == ring_pk => break,
            Ok(status) if !status.ring_pk.is_empty() => {
                return Err(DkgError::Bulletin(format!(
                    "Ring {ring_id} finalized with conflicting public key {}",
                    status.ring_pk
                )));
            }
            Ok(status) => {
                status_retries = 0;
                let Some(confirmation_node_keys) = status.confirmation_node_keys else {
                    if let Some(error) = post_error {
                        return Err(error);
                    }
                    if pet_pk.is_some() {
                        sleep(FINALIZATION_STATUS_POLL_INTERVAL).await;
                        continue;
                    }
                    break;
                };
                persisted_confirmations = confirmation_node_keys.len();

                if confirmation_node_keys
                    .iter()
                    .any(|confirmed_node_key| confirmed_node_key == node_key)
                {
                    // Seeing our own confirmation is not enough. A later concurrent
                    // FinalizeRing transaction can expose an older confirmation set,
                    // so every participant keeps observing the pending ring until the
                    // chain publishes the final public key. If our confirmation
                    // disappears, the next pass reposts the exact same payload.
                    post_error = None;
                    retry_delay = FINALIZATION_PERSISTENCE_RETRY_INITIAL;
                    sleep(FINALIZATION_STATUS_POLL_INTERVAL).await;
                    continue;
                }
                if persistence_retries >= FINALIZATION_PERSISTENCE_RETRY_LIMIT {
                    if let Some(error) = post_error {
                        return Err(error);
                    }
                    return Err(DkgError::Bulletin(format!(
                        "Vera did not persist this node's FinalizeRing confirmation for ring {ring_id} after {persistence_retries} retries"
                    )));
                }

                persistence_retries += 1;
                tracing::warn!(
                    ring_id = %ring_id,
                    node_key = %node_key,
                    retry = persistence_retries,
                    persisted_confirmations = confirmation_node_keys.len(),
                    "FinalizeRing transaction succeeded but this node's confirmation is absent on-chain; retrying identical confirmation"
                );
                sleep(retry_delay).await;
                retry_delay = retry_delay
                    .saturating_mul(2)
                    .min(FINALIZATION_PERSISTENCE_RETRY_CAP);
                post_error = bulletin
                    .post(BulletinWriteKind::Finalize, payload_bytes.clone())
                    .await
                    .err()
                    .map(|e| DkgError::Bulletin(format!("Failed to finalize ring: {}", e)));
            }
            Err(error) => {
                if status_retries >= FINALIZATION_PERSISTENCE_RETRY_LIMIT {
                    if let Some(post_error) = post_error {
                        return Err(post_error);
                    }
                    return Err(DkgError::Bulletin(format!(
                        "Failed to verify FinalizeRing persistence for ring {ring_id}: {error}"
                    )));
                }
                status_retries += 1;
                tracing::warn!(
                    ring_id = %ring_id,
                    retry = status_retries,
                    error = %error,
                    "Failed to read FinalizeRing persistence; retrying status query"
                );
                sleep(retry_delay).await;
                retry_delay = retry_delay
                    .saturating_mul(2)
                    .min(FINALIZATION_PERSISTENCE_RETRY_CAP);
            }
        }
    }

    Ok(persistence_retries)
}

fn remove_ring_index_entry(storage: &impl LocalStorage, ring_key: &str) -> Result<()> {
    let mut index = read_ring_index(storage, "Reshare Dealer: RingIndex")?;
    if index.is_empty() {
        return Ok(());
    }

    index.retain(|e| e.ring_pk_str != ring_key);
    let bytes = serde_json::to_vec(&index).map_err(|e| {
        DkgError::Serialization(format!(
            "Reshare Dealer: failed to serialize RingIndex: {}",
            e
        ))
    })?;
    storage
        .set(LocalStorageKeys::RingIndex, bytes)
        .map_err(|e| {
            DkgError::Storage(format!(
                "Reshare Dealer: failed to write updated RingIndex: {}",
                e
            ))
        })
}

fn read_ring_index(storage: &impl LocalStorage, context: &str) -> Result<Vec<RingIndexEntry>> {
    // Fail closed on read/parse errors: silently falling back to an empty Vec
    // would overwrite all existing ring mappings if storage hiccups.
    match storage.get(LocalStorageKeys::RingIndex) {
        Ok(None) => Ok(Vec::new()),
        Ok(Some(bytes)) => serde_json::from_slice(&bytes)
            .map_err(|e| DkgError::Storage(format!("Failed to deserialize {}: {}", context, e))),
        Err(e) => Err(DkgError::Storage(format!(
            "Failed to read {}: {}",
            context, e
        ))),
    }
}

fn ensure_local_ring_capacity(ring_index: &[RingIndexEntry], storage_key: &str) -> Result<()> {
    if ring_index.iter().any(|e| e.ring_pk_str == storage_key) {
        return Ok(());
    }

    if ring_index.len() >= MAX_LOCAL_RINGS_PER_NODE {
        return Err(DkgError::MaxLocalRingsReached {
            current: ring_index.len(),
            max: MAX_LOCAL_RINGS_PER_NODE,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::test_helpers::{cleanup_db, create_test_app_state_default, test_db_path};
    use bulletin::error::BulletinError;
    use bulletin::r#trait::{
        BulletinKind, BulletinPost, BulletinReportSubmission, RingFinalizationStatus,
        ZkTicketAuthPayload, ZkTicketAuthRecord,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    #[tokio::test]
    async fn departed_bundle_deletion_waits_for_ring_index_lock() {
        let db_name = "departed_bundle_deletion_lock_order";
        let db_path = test_db_path(db_name);
        let state = Arc::new(create_test_app_state_default(db_name).await);
        let ring_key = "departed-ring";
        state
            .local_storage
            .set(
                LocalStorageKeys::RingKey(ring_key.to_string()),
                vec![1, 2, 3],
            )
            .unwrap();
        state
            .local_storage
            .set(
                LocalStorageKeys::RingIndex,
                serde_json::to_vec(&vec![RingIndexEntry {
                    ring_pk_str: ring_key.to_string(),
                    bulletin_post_id: "ring-post".to_string(),
                    indexed_at_secs: 0,
                }])
                .unwrap(),
            )
            .unwrap();

        let ring_index_guard = state.ring_index_lock.clone().lock_owned().await;
        let delete_state = state.clone();
        let deletion =
            tokio::spawn(
                async move { delete_departed_ring_material(&delete_state, 7, ring_key).await },
            );
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            state
                .local_storage
                .get(LocalStorageKeys::RingKey(ring_key.to_string()))
                .unwrap(),
            Some(vec![1, 2, 3]),
            "bundle deletion must not race ahead of the ring-index lock"
        );

        drop(ring_index_guard);
        deletion.await.unwrap().unwrap();
        assert_eq!(
            state
                .local_storage
                .get(LocalStorageKeys::RingKey(ring_key.to_string()))
                .unwrap(),
            None
        );

        drop(state);
        cleanup_db(&db_path);
    }

    #[derive(Default)]
    struct LostFirstConfirmationBulletin {
        posts: AtomicUsize,
        payloads: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl Bulletin for LostFirstConfirmationBulletin {
        async fn post(
            &self,
            _kind: BulletinWriteKind,
            payload: Vec<u8>,
        ) -> bulletin::error::Result<String> {
            self.payloads.lock().unwrap().push(payload);
            self.posts.fetch_add(1, Ordering::SeqCst);
            Ok("ring".to_string())
        }

        async fn update(
            &self,
            _id: String,
            _signature_scheme: String,
            _signature: Vec<u8>,
        ) -> bulletin::error::Result<()> {
            Ok(())
        }

        async fn read(
            &self,
            id: String,
            _kind: BulletinKind,
        ) -> bulletin::error::Result<BulletinPost> {
            Err(BulletinError::NotFound { id })
        }

        async fn ring_finalization_status(
            &self,
            _id: String,
        ) -> bulletin::error::Result<RingFinalizationStatus> {
            let persisted = self.posts.load(Ordering::SeqCst) >= 2;
            let confirmation_node_keys = if persisted {
                vec!["node-key".to_string()]
            } else {
                Vec::new()
            };
            Ok(RingFinalizationStatus {
                ring_pk: if persisted {
                    "pk".to_string()
                } else {
                    String::new()
                },
                confirmation_node_keys: Some(confirmation_node_keys),
            })
        }

        async fn submit_report(
            &self,
            _submission: BulletinReportSubmission,
        ) -> bulletin::error::Result<()> {
            Ok(())
        }

        async fn accepted_report_session(
            &self,
            _ring_id: &str,
            _report_type: &str,
            _origin_protocol: &str,
            _accused_node_key: &str,
            _session_id: &str,
        ) -> bulletin::error::Result<bool> {
            Ok(false)
        }

        fn chain_id(&self) -> String {
            "test-chain".to_string()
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
            Ok(Vec::new())
        }

        async fn set_zk_ticket_auth(
            &self,
            _object_id: String,
            _payload: ZkTicketAuthPayload,
            _expected_revision: u64,
        ) -> bulletin::error::Result<u64> {
            unimplemented!("not exercised by this test")
        }

        async fn retire_zk_ticket_auth(
            &self,
            _object_id: String,
            _expected_revision: u64,
        ) -> bulletin::error::Result<()> {
            unimplemented!("not exercised by this test")
        }

        async fn zk_ticket_auth(
            &self,
            _object_id: String,
        ) -> bulletin::error::Result<Option<ZkTicketAuthRecord>> {
            unimplemented!("not exercised by this test")
        }
    }

    #[tokio::test]
    async fn retries_identical_finalization_when_successful_write_is_absent() {
        let bulletin = LostFirstConfirmationBulletin::default();
        let payload = br#"{"ring_id":"ring","ring_pk":"pk"}"#.to_vec();

        let retries = post_and_verify_fresh_ring_finalization(
            &bulletin,
            "node-key",
            "ring",
            "pk",
            None,
            payload.clone(),
        )
        .await
        .unwrap();

        assert_eq!(retries, 1);
        let payloads = bulletin.payloads.lock().unwrap();
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[0], payload);
        assert_eq!(payloads[1], payload);
    }

    #[derive(Default)]
    struct OverwrittenConfirmationBulletin {
        posts: AtomicUsize,
        status_reads: AtomicUsize,
        payloads: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl Bulletin for OverwrittenConfirmationBulletin {
        async fn post(
            &self,
            _kind: BulletinWriteKind,
            payload: Vec<u8>,
        ) -> bulletin::error::Result<String> {
            self.payloads.lock().unwrap().push(payload);
            self.posts.fetch_add(1, Ordering::SeqCst);
            Ok("ring".to_string())
        }

        async fn update(
            &self,
            _id: String,
            _signature_scheme: String,
            _signature: Vec<u8>,
        ) -> bulletin::error::Result<()> {
            Ok(())
        }

        async fn read(
            &self,
            id: String,
            _kind: BulletinKind,
        ) -> bulletin::error::Result<BulletinPost> {
            Err(BulletinError::NotFound { id })
        }

        async fn ring_finalization_status(
            &self,
            _id: String,
        ) -> bulletin::error::Result<RingFinalizationStatus> {
            let read = self.status_reads.fetch_add(1, Ordering::SeqCst);
            let posts = self.posts.load(Ordering::SeqCst);
            Ok(match (read, posts) {
                // The first transaction appears persisted, then is overwritten
                // by a concurrent stale confirmation set.
                (0, _) => RingFinalizationStatus {
                    ring_pk: String::new(),
                    confirmation_node_keys: Some(vec!["node-key".to_string()]),
                },
                (_, 1) => RingFinalizationStatus {
                    ring_pk: String::new(),
                    confirmation_node_keys: Some(Vec::new()),
                },
                _ => RingFinalizationStatus {
                    ring_pk: "pk".to_string(),
                    confirmation_node_keys: Some(vec!["node-key".to_string()]),
                },
            })
        }

        async fn submit_report(
            &self,
            _submission: BulletinReportSubmission,
        ) -> bulletin::error::Result<()> {
            Ok(())
        }

        async fn accepted_report_session(
            &self,
            _ring_id: &str,
            _report_type: &str,
            _origin_protocol: &str,
            _accused_node_key: &str,
            _session_id: &str,
        ) -> bulletin::error::Result<bool> {
            Ok(false)
        }

        fn chain_id(&self) -> String {
            "test-chain".to_string()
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
            Ok(Vec::new())
        }

        async fn set_zk_ticket_auth(
            &self,
            _object_id: String,
            _payload: ZkTicketAuthPayload,
            _expected_revision: u64,
        ) -> bulletin::error::Result<u64> {
            unimplemented!("not exercised by this test")
        }

        async fn retire_zk_ticket_auth(
            &self,
            _object_id: String,
            _expected_revision: u64,
        ) -> bulletin::error::Result<()> {
            unimplemented!("not exercised by this test")
        }

        async fn zk_ticket_auth(
            &self,
            _object_id: String,
        ) -> bulletin::error::Result<Option<ZkTicketAuthRecord>> {
            unimplemented!("not exercised by this test")
        }
    }

    #[tokio::test]
    async fn reposts_identical_finalization_if_a_visible_confirmation_disappears() {
        let bulletin = OverwrittenConfirmationBulletin::default();
        let payload = br#"{"ring_id":"ring","ring_pk":"pk"}"#.to_vec();

        let retries = post_and_verify_fresh_ring_finalization(
            &bulletin,
            "node-key",
            "ring",
            "pk",
            None,
            payload.clone(),
        )
        .await
        .unwrap();

        assert_eq!(retries, 1);
        let payloads = bulletin.payloads.lock().unwrap();
        assert_eq!(payloads.as_slice(), [payload.clone(), payload].as_slice());
    }
}

#[cfg(test)]
#[path = "ring_storage/pet_finalization_tests.rs"]
mod pet_finalization_tests;

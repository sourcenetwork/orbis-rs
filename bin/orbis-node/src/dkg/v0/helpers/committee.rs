//! Committee membership, node indexing, and key-matching utilities.

use crate::dkg::v0::error::{DkgError, Result};
use bulletin::r#trait::RingPayload;
use crypto::r#trait::CryptoDeserialize;
use crypto::GroupAffine as G1Affine;
use std::collections::HashMap;

/// Build the forward and reverse node_id <-> peer_id lookup maps from one mapping.
pub fn bidirectional_node_peer_maps(
    node_id_to_peer_id: HashMap<u32, String>,
) -> (HashMap<u32, String>, HashMap<String, u32>) {
    let mut node_to_peer = HashMap::with_capacity(node_id_to_peer_id.len());
    let mut peer_to_node = HashMap::with_capacity(node_id_to_peer_id.len());
    for (node_id, peer_id) in node_id_to_peer_id {
        node_to_peer.insert(node_id, peer_id.clone());
        peer_to_node.insert(peer_id, node_id);
    }
    (node_to_peer, peer_to_node)
}

pub(crate) fn ring_payload_matches_ring_key(ring_pk_key: &str, ring_pk_payload: &str) -> bool {
    if let Ok(bytes) = hex::decode(ring_pk_payload) {
        if let Ok(ring_pk) = G1Affine::from_bytes(&bytes) {
            return ring_pk.to_string() == ring_pk_key;
        }
    }
    ring_pk_payload == ring_pk_key
}

pub(crate) fn public_key_matches_storage_key(public_key: &G1Affine, storage_key: &str) -> bool {
    public_key.to_string() == storage_key
}

/// Returns `true` if `our_node_key` appears in
/// `committee` (sorted or unsorted — membership check is order-independent).
///
/// Used during reshare `SessionInit` handling to decide whether this node is in the
/// old committee, the new committee, or both.
pub fn in_committee(committee: &[String], our_node_key: &str) -> bool {
    committee.iter().any(|node_key| node_key == our_node_key)
}

/// Returns the 1-based node index of `our_node_key` in `sorted_committee`.
///
/// `sorted_committee` must already be sorted so that all nodes derive the same
/// index for the same node key.  Panics if not found — callers must confirm membership
/// with `in_committee` before calling this.
pub fn node_index_in(sorted_committee: &[String], our_node_key: &str) -> Result<u32> {
    sorted_committee
        .iter()
        .position(|node_key| node_key == our_node_key)
        .map(|i| (i + 1) as u32)
        .ok_or_else(|| {
            DkgError::InvalidInput(format!(
                "node '{}' not found in sorted committee",
                our_node_key
            ))
        })
}

/// Returns the effective new committee from a ring payload.
///
/// Uses `new_peer_node_keys` when present (a reshare has been announced),
/// otherwise falls back to the current `peer_node_keys`.
pub fn effective_new_peer_node_keys(ring_payload: &RingPayload) -> &[String] {
    ring_payload
        .new_peer_node_keys
        .as_deref()
        .unwrap_or(&ring_payload.peer_node_keys)
}

/// Returns `true` if two peer-node-key slices represent the same committee
/// regardless of ordering.
pub fn peer_node_keys_match(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut sa: Vec<&str> = a.iter().map(String::as_str).collect();
    let mut sb: Vec<&str> = b.iter().map(String::as_str).collect();
    sa.sort_unstable();
    sb.sort_unstable();
    sa == sb
}

/// Whether a staged `PendingReshareBundle` (loaded by ring id/key, so the
/// ring itself is already pinned) corresponds to the exact reshare transition
/// in progress — same old committee *and* same new committee/threshold.
///
/// New committee/threshold alone is not enough: a bundle that finished
/// staging but whose main-key side never finalized is deliberately kept on
/// disk, specifically so a later retry of the *same* transition can reuse it
/// (see `reshare/cleanup.rs`'s timeout branch, which only clears on a
/// confirmed mismatch, not a timeout). But if the ring later moves through a
/// different old committee and eventually targets this exact new
/// committee/threshold again, that stale bundle would otherwise match a
/// transition it was never part of — and since each reshare draws an
/// independent random polynomial, that stale bundle's shares are not
/// interchangeable with the live transition's, even though both are valid
/// shares of the same unchanged public key.
pub fn pending_reshare_bundle_matches_round(
    pending: &crate::ring_state::PendingReshareBundle,
    old_peer_node_keys: &[String],
    new_peer_node_keys: &[String],
    new_threshold: u32,
) -> bool {
    peer_node_keys_match(&pending.old_peer_node_keys, old_peer_node_keys)
        && peer_node_keys_match(&pending.expected_new_committee, new_peer_node_keys)
        && pending.expected_new_threshold == new_threshold
}

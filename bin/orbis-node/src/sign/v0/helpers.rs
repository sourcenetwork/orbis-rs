use crate::constants::{MAX_COMMITMENTS, MAX_COMMITMENT_SIZE, MIN_ITEM_SIZE};
use crate::dkg::v0::helpers::{effective_new_peer_node_keys, pending_reshare_bundle_matches_round};
use crate::dkg::v0::session_state::SessionStateManager;
#[cfg(test)]
use crate::dkg::v0::session_state::{ReshareSignatureReadyKey, TransportLifecycle};
#[cfg(test)]
use crate::dkg::v0::transport::{AttemptId, AttemptKey, CeremonyId};
use crate::governance::v0::manifest::load_local_approval;
use crate::helpers::protocol_version::{
    ensure_ring_protocol_route, resolve_ring_protocol_decision,
};
use crate::helpers::response_manager::ResponseStoreOutcome;
use crate::ring_state::{PendingReshareBundle, RingPolyState, RingShareBundle};
use crate::sign::v0::{
    error::{Result, SignError},
    messages::{
        RefreshHealthCheckStatement, RingReshareUpdateStatement, RingStateUpdateStatement,
        SignMessage, REFRESH_HEALTH_CHECK_DOMAIN, RING_RESHARE_UPDATE_DOMAIN,
        RING_STATE_UPDATE_DOMAIN,
    },
    response_state::SignResponseManager,
};
use authz::r#trait::Authz;
use authz::request::{AccessCheckRequest, ValidWindow};
use bulletin::r#trait::{
    Bulletin, BulletinKind, BulletinPost, DocumentPayload, KeyDerivation, RingPayload,
};
use common::blockchain::orbis::{ring_reshare_sign_state_hash, RingReshareSignState};
use crypto::r#trait::{CryptoDeserialize, CryptoSerialize, DistKeyShare, Dkg, ThresholdSigner};
use crypto::{GroupAffine as G1Affine, ScalarField as Fr};
use local_storage::r#trait::LocalStorage;
use network::PeerId;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

/// Deserializes a ring public key from raw bytes.
pub fn decode_ring_pk_bytes(ring_pk_bytes: &[u8]) -> Result<G1Affine> {
    G1Affine::from_bytes(ring_pk_bytes).map_err(|e| {
        SignError::Deserialization(format!("Failed to deserialize ring public key: {}", e))
    })
}

/// Loads this node's distributed key share for the given ring public key from local storage.
///
/// Returns an error if the share is not found or cannot be deserialized.
pub fn load_dist_key_share(
    local_storage: &impl LocalStorage,
    ring_pk: &G1Affine,
) -> Result<DistKeyShare<Fr>> {
    let bundle = RingShareBundle::load(local_storage, ring_pk)
        .map_err(|e| SignError::Storage(format!("Failed to load share bundle: {}", e)))?;
    let pri_share = bundle.pri_share().map_err(|e| {
        SignError::Deserialization(format!("Failed to deserialize final share: {}", e))
    })?;
    Ok(DistKeyShare { pri_share })
}

/// Enforces `SignTicketRestrictions` (plan item 1.1) against the actual
/// message being signed. The default restrictions (every field unset)
/// place no constraint at all -- Sign's general "sign arbitrary bytes"
/// semantics apply untouched, exactly as for every non-ticket-authenticated
/// call; no parsing happens and `message` may be anything.
///
/// The moment *any* field is set, `message` is required to parse as a
/// compact JWS *signing input* -- `base64url(header).base64url(payload)`,
/// deliberately two segments, not three: there is no signature segment
/// yet, because producing one is exactly what this request is asking
/// Sign to do (see `bin/example-integrations/defra-orbis-jwt`'s own
/// `sign` handler for the real construction this mirrors) -- whose JSON
/// payload carries whatever claims the set fields need. Any parse
/// failure, wrong segment count, or missing/malformed claim a set
/// restriction needs is a rejection, not a skipped check: the
/// alternative (silently letting an unparseable message through once
/// restrictions are set) would let a ticket holder bypass every
/// restriction Alice chose just by asking to sign non-JWT bytes instead,
/// making the restriction mean nothing the moment it's inconvenient.
pub(crate) fn enforce_sign_ticket_restrictions(
    restrictions: &orbis_zk_ticket_core::SignTicketRestrictions,
    message: &[u8],
) -> std::result::Result<(), String> {
    if *restrictions == orbis_zk_ticket_core::SignTicketRestrictions::default() {
        return Ok(());
    }

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let message_str = std::str::from_utf8(message)
        .map_err(|_| "restricted ticket requires a UTF-8 JWS signing input".to_string())?;
    let mut parts = message_str.split('.');
    let (header, payload, extra) = (parts.next(), parts.next(), parts.next());
    let payload_b64 = match (header, payload, extra) {
        (Some(_), Some(payload), None) => payload,
        _ => {
            return Err(
                "restricted ticket requires a compact JWS signing input (header.payload)"
                    .to_string(),
            )
        }
    };
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| format!("restricted ticket: invalid JWS payload base64url: {e}"))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("restricted ticket: invalid JWS payload JSON: {e}"))?;
    let claims = claims
        .as_object()
        .ok_or_else(|| "restricted ticket: JWS payload is not a JSON object".to_string())?;

    if let Some(allowed_audience) = &restrictions.allowed_audience {
        let matches = match claims.get("aud") {
            Some(serde_json::Value::String(aud)) => aud == allowed_audience,
            Some(serde_json::Value::Array(auds)) => auds
                .iter()
                .any(|a| a.as_str() == Some(allowed_audience.as_str())),
            _ => false,
        };
        if !matches {
            return Err(
                "restricted ticket: message's `aud` does not match the allowed audience"
                    .to_string(),
            );
        }
    }

    for constraint in &restrictions.allowed_claims {
        let matches = claims
            .get(&constraint.claim)
            .and_then(|v| v.as_str())
            .map(|v| v == constraint.value)
            .unwrap_or(false);
        if !matches {
            return Err(format!(
                "restricted ticket: message's `{}` claim does not match the allowed value",
                constraint.claim
            ));
        }
    }

    if restrictions.max_jwt_lifetime_secs.is_some() || restrictions.absolute_jwt_deadline.is_some()
    {
        let exp = claims.get("exp").and_then(|v| v.as_u64()).ok_or_else(|| {
            "restricted ticket: message is missing a numeric `exp` claim".to_string()
        })?;

        if let Some(max_lifetime) = restrictions.max_jwt_lifetime_secs {
            let iat = claims.get("iat").and_then(|v| v.as_u64()).ok_or_else(|| {
                "restricted ticket: message is missing a numeric `iat` claim".to_string()
            })?;
            let lifetime = exp.checked_sub(iat).ok_or_else(|| {
                "restricted ticket: message's `exp` is before its `iat`".to_string()
            })?;
            if lifetime > max_lifetime {
                return Err(format!(
                    "restricted ticket: message's JWT lifetime ({lifetime}s) exceeds the \
                     allowed maximum ({max_lifetime}s)"
                ));
            }
        }

        if let Some(deadline) = restrictions.absolute_jwt_deadline {
            if exp > deadline {
                return Err(format!(
                    "restricted ticket: message's `exp` ({exp}) is past the ticket's absolute \
                     deadline ({deadline})"
                ));
            }
        }
    }

    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn ring_reshare_sign_state_from_payload(payload: &RingPayload) -> RingReshareSignState {
    RingReshareSignState {
        ring_pk: payload.ring_pk.clone(),
        peer_node_keys: payload.peer_node_keys.clone(),
        threshold: payload.threshold,
        new_peer_node_keys: payload.new_peer_node_keys.clone().unwrap_or_default(),
        new_threshold: payload.new_threshold,
        block_number_nonce: payload.block_number_nonce,
        policy_id: payload.policy_id.clone().unwrap_or_default(),
        trusted_auth_relay_dids: payload.trusted_auth_relay_dids.clone().unwrap_or_default(),
        allow_trusted_auth_relays: payload.trusted_auth_relay_dids.is_some(),
    }
}

pub(crate) fn ring_payload_reshare_sign_state_sha256_hex(payload: &RingPayload) -> String {
    hex::encode(ring_reshare_sign_state_hash(
        &ring_reshare_sign_state_from_payload(payload),
    ))
}

pub(crate) fn finalized_ring_payload_reshare_sign_state_sha256_hex(
    current_payload: &RingPayload,
) -> String {
    let mut finalized = current_payload.clone();
    finalized.peer_node_keys = finalized
        .new_peer_node_keys
        .take()
        .unwrap_or_else(|| finalized.peer_node_keys.clone());
    finalized.threshold = finalized
        .new_threshold
        .take()
        .unwrap_or(finalized.threshold);
    ring_payload_reshare_sign_state_sha256_hex(&finalized)
}

fn decode_sha256_hex(label: &str, value: &str) -> Result<Vec<u8>> {
    let bytes = hex::decode(value)
        .map_err(|e| SignError::Deserialization(format!("Failed to decode {label} hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(SignError::InvalidInput(format!(
            "{label} must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn storage_key_from_ring_pk_hex(ring_pk_hex: &str) -> Result<String> {
    let bytes = hex::decode(ring_pk_hex)
        .map_err(|e| SignError::Deserialization(format!("Failed to decode ring_pk hex: {}", e)))?;
    let ring_pk = decode_ring_pk_bytes(&bytes)?;
    Ok(ring_pk.to_string())
}

fn payload_ring_pk_matches(
    payload_ring_pk: &str,
    statement_ring_pk_hex: &str,
    storage_key: &str,
) -> bool {
    if payload_ring_pk == statement_ring_pk_hex || payload_ring_pk == storage_key {
        return true;
    }

    hex::decode(payload_ring_pk)
        .ok()
        .and_then(|bytes| G1Affine::from_bytes(&bytes).ok())
        .map(|ring_pk| ring_pk.to_string() == storage_key)
        .unwrap_or(false)
}

/// Serialize the canonical ring reshare update statement.
pub fn ring_reshare_update_message(
    bulletin: &(dyn Bulletin + Send + Sync),
    statement: &RingReshareUpdateStatement,
) -> Result<Vec<u8>> {
    let current_ring_sha256 =
        decode_sha256_hex("current_ring_sha256", &statement.current_ring_sha256)?;
    let finalized_ring_sha256 =
        decode_sha256_hex("finalized_ring_sha256", &statement.finalized_ring_sha256)?;

    bulletin
        .ring_reshare_finalize_sign_bytes(
            &statement.chain_id,
            &statement.ring_id,
            &statement.ring_pk,
            current_ring_sha256,
            finalized_ring_sha256,
            statement.block_number_nonce,
        )
        .map_err(|e| {
            SignError::Serialization(format!(
                "Failed to serialize ring reshare finalize sign document: {e}"
            ))
        })
}

/// Context key used to bind FROST nonces to one exact reshare update statement.
pub fn ring_reshare_update_context_key(
    bulletin: &(dyn Bulletin + Send + Sync),
    statement: &RingReshareUpdateStatement,
) -> Result<String> {
    let bytes = ring_reshare_update_message(bulletin, statement)?;
    Ok(format!("ring-reshare-update:{}", sha256_hex(&bytes)))
}

/// Serialize the canonical ring state (governance) update statement.
pub fn ring_state_update_message(
    bulletin: &(dyn Bulletin + Send + Sync),
    statement: &RingStateUpdateStatement,
) -> Result<Vec<u8>> {
    bulletin
        .ring_governance_update_sign_bytes(
            &statement.chain_id,
            &statement.ring_id,
            &statement.ring_pk,
            &statement.update,
            statement.block_number_nonce,
            statement.expires_at,
        )
        .map_err(|e| {
            SignError::Serialization(format!(
                "Failed to serialize ring governance update sign document: {e}"
            ))
        })
}

/// Context key used to bind FROST nonces to one exact ring state update statement.
pub fn ring_state_update_context_key(
    bulletin: &(dyn Bulletin + Send + Sync),
    statement: &RingStateUpdateStatement,
) -> Result<String> {
    let bytes = ring_state_update_message(bulletin, statement)?;
    Ok(format!("ring-state-update:{}", sha256_hex(&bytes)))
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn write_len_prefixed_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

/// SHA-256 over a canonical sorted peer-node-key list.
pub fn refresh_health_check_peer_node_keys_sha256(peer_node_keys: &[String]) -> String {
    let mut sorted = peer_node_keys.to_vec();
    sorted.sort();

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    for peer_node_key in &sorted {
        write_len_prefixed_str(&mut bytes, peer_node_key);
    }

    sha256_hex(&bytes)
}

/// Serialize the canonical post-refresh health-check statement.
///
/// This is intentionally not Vera-compatible signing material. It is an
/// internal diagnostic domain so the recovered signature cannot be replayed as a
/// reshare-finalization signature or any user-facing signing result.
pub fn refresh_health_check_message(statement: &RefreshHealthCheckStatement) -> Result<Vec<u8>> {
    let public_polynomial_sha256 = decode_sha256_hex(
        "public_polynomial_sha256",
        &statement.public_polynomial_sha256,
    )?;
    let peer_node_keys_sha256 =
        decode_sha256_hex("peer_node_keys_sha256", &statement.peer_node_keys_sha256)?;

    let mut bytes = Vec::new();
    write_len_prefixed_str(&mut bytes, &statement.domain);
    bytes.extend_from_slice(&statement.session_id.to_le_bytes());
    write_len_prefixed_str(&mut bytes, &statement.ring_pk);
    write_len_prefixed_bytes(&mut bytes, &public_polynomial_sha256);
    write_len_prefixed_bytes(&mut bytes, &peer_node_keys_sha256);
    bytes.extend_from_slice(&statement.threshold.to_le_bytes());
    bytes.extend_from_slice(&statement.total_participants.to_le_bytes());
    Ok(bytes)
}

/// Context key used to bind FROST nonces to one exact refresh health-check statement.
pub fn refresh_health_check_context_key(statement: &RefreshHealthCheckStatement) -> Result<String> {
    let bytes = refresh_health_check_message(statement)?;
    Ok(format!("refresh-health-check:{}", sha256_hex(&bytes)))
}

/// Validate a ring reshare update statement before signing it.
///
/// This keeps the relay node untrusted: responders only sign when the statement
/// binds the bulletin's current payload to the exact final `RingPayload` implied
/// by the announced reshare.
///
/// Returns `(ring_pk_hex, staged_bundle)`. `staged_bundle` is `Some` when this
/// node's readiness marker still holds its staged (not-yet-persisted) share —
/// callers must sign with it rather than reading disk, since disk still holds
/// the pre-reshare share until chain confirmation promotes it. `None` means the
/// marker has already been promoted (or was created via the bundle-less
/// test-only `mark_reshare_signature_ready`), so disk is safe to read.
pub async fn validate_ring_reshare_update_statement(
    bulletin: &(dyn Bulletin + Send + Sync),
    dkg_session_state: &SessionStateManager<impl Dkg + 'static>,
    local_storage: &impl LocalStorage,
    statement: &RingReshareUpdateStatement,
    expected_message: Option<&[u8]>,
    enforce_protocol: bool,
) -> Result<(String, Option<RingShareBundle>)> {
    if statement.domain != RING_RESHARE_UPDATE_DOMAIN {
        return Err(SignError::Unauthorized(format!(
            "Invalid ring reshare update domain '{}'",
            statement.domain
        )));
    }
    if statement.chain_id != bulletin.chain_id() {
        return Err(SignError::Unauthorized(format!(
            "Ring reshare update chain_id '{}' does not match bulletin chain_id '{}'",
            statement.chain_id,
            bulletin.chain_id()
        )));
    }
    let canonical_message = ring_reshare_update_message(bulletin, statement)?;
    if let Some(expected) = expected_message {
        if expected != canonical_message.as_slice() {
            return Err(SignError::Unauthorized(
                "Ring reshare update message does not match context statement".to_string(),
            ));
        }
    }

    if statement.ring_id.is_empty() {
        return Err(SignError::InvalidInput(
            "Ring reshare update ring_id cannot be empty".to_string(),
        ));
    }
    let statement_storage_key = storage_key_from_ring_pk_hex(&statement.ring_pk)?;

    let current_post = bulletin
        .read(statement.ring_id.clone(), BulletinKind::Ring)
        .await
        .map_err(|e| {
            SignError::VerificationFailed(format!(
                "Failed to read ring bulletin post '{}': {}",
                statement.ring_id, e
            ))
        })?;

    let current_payload: RingPayload =
        serde_json::from_slice(&current_post.payload).map_err(|e| {
            SignError::Deserialization(format!("Failed to parse current ring payload: {}", e))
        })?;
    if enforce_protocol {
        resolve_ring_protocol_decision(&statement.ring_id, &current_payload)
            .map_err(SignError::ProtocolError)?;
    }
    let current_ring_hash = ring_payload_reshare_sign_state_sha256_hex(&current_payload);
    if current_ring_hash != statement.current_ring_sha256 {
        return Err(SignError::VerificationFailed(format!(
            "Ring reshare update current ring hash mismatch: expected {}, got {}",
            statement.current_ring_sha256, current_ring_hash
        )));
    }

    if current_payload.block_number_nonce != statement.block_number_nonce {
        return Err(SignError::Unauthorized(format!(
            "Ring reshare update block_number_nonce {} does not match current payload nonce {}",
            statement.block_number_nonce, current_payload.block_number_nonce
        )));
    }

    let finalized_ring_hash =
        finalized_ring_payload_reshare_sign_state_sha256_hex(&current_payload);
    if finalized_ring_hash != statement.finalized_ring_sha256 {
        return Err(SignError::VerificationFailed(format!(
            "Ring reshare update finalized ring hash mismatch: expected {}, got {}",
            statement.finalized_ring_sha256, finalized_ring_hash
        )));
    }

    if !payload_ring_pk_matches(
        &current_payload.ring_pk,
        &statement.ring_pk,
        &statement_storage_key,
    ) {
        return Err(SignError::Unauthorized(
            "Ring reshare update statement ring_pk does not match current payload".to_string(),
        ));
    }

    // Security boundary, not scheduling: `update_bulletin_if_selector`'s own
    // wait for `ResharePet` to stage before it signs+posts only binds the
    // *leader's* behavior — a malicious or compromised leader could skip
    // that wait entirely and request this signature directly. Every signing
    // peer must therefore independently require its own matching PET
    // readiness for this exact transition before contributing a share; a
    // coordinator-side wait alone cannot enforce that PET and the main key
    // activate atomically. `ReshareInProgress` (not `Unauthorized`): an honest peer
    // whose own `ResharePet` simply hasn't staged yet is a transient,
    // retryable state, not misconduct — the caller's existing sign-retry
    // loop already tolerates this same rejection shape for the main key.
    if current_payload.requires_pet {
        let expected_new_committee = effective_new_peer_node_keys(&current_payload);
        let expected_new_threshold = current_payload
            .new_threshold
            .unwrap_or(current_payload.threshold);
        // `current_payload.peer_node_keys` is the *old* (current, pre-reshare)
        // committee — matched too, not just new committee/threshold: see
        // `pending_reshare_bundle_matches_round` for why that alone isn't
        // enough to rule out a bundle staged by an abandoned, different-
        // lineage transition that happens to target the same new
        // committee/threshold.
        let pet_ready = PendingReshareBundle::load_pet(local_storage, &statement.ring_id)
            .ok()
            .flatten()
            .is_some_and(|pending| {
                pending_reshare_bundle_matches_round(
                    &pending,
                    &current_payload.peer_node_keys,
                    expected_new_committee,
                    expected_new_threshold,
                )
            });
        if !pet_ready {
            return Err(SignError::ReshareInProgress);
        }
    }

    // Deliberately not looking up `transport_attempt(&statement.session_id)`
    // here: this node's transport attempt for the reshare is often already
    // gone by the time a co-signer sign request arrives (e.g. a retry of a
    // lost request, arriving after this node's own bulletin-finalization poll
    // already completed local cleanup). Readiness is looked up by the exact
    // bulletin pre/post-state this statement attests to, which already binds
    // it to one ceremony result independent of the (possibly stale) attempt
    // ID; see `ReshareSignatureReadyKey`'s docs.
    let Some(staged_bundle) = dkg_session_state
        .reshare_signature_ready_material(
            &statement_storage_key,
            statement.session_id,
            &statement.ring_id,
            &statement.current_ring_sha256,
            &statement.finalized_ring_sha256,
        )
        .await
    else {
        return Err(SignError::ReshareInProgress);
    };

    Ok((statement.ring_pk.clone(), staged_bundle))
}

/// Validate a ring state (self-governance) update statement before signing it.
///
/// Two deliberate differences from [`validate_ring_reshare_update_statement`]:
/// this binds the ring's *current* committee (membership isn't changing),
/// and it additionally requires this node's own local approval manifest for
/// `(ring_id, proposal_id)` to match the statement byte-for-byte -- read
/// fresh from disk on every call, never cached, so a manifest an operator
/// just removed stops this node's future contributions immediately.
/// Missing or mismatched approval is this node abstaining
/// ([`SignError::GovernanceApprovalMissing`]), never reportable misconduct.
pub async fn validate_ring_state_update_statement(
    bulletin: &(dyn Bulletin + Send + Sync),
    governance_base_path: &Path,
    statement: &RingStateUpdateStatement,
    expected_message: Option<&[u8]>,
) -> Result<String> {
    if statement.domain != RING_STATE_UPDATE_DOMAIN {
        return Err(SignError::Unauthorized(format!(
            "Invalid ring state update domain '{}'",
            statement.domain
        )));
    }
    if statement.chain_id != bulletin.chain_id() {
        return Err(SignError::Unauthorized(format!(
            "Ring state update chain_id '{}' does not match bulletin chain_id '{}'",
            statement.chain_id,
            bulletin.chain_id()
        )));
    }
    let canonical_message = ring_state_update_message(bulletin, statement)?;
    if let Some(expected) = expected_message {
        if expected != canonical_message.as_slice() {
            return Err(SignError::Unauthorized(
                "Ring state update message does not match context statement".to_string(),
            ));
        }
    }

    if statement.ring_id.is_empty() {
        return Err(SignError::InvalidInput(
            "Ring state update ring_id cannot be empty".to_string(),
        ));
    }
    if statement.proposal_id.is_empty() {
        return Err(SignError::InvalidInput(
            "Ring state update proposal_id cannot be empty".to_string(),
        ));
    }
    let statement_storage_key = storage_key_from_ring_pk_hex(&statement.ring_pk)?;

    let current_post = bulletin
        .read(statement.ring_id.clone(), BulletinKind::Ring)
        .await
        .map_err(|e| {
            SignError::VerificationFailed(format!(
                "Failed to read ring bulletin post '{}': {}",
                statement.ring_id, e
            ))
        })?;
    let current_payload: RingPayload =
        serde_json::from_slice(&current_post.payload).map_err(|e| {
            SignError::Deserialization(format!("Failed to parse current ring payload: {}", e))
        })?;

    if current_payload.block_number_nonce != statement.block_number_nonce {
        return Err(SignError::Unauthorized(format!(
            "Ring state update sequence {} does not match current ring sequence {}",
            statement.block_number_nonce, current_payload.block_number_nonce
        )));
    }
    if !payload_ring_pk_matches(
        &current_payload.ring_pk,
        &statement.ring_pk,
        &statement_storage_key,
    ) {
        return Err(SignError::Unauthorized(
            "Ring state update statement ring_pk does not match current payload".to_string(),
        ));
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| SignError::Generic(format!("Failed to get timestamp: {e}")))?
        .as_secs();
    if now_secs >= statement.expires_at {
        return Err(SignError::Unauthorized(
            "Ring state update statement has expired".to_string(),
        ));
    }

    let manifest = load_local_approval(
        governance_base_path,
        &statement.ring_id,
        &statement.proposal_id,
    )
    .map_err(|e| SignError::Storage(format!("Failed to read governance approval manifest: {e}")))?
    .ok_or(SignError::GovernanceApprovalMissing)?;

    let statement_update: serde_json::Value =
        serde_json::from_slice(&statement.update).map_err(|e| {
            SignError::Deserialization(format!("Failed to parse ring state update payload: {e}"))
        })?;
    if manifest.ring_id != statement.ring_id
        || manifest.expected_sequence != statement.block_number_nonce
        || manifest.expires_at != statement.expires_at
        || manifest.update != statement_update
    {
        return Err(SignError::GovernanceApprovalMissing);
    }

    Ok(statement.ring_pk.clone())
}

/// Validate a PSS refresh health-check statement before signing it.
///
/// Responders only sign if the requested statement matches the message bytes and
/// their staged refresh candidate is on the advertised public polynomial.
pub async fn validate_refresh_health_check_statement<D: Dkg + 'static>(
    dkg_session_state: &SessionStateManager<D>,
    statement: &RefreshHealthCheckStatement,
    expected_message: Option<&[u8]>,
) -> Result<(String, RingShareBundle)> {
    if statement.domain != REFRESH_HEALTH_CHECK_DOMAIN {
        return Err(SignError::Unauthorized(format!(
            "Invalid refresh health-check domain '{}'",
            statement.domain
        )));
    }
    if statement.threshold == 0 {
        return Err(SignError::InvalidInput(
            "Refresh health-check threshold cannot be zero".to_string(),
        ));
    }
    if statement.total_participants == 0 || statement.threshold > statement.total_participants {
        return Err(SignError::InvalidInput(format!(
            "Refresh health-check threshold {} is invalid for committee size {}",
            statement.threshold, statement.total_participants
        )));
    }

    let canonical_message = refresh_health_check_message(statement)?;
    if let Some(expected) = expected_message {
        if expected != canonical_message.as_slice() {
            return Err(SignError::Unauthorized(
                "Refresh health-check message does not match context statement".to_string(),
            ));
        }
    }

    let candidate = dkg_session_state
        .refresh_health_check_candidate(&statement.session_id)
        .await
        .ok_or(SignError::ReshareInProgress)?;

    let statement_storage_key = storage_key_from_ring_pk_hex(&statement.ring_pk)?;
    if candidate.ring_key != statement_storage_key || candidate.ring_pk_hex != statement.ring_pk {
        return Err(SignError::Unauthorized(
            "Refresh health-check statement ring_pk does not match staged candidate".to_string(),
        ));
    }
    if candidate.threshold != statement.threshold as usize {
        return Err(SignError::Unauthorized(format!(
            "Refresh health-check threshold {} does not match staged threshold {}",
            statement.threshold, candidate.threshold
        )));
    }
    if candidate.peer_node_keys.len() != statement.total_participants as usize {
        return Err(SignError::Unauthorized(format!(
            "Refresh health-check committee size {} does not match staged committee size {}",
            statement.total_participants,
            candidate.peer_node_keys.len()
        )));
    }
    let expected_peer_hash = refresh_health_check_peer_node_keys_sha256(&candidate.peer_node_keys);
    if expected_peer_hash != statement.peer_node_keys_sha256 {
        return Err(SignError::Unauthorized(
            "Refresh health-check peer set hash does not match staged candidate".to_string(),
        ));
    }

    let bundle = candidate.bundle;
    let pub_poly_bytes = hex::decode(&bundle.public_polynomial).map_err(|e| {
        SignError::Deserialization(format!("Failed to decode public polynomial hex: {}", e))
    })?;
    let actual_public_polynomial_sha256 = sha256_hex(&pub_poly_bytes);
    if actual_public_polynomial_sha256 != statement.public_polynomial_sha256 {
        return Err(SignError::ReshareInProgress);
    }

    Ok((statement.ring_pk.clone(), bundle))
}

/// Serializes a list of `(node_id, commitment)` pairs to a length-prefixed byte buffer.
pub fn serialize_commitments<S: ThresholdSigner>(
    commitments: &[(u32, S::NonceCommitment)],
) -> Result<Vec<u8>> {
    if commitments.is_empty() {
        return Ok(Vec::new());
    }

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(commitments.len() as u32).to_le_bytes());
    for (id, commitment) in commitments {
        bytes.extend_from_slice(&id.to_le_bytes());
        let commitment_bytes = CryptoSerialize::to_bytes(commitment).map_err(|e| {
            SignError::Serialization(format!("Failed to serialize commitment: {}", e))
        })?;
        bytes.extend_from_slice(&(commitment_bytes.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&commitment_bytes);
    }
    Ok(bytes)
}

/// Deserializes a list of `(node_id, commitment)` pairs from a length-prefixed byte buffer.
pub fn deserialize_commitments<S: ThresholdSigner>(
    bytes: &[u8],
) -> Result<Vec<(u32, S::NonceCommitment)>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    if bytes.len() < 4 {
        return Err(SignError::Deserialization(
            "Commitment bytes too short".to_string(),
        ));
    }

    let count = u32::from_le_bytes(
        bytes[0..4]
            .try_into()
            .map_err(|_| SignError::Deserialization("Invalid commitment count".to_string()))?,
    ) as usize;

    if count > MAX_COMMITMENTS {
        return Err(SignError::Deserialization(format!(
            "Commitment count {} exceeds maximum {}",
            count, MAX_COMMITMENTS
        )));
    }

    // Verify the payload can physically hold `count` items
    let remaining = bytes.len() - 4;
    if count > remaining / MIN_ITEM_SIZE {
        return Err(SignError::Deserialization(format!(
            "Commitment count {} exceeds what fits in {} remaining bytes",
            count, remaining
        )));
    }

    let mut offset = 4usize;
    let mut commitments = Vec::with_capacity(count);

    for _ in 0..count {
        if offset.checked_add(8).is_none_or(|end| end > bytes.len()) {
            return Err(SignError::Deserialization(
                "Commitment bytes truncated".to_string(),
            ));
        }

        let id = u32::from_le_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .map_err(|_| SignError::Deserialization("Invalid node_id".to_string()))?,
        );
        offset += 4;

        let commitment_len = u32::from_le_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .map_err(|_| SignError::Deserialization("Invalid commitment length".to_string()))?,
        ) as usize;
        offset += 4;

        if commitment_len > MAX_COMMITMENT_SIZE {
            return Err(SignError::Deserialization(format!(
                "Commitment length {} exceeds maximum {}",
                commitment_len, MAX_COMMITMENT_SIZE
            )));
        }

        if offset
            .checked_add(commitment_len)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(SignError::Deserialization(
                "Commitment data truncated".to_string(),
            ));
        }

        let commitment = <S::NonceCommitment>::from_bytes(&bytes[offset..offset + commitment_len])
            .map_err(|e| {
                SignError::Deserialization(format!("Failed to deserialize commitment: {}", e))
            })?;
        offset += commitment_len;

        commitments.push((id, commitment));
    }

    if offset != bytes.len() {
        return Err(SignError::Deserialization(format!(
            "Trailing bytes: consumed {} of {} bytes",
            offset,
            bytes.len()
        )));
    }

    Ok(commitments)
}

/// Checks whether the token issuer has the required policy access for a document.
pub async fn check_policy_access(
    authz: &(dyn Authz + Send + Sync),
    derivation_payload: &KeyDerivation,
    derivation_id: &str,
    issuer_id: &str,
    valid_window: Option<ValidWindow>,
) -> Result<()> {
    let timestamp = policy_access_timestamp(valid_window.as_ref())?;
    check_policy_access_at(
        authz,
        derivation_payload,
        derivation_id,
        issuer_id,
        valid_window,
        timestamp,
    )
    .await
}

pub fn policy_access_timestamp(valid_window: Option<&ValidWindow>) -> Result<Option<u64>> {
    if valid_window.is_some() {
        Ok(Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        ))
    } else {
        Ok(None)
    }
}

pub async fn check_policy_access_at(
    authz: &(dyn Authz + Send + Sync),
    derivation_payload: &KeyDerivation,
    derivation_id: &str,
    issuer_id: &str,
    valid_window: Option<ValidWindow>,
    timestamp: Option<u64>,
) -> Result<()> {
    let permission = AccessCheckRequest::new(
        derivation_payload.policy_id.clone(),
        derivation_payload.resource.clone(),
        derivation_id.to_string(),
        derivation_payload.permission.clone(),
        None,
        timestamp,
        valid_window,
    )
    .to_bytes()
    .map_err(|e| SignError::AuthZ(format!("Error formatting access request: {}", e)))?;

    let is_authorized = authz
        .check(permission, issuer_id)
        .await
        .map_err(|e| SignError::AuthZ(format!("Error in Authz request: {}", e)))?;

    if !is_authorized {
        return Err(SignError::Unauthorized(
            "Access denied: policy check failed".to_string(),
        ));
    }

    Ok(())
}

pub async fn fetch_bulletin_payloads_for_version(
    bulletin: &(dyn Bulletin + Send + Sync),
    derivation_id: &str,
    enforce_protocol: bool,
    protocol_version: u64,
) -> Result<(KeyDerivation, RingPayload)> {
    let object_info = bulletin
        .read(derivation_id.to_string(), BulletinKind::KeyDerivation)
        .await
        .map_err(|e| {
            SignError::Storage(format!("Failed to read object '{}': {}", derivation_id, e))
        })?;

    let derivation_payload = serde_json::from_slice::<KeyDerivation>(&object_info.payload)
        .map_err(|e| {
            SignError::Deserialization(format!("Failed to parse document payload: {}", e))
        })?;

    let ring_info = bulletin
        .read(derivation_payload.ring_id.clone(), BulletinKind::Ring)
        .await
        .map_err(|e| {
            SignError::Storage(format!(
                "Failed to read ring '{}': {}",
                derivation_payload.ring_id, e
            ))
        })?;

    let ring_payload = serde_json::from_slice::<RingPayload>(&ring_info.payload)
        .map_err(|e| SignError::Deserialization(format!("Failed to parse ring payload: {}", e)))?;
    if enforce_protocol {
        ensure_ring_protocol_route(&derivation_payload.ring_id, &ring_payload, protocol_version)
            .map_err(SignError::ProtocolError)?;
    }

    Ok((derivation_payload, ring_payload))
}

pub async fn verify_message_and_get_info_for_version<D: Dkg>(
    message: &[u8],
    local_storage: &impl LocalStorage,
    bulletin: &Arc<dyn Bulletin + Send + Sync>,
    expected_object_id: &str,
    enforce_protocol: bool,
    protocol_version: u64,
) -> Result<(String, D::PubPoly)> {
    // 1. Deserialize the BulletinPost from the message
    let post: BulletinPost = message.to_vec().try_into().map_err(|e| {
        SignError::Deserialization(format!("Failed to deserialize BulletinPost: {}", e))
    })?;
    if post.id != expected_object_id {
        return Err(SignError::Unauthorized(format!(
            "Bulletin signing object_id '{}' does not match message post id '{}'",
            expected_object_id, post.id
        )));
    }

    // 2. Verify it exists on bulletin by id.
    let actual_post = bulletin
        .read(post.id.clone(), BulletinKind::Document)
        .await
        .map_err(|e| {
            SignError::VerificationFailed(format!(
                "Failed to read from bulletin (id={}): {}",
                post.id, e
            ))
        })?;

    // 3. Verify payload matches what's on bulletin
    if actual_post.payload != post.payload {
        return Err(SignError::VerificationFailed(
            "Payload mismatch: message payload does not match bulletin".to_string(),
        ));
    }

    // 4. Parse the DocumentPayload to get ring_id
    let doc_payload: DocumentPayload = serde_json::from_slice(&post.payload).map_err(|e| {
        SignError::Deserialization(format!("Failed to parse DocumentPayload: {}", e))
    })?;

    // 5. Look up ring info from bulletin
    let ring_info = bulletin
        .read(doc_payload.ring_id.clone(), BulletinKind::Ring)
        .await
        .map_err(|e| {
            SignError::VerificationFailed(format!(
                "Failed to read ring info for ring_id={}: {}",
                doc_payload.ring_id, e
            ))
        })?;

    let ring_payload: RingPayload = serde_json::from_slice(&ring_info.payload)
        .map_err(|e| SignError::Deserialization(format!("Failed to parse RingPayload: {}", e)))?;
    if enforce_protocol {
        ensure_ring_protocol_route(&doc_payload.ring_id, &ring_payload, protocol_version)
            .map_err(SignError::ProtocolError)?;
    }

    // 6. Load pub_poly from local RingPolyState (never on the bulletin).
    let poly_state = RingPolyState::load_from_ring_pk_hex(local_storage, &ring_payload.ring_pk)
        .map_err(|e| SignError::Storage(format!("Failed to load ring polynomial state: {}", e)))?;
    let pub_poly_bytes = hex::decode(&poly_state.public_polynomial).map_err(|e| {
        SignError::Deserialization(format!("Failed to decode public polynomial hex: {}", e))
    })?;
    let pub_poly = <D::PubPoly>::from_bytes(&pub_poly_bytes).map_err(|e| {
        SignError::Deserialization(format!("Failed to deserialize public polynomial: {}", e))
    })?;

    tracing::debug!(
        post_id = %post.id,
        ring_id = %doc_payload.ring_id,
        "Sign Coordinator: Message verified on bulletin"
    );

    Ok((ring_payload.ring_pk, pub_poly))
}

/// Store a received response (called by protocol handler)
///
/// The response is only accepted if the authenticated `sender_peer_id` is in the
/// expected responder set (established at init time). This rejects both unknown peers
/// and duplicate responses from the same peer. Fake `from_node_id` values are caught
/// downstream by crypto verification (`signer.verify_share()`).
pub async fn store_response(
    protocol_version: u64,
    message: SignMessage,
    sender_peer_id: &PeerId,
    sign_response_state: &Arc<SignResponseManager>,
) -> bool {
    let request_id = message.request_id().to_string();

    tracing::debug!(
        request_id = %request_id,
        from_node_id = ?message.sender_node_id(),
        sender_peer = %hex::encode(sender_peer_id.as_bytes()),
        "Sign Coordinator: Storing response"
    );

    sign_response_state
        .store_response_for_version(
            protocol_version,
            &request_id,
            message,
            sender_peer_id.as_bytes(),
        )
        .await
        == ResponseStoreOutcome::Stored
}

#[cfg(test)]
mod ring_reshare_update_tests {
    use super::*;
    use bulletin::dummy::DummyBulletin;
    use bulletin::r#trait::Bulletin;
    use crypto::r#trait::{Dkg, DkgRole};
    use crypto::{CryptoSerialize, DkgImpl};
    use local_storage::redb::RedbStorage;

    /// Every fixture call gets its own on-disk store (self-uniquified, so no
    /// caller needs to pass a name) — required by
    /// `validate_ring_reshare_update_statement`'s new `local_storage`
    /// parameter (the PET-readiness gate reads `PendingReshareBundle::load_pet`
    /// from it). Every fixture here builds a `requires_pet: false` payload, so
    /// that gate is always skipped and the store is never actually read —
    /// left uncleaned (gitignored `test_dbs/`), matching this module's
    /// existing tolerance for leaked files on an assertion panic before its
    /// own cleanup line.
    ///
    /// Uses a random suffix, not a `static AtomicU64` counter: `cargo
    /// nextest` runs each test in its own fresh process by default, so a
    /// process-local counter restarts at 0 every time — two tests racing in
    /// separate processes would both compute the same "first" value and
    /// collide on the exact same db file (confirmed: this caused real
    /// `UniqueDBError("Database already open")` failures under nextest,
    /// never visible under plain `cargo test`'s single-process model).
    /// Randomness is the only self-uniquification scheme that's robust
    /// across process boundaries without coordination.
    async fn fixture(
        new_peer_node_keys: Option<Vec<String>>,
        new_threshold: Option<u32>,
    ) -> (
        DummyBulletin,
        SessionStateManager<DkgImpl>,
        RedbStorage,
        RingReshareUpdateStatement,
        ReshareSignatureReadyKey,
    ) {
        pet_fixture(new_peer_node_keys, new_threshold, false).await
    }

    /// Same as `fixture`, with an explicit `requires_pet` — used directly by
    /// the reshare-atomicity tests below; every other test here goes through
    /// the `fixture` wrapper (always `requires_pet: false`) to avoid a
    /// signature change at their 6 existing call sites.
    async fn pet_fixture(
        new_peer_node_keys: Option<Vec<String>>,
        new_threshold: Option<u32>,
        requires_pet: bool,
    ) -> (
        DummyBulletin,
        SessionStateManager<DkgImpl>,
        RedbStorage,
        RingReshareUpdateStatement,
        ReshareSignatureReadyKey,
    ) {
        let storage = RedbStorage::new(
            "test-password".to_string(),
            crate::helpers::test_helpers::test_db_path(&format!(
                "sign_ring_reshare_update_fixture_{}",
                rand::random::<u64>()
            )),
        )
        .expect("open fixture storage");
        let (_sk, ring_pk) = crypto::helpers::generate_keypair().expect("generate ring key");
        let ring_pk_bytes = CryptoSerialize::to_bytes(&ring_pk).expect("serialize ring key");
        let ring_pk_hex = hex::encode(ring_pk_bytes);
        let ring_key = storage_key_from_ring_pk_hex(&ring_pk_hex).expect("storage key");
        let old_peer_node_keys = vec!["old-a".to_string(), "old-b".to_string()];
        let block_number_nonce = 0;

        let current_payload = RingPayload {
            upgrade_info: Default::default(),
            ring_pk: ring_pk_hex.clone(),
            peer_node_keys: old_peer_node_keys,
            new_peer_node_keys,
            new_threshold,
            threshold: 2,
            pss_interval: 30,
            block_number_nonce,
            policy_id: None,
            trusted_auth_relay_dids: None,
            reporting: Default::default(),
            requires_pet,
            pet_pk: None,
            pre_share_endpoints: vec![],
        };
        let bulletin = DummyBulletin::new().await.expect("dummy bulletin");
        let ring_id = "test-sign-reshare-ring".to_string();
        bulletin
            .set_ring(ring_id.clone(), current_payload.clone())
            .expect("seed current payload");
        let session_id = 77;
        let attempt_id = AttemptId([0x77; 32]);
        let current_ring_sha256 = ring_payload_reshare_sign_state_sha256_hex(&current_payload);
        let finalized_ring_sha256 =
            finalized_ring_payload_reshare_sign_state_sha256_hex(&current_payload);
        let statement = RingReshareUpdateStatement {
            domain: RING_RESHARE_UPDATE_DOMAIN.to_string(),
            session_id,
            chain_id: bulletin.chain_id(),
            ring_pk: ring_pk_hex,
            ring_id: ring_id.clone(),
            current_ring_sha256: current_ring_sha256.clone(),
            finalized_ring_sha256: finalized_ring_sha256.clone(),
            block_number_nonce,
        };
        let ready_key = ReshareSignatureReadyKey {
            ring_key,
            session_id,
            attempt_id,
            ring_id,
            current_ring_sha256,
            finalized_ring_sha256,
        };

        let state = SessionStateManager::<DkgImpl>::new();
        let node =
            *DkgImpl::new(1, 1, 1, session_id, DkgRole::Standard).expect("create DKG test node");
        state
            .create_session(session_id, node, 1, |session| {
                session.transport.lifecycle = TransportLifecycle::Reserved {
                    attempt: AttemptKey::new(CeremonyId(session_id), attempt_id),
                };
            })
            .await;

        (bulletin, state, storage, statement, ready_key)
    }

    #[test]
    fn ring_reshare_sign_state_hash_canonicalizes_participant_order() {
        let payload = RingPayload {
            upgrade_info: Default::default(),
            ring_pk: "ring-pk".to_string(),
            peer_node_keys: vec!["old-b".to_string(), "old-a".to_string()],
            new_peer_node_keys: Some(vec!["new-b".to_string(), "new-a".to_string()]),
            new_threshold: Some(1),
            threshold: 2,
            pss_interval: 30,
            block_number_nonce: 9,
            policy_id: Some("policy".to_string()),
            trusted_auth_relay_dids: Some(vec!["did:key:relay".to_string()]),
            reporting: Default::default(),
            requires_pet: false,
            pet_pk: None,
            pre_share_endpoints: vec![],
        };
        let reordered = RingPayload {
            upgrade_info: Default::default(),
            peer_node_keys: vec!["old-a".to_string(), "old-b".to_string()],
            new_peer_node_keys: Some(vec!["new-a".to_string(), "new-b".to_string()]),
            ..payload.clone()
        };

        assert_eq!(
            ring_payload_reshare_sign_state_sha256_hex(&payload),
            ring_payload_reshare_sign_state_sha256_hex(&reordered)
        );
    }

    #[test]
    fn ring_reshare_sign_state_hash_ignores_pss_interval() {
        let payload = RingPayload {
            upgrade_info: Default::default(),
            ring_pk: "ring-pk".to_string(),
            peer_node_keys: vec!["old-a".to_string(), "old-b".to_string()],
            new_peer_node_keys: Some(vec!["new-a".to_string(), "new-b".to_string()]),
            new_threshold: Some(1),
            threshold: 2,
            pss_interval: 0,
            block_number_nonce: 9,
            policy_id: Some("policy".to_string()),
            trusted_auth_relay_dids: None,
            reporting: Default::default(),
            requires_pet: false,
            pet_pk: None,
            pre_share_endpoints: vec![],
        };
        let with_pss_interval = RingPayload {
            pss_interval: 30,
            ..payload.clone()
        };

        assert_eq!(
            ring_payload_reshare_sign_state_sha256_hex(&payload),
            ring_payload_reshare_sign_state_sha256_hex(&with_pss_interval)
        );
    }

    #[test]
    fn ring_reshare_sign_state_hash_ignores_upgrade_info() {
        let payload = RingPayload {
            upgrade_info: Default::default(),
            ring_pk: "ring-pk".to_string(),
            peer_node_keys: vec!["old-a".to_string(), "old-b".to_string()],
            new_peer_node_keys: Some(vec!["new-a".to_string(), "new-b".to_string()]),
            new_threshold: Some(1),
            threshold: 2,
            pss_interval: 30,
            block_number_nonce: 9,
            policy_id: Some("policy".to_string()),
            trusted_auth_relay_dids: None,
            reporting: Default::default(),
            requires_pet: false,
            pet_pk: None,
            pre_share_endpoints: vec![],
        };
        let with_upgrade = RingPayload {
            upgrade_info: bulletin::r#trait::UpgradeInfo {
                current_version: 7,
                next_version: Some(8),
                activation_time: Some(900),
            },
            ..payload.clone()
        };

        assert_eq!(
            ring_payload_reshare_sign_state_sha256_hex(&payload),
            ring_payload_reshare_sign_state_sha256_hex(&with_upgrade)
        );
    }

    #[test]
    fn finalized_ring_sign_state_hash_applies_and_clears_pending_reshare_fields() {
        let current = RingPayload {
            upgrade_info: Default::default(),
            ring_pk: "ring-pk".to_string(),
            peer_node_keys: vec!["old-a".to_string(), "old-b".to_string()],
            new_peer_node_keys: Some(vec!["new-a".to_string(), "new-b".to_string()]),
            new_threshold: Some(1),
            threshold: 2,
            pss_interval: 30,
            block_number_nonce: 9,
            policy_id: Some("policy".to_string()),
            trusted_auth_relay_dids: Some(vec!["did:key:relay".to_string()]),
            reporting: Default::default(),
            requires_pet: false,
            pet_pk: None,
            pre_share_endpoints: vec![],
        };
        let expected = RingReshareSignState {
            ring_pk: "ring-pk".to_string(),
            peer_node_keys: vec!["new-a".to_string(), "new-b".to_string()],
            threshold: 1,
            new_peer_node_keys: vec![],
            new_threshold: None,
            block_number_nonce: 9,
            policy_id: "policy".to_string(),
            trusted_auth_relay_dids: vec!["did:key:relay".to_string()],
            allow_trusted_auth_relays: true,
        };

        assert_eq!(
            finalized_ring_payload_reshare_sign_state_sha256_hex(&current),
            hex::encode(ring_reshare_sign_state_hash(&expected))
        );
    }

    #[tokio::test]
    async fn validate_accepts_current_payload_fallback_with_ready_marker() {
        let (bulletin, state, storage, statement, ready_key) = fixture(None, None).await;
        state.mark_reshare_signature_ready(ready_key).await;

        let (ring_pk, _bundle) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("ready marker should authorize validation with current payload fallback");

        assert_eq!(ring_pk, statement.ring_pk);
    }

    /// Proves the exact mechanism `sign/v0/coordinator/handlers.rs` relies on
    /// for both signing rounds: a still-staged (not yet chain-confirmed)
    /// reshare bundle is what gets signed with, not disk — and once promoted,
    /// the signal correctly flips to "read disk" for a later/retried request.
    #[tokio::test]
    async fn validate_returns_staged_bundle_until_promoted() {
        use crate::ring_state::RingShareBundle;
        use zeroize::Zeroizing;

        let (bulletin, state, storage, statement, ready_key) = fixture(None, None).await;
        let attempt = crate::dkg::v0::transport::AttemptKey::new(
            crate::dkg::v0::transport::CeremonyId(ready_key.session_id),
            ready_key.attempt_id,
        );
        let staged = RingShareBundle {
            share_bytes: Zeroizing::new(vec![9, 9, 9]),
            public_polynomial: "staged-poly".to_string(),
            last_pss: 42,
        };
        assert!(
            state
                .mark_reshare_signature_ready_for_attempt(
                    attempt,
                    ready_key.clone(),
                    staged.clone()
                )
                .await,
            "staging against a live attempt must succeed"
        );

        let (_ring_pk, bundle) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("staged marker should authorize validation");
        let bundle = bundle.expect("an unpromoted marker must return its staged bundle");
        assert_eq!(bundle.public_polynomial, "staged-poly");
        assert_eq!(*bundle.share_bytes, vec![9, 9, 9]);

        state.mark_reshare_promoted(&ready_key).await;

        let (_ring_pk, bundle_after_promotion) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("a promoted marker must still authorize a late/retried request");
        assert!(
            bundle_after_promotion.is_none(),
            "a promoted marker must signal disk fallback, not the (now stale) staged bytes"
        );
    }

    #[tokio::test]
    async fn validate_rejects_pending_reshare_without_ready_marker() {
        let (bulletin, state, storage, statement, _ready_key) = fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
        )
        .await;

        let err = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect_err("missing local ready marker should be retryable");

        assert!(matches!(err, SignError::ReshareInProgress));
    }

    #[tokio::test]
    async fn validate_accepts_pending_reshare_with_ready_marker() {
        let (bulletin, state, storage, statement, ready_key) = fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
        )
        .await;
        state.mark_reshare_signature_ready(ready_key).await;

        let (ring_pk, _bundle) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("ready marker should authorize validation");

        assert_eq!(ring_pk, statement.ring_pk);
    }

    #[tokio::test]
    async fn validate_rejects_nonce_mismatch() {
        let (bulletin, state, storage, mut statement, ready_key) = fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
        )
        .await;
        state.mark_reshare_signature_ready(ready_key).await;
        statement.block_number_nonce += 1;

        let err = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect_err("mismatched nonce should be rejected");

        match err {
            SignError::Unauthorized(message) => {
                assert!(message.contains("block_number_nonce"));
            }
            other => panic!("expected Unauthorized, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn validate_accepts_committee_only_reshare() {
        let (bulletin, state, storage, statement, ready_key) =
            fixture(Some(vec!["new-a".to_string(), "new-b".to_string()]), None).await;
        state.mark_reshare_signature_ready(ready_key).await;

        let (ring_pk, _bundle) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("committee-only reshare should use current threshold fallback");

        assert_eq!(ring_pk, statement.ring_pk);
    }

    #[tokio::test]
    async fn validate_accepts_threshold_only_reshare() {
        let (bulletin, state, storage, statement, ready_key) = fixture(None, Some(1)).await;
        state.mark_reshare_signature_ready(ready_key).await;

        let (ring_pk, _bundle) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("threshold-only reshare should use current committee fallback");

        assert_eq!(ring_pk, statement.ring_pk);
    }

    /// The coordinator's own wait for `ResharePet` to stage
    /// (`bulletin_update.rs`'s `wait_for_reshare_pet_staged`) only binds a
    /// well-behaved *leader* — nothing stopped an honest co-signer from
    /// contributing its share toward committee activation before its own
    /// PET reshare had staged anything at all. These three tests prove the
    /// new peer-side gate closes that: main-key readiness alone is no longer
    /// sufficient once `requires_pet` is set.
    #[tokio::test]
    async fn validate_rejects_pet_reshare_without_matching_pet_pending_bundle() {
        let (bulletin, state, storage, statement, ready_key) = pet_fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
            true,
        )
        .await;
        state.mark_reshare_signature_ready(ready_key).await;

        // No PendingReshareBundle::save_pet at all — this node's own PET
        // reshare hasn't staged anything yet.
        let err = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect_err("main-key readiness alone must not authorize a requires_pet ring's update");

        assert!(matches!(err, SignError::ReshareInProgress));
    }

    #[tokio::test]
    async fn validate_rejects_pet_reshare_with_mismatched_pet_pending_bundle() {
        use crate::ring_state::{PendingReshareBundle, RingShareBundle};
        use zeroize::Zeroizing;

        let (bulletin, state, storage, statement, ready_key) = pet_fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
            true,
        )
        .await;
        state.mark_reshare_signature_ready(ready_key.clone()).await;

        // A PET pending bundle exists, but for a *different* transition —
        // e.g. a stale attempt targeting a different committee/threshold.
        PendingReshareBundle {
            bundle: RingShareBundle {
                share_bytes: Zeroizing::new(vec![1, 2, 3]),
                public_polynomial: "pet-poly".to_string(),
                last_pss: 1,
            },
            bulletin_post_id: ready_key.ring_id.clone(),
            old_peer_node_keys: vec!["old-a".to_string(), "old-b".to_string()],
            expected_new_committee: vec!["wrong-a".to_string(), "wrong-b".to_string()],
            expected_new_threshold: 2,
        }
        .save_pet(&storage, &ready_key.ring_id)
        .expect("save mismatched PET pending bundle");

        let err = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect_err("a PET pending bundle for a different transition must not authorize this one");

        assert!(matches!(err, SignError::ReshareInProgress));
    }

    /// Same shape as the mismatched-new-committee test above, but the new
    /// committee/threshold match exactly what's expected — only the *old*
    /// committee is wrong, as if this bundle was staged by an abandoned
    /// reshare from a different old committee that happened to target the
    /// same new committee/threshold `pet_fixture` sets up here. Must be
    /// rejected the same way: its shares came from an unrelated ceremony.
    #[tokio::test]
    async fn validate_rejects_pet_reshare_with_mismatched_old_committee_pending_bundle() {
        use crate::ring_state::{PendingReshareBundle, RingShareBundle};
        use zeroize::Zeroizing;

        let (bulletin, state, storage, statement, ready_key) = pet_fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
            true,
        )
        .await;
        state.mark_reshare_signature_ready(ready_key.clone()).await;

        // `pet_fixture`'s own old committee is ["old-a", "old-b"]; this
        // bundle claims a different one entirely.
        PendingReshareBundle {
            bundle: RingShareBundle {
                share_bytes: Zeroizing::new(vec![1, 2, 3]),
                public_polynomial: "pet-poly".to_string(),
                last_pss: 1,
            },
            bulletin_post_id: ready_key.ring_id.clone(),
            old_peer_node_keys: vec!["stale-old-a".to_string(), "stale-old-b".to_string()],
            expected_new_committee: vec!["new-a".to_string(), "new-b".to_string()],
            expected_new_threshold: 2,
        }
        .save_pet(&storage, &ready_key.ring_id)
        .expect("save PET pending bundle with mismatched old committee");

        let err = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect_err(
            "a PET pending bundle staged from a different old committee must not authorize \
             this update even if the new committee/threshold match",
        );

        assert!(matches!(err, SignError::ReshareInProgress));
    }

    #[tokio::test]
    async fn validate_accepts_pet_reshare_with_matching_pet_pending_bundle() {
        use crate::ring_state::{PendingReshareBundle, RingShareBundle};
        use zeroize::Zeroizing;

        let (bulletin, state, storage, statement, ready_key) = pet_fixture(
            Some(vec!["new-a".to_string(), "new-b".to_string()]),
            Some(2),
            true,
        )
        .await;
        state.mark_reshare_signature_ready(ready_key.clone()).await;

        PendingReshareBundle {
            bundle: RingShareBundle {
                share_bytes: Zeroizing::new(vec![1, 2, 3]),
                public_polynomial: "pet-poly".to_string(),
                last_pss: 1,
            },
            bulletin_post_id: ready_key.ring_id.clone(),
            old_peer_node_keys: vec!["old-b".to_string(), "old-a".to_string()],
            expected_new_committee: vec!["new-b".to_string(), "new-a".to_string()],
            expected_new_threshold: 2,
        }
        .save_pet(&storage, &ready_key.ring_id)
        .expect("save matching PET pending bundle");

        let (ring_pk, _bundle) = validate_ring_reshare_update_statement(
            &bulletin, &state, &storage, &statement, None, true,
        )
        .await
        .expect("a matching PET pending bundle must authorize the requires_pet update");

        assert_eq!(ring_pk, statement.ring_pk);
    }

    #[test]
    fn ring_reshare_update_message_matches_vera_vector() {
        let bulletin = bulletin::dummy::DummyBulletin::default();
        let statement = RingReshareUpdateStatement {
            domain: RING_RESHARE_UPDATE_DOMAIN.to_string(),
            session_id: 77,
            chain_id: "vera-test".to_string(),
            ring_id: "ring1-post".to_string(),
            ring_pk: "b2c05c1059dadae32a7092a4323977796c521fa5e241ee7fe34283b3595935b2b80fad135e3f91bf7307382017869c51".to_string(),
            current_ring_sha256:
                "b6684a86125e08eb7cba4298c336ea98ea674a62de3714e76bcd2135a7526b44"
                    .to_string(),
            finalized_ring_sha256:
                "11683bb4da93f949f0a1803cc062f1d7933d1fa2ec201f2ab6867058708df9c1"
                    .to_string(),
            block_number_nonce: 0,
        };

        let sign_bytes = ring_reshare_update_message(&bulletin, &statement).expect("sign bytes");

        assert_eq!(
            hex::encode(sign_bytes),
            "0a1b6f726269732d72696e672d726573686172652d66696e616c697a651209766572612d746573741a0a72696e67312d706f737422606232633035633130353964616461653332613730393261343332333937373739366335323166613565323431656537666533343238336233353935393335623262383066616431333565336639316266373330373338323031373836396335312a20b6684a86125e08eb7cba4298c336ea98ea674a62de3714e76bcd2135a7526b44322011683bb4da93f949f0a1803cc062f1d7933d1fa2ec201f2ab6867058708df9c1"
        );
    }

    #[test]
    fn ring_reshare_update_message_includes_nonzero_nonce() {
        let bulletin = bulletin::dummy::DummyBulletin::default();
        let statement = RingReshareUpdateStatement {
            domain: RING_RESHARE_UPDATE_DOMAIN.to_string(),
            session_id: 77,
            chain_id: "vera-test".to_string(),
            ring_id: "ring1-post".to_string(),
            ring_pk: "b2c05c1059dadae32a7092a4323977796c521fa5e241ee7fe34283b3595935b2b80fad135e3f91bf7307382017869c51".to_string(),
            current_ring_sha256:
                "b6684a86125e08eb7cba4298c336ea98ea674a62de3714e76bcd2135a7526b44"
                    .to_string(),
            finalized_ring_sha256:
                "11683bb4da93f949f0a1803cc062f1d7933d1fa2ec201f2ab6867058708df9c1"
                    .to_string(),
            block_number_nonce: 7,
        };

        let sign_bytes = ring_reshare_update_message(&bulletin, &statement).expect("sign bytes");

        assert!(
            hex::encode(sign_bytes).ends_with("3807"),
            "field 7 should encode block_number_nonce"
        );
    }
}

#[cfg(test)]
mod refresh_health_check_tests {
    use super::*;
    use crate::dkg::v0::session_state::RefreshHealthCheckCandidate;
    use crypto::r#trait::{Dkg, DkgRole};
    use crypto::{CryptoSerialize, DkgImpl};
    use zeroize::Zeroizing;

    async fn fixture() -> (
        SessionStateManager<DkgImpl>,
        RefreshHealthCheckStatement,
        Vec<u8>,
    ) {
        let state = SessionStateManager::<DkgImpl>::new();
        let (_sk, ring_pk) = crypto::helpers::generate_keypair().expect("generate ring key");
        let ring_pk_bytes = CryptoSerialize::to_bytes(&ring_pk).expect("serialize ring key");
        let ring_pk_hex = hex::encode(ring_pk_bytes);
        let ring_key = storage_key_from_ring_pk_hex(&ring_pk_hex).expect("storage key");
        let pub_poly_bytes = vec![1, 2, 3, 4, 5];
        let bundle = RingShareBundle {
            share_bytes: Zeroizing::new(Vec::new()),
            public_polynomial: hex::encode(&pub_poly_bytes),
            last_pss: 123,
        };

        let peer_node_keys = vec!["node-b".to_string(), "node-a".to_string()];
        let peer_ids = vec!["peer-b".to_string(), "peer-a".to_string()];
        let session_id = 99;
        let node = DkgImpl::new(1, 2, 2, session_id, DkgRole::Standard).expect("create node");
        state.create_session(session_id, *node, 2, |_| {}).await;
        state
            .set_refresh_health_check_candidate(
                &session_id,
                RefreshHealthCheckCandidate {
                    ring_key,
                    ring_pk_hex: ring_pk_hex.clone(),
                    bundle,
                    peer_node_keys: peer_node_keys.clone(),
                    peer_ids: peer_ids.clone(),
                    threshold: 2,
                },
            )
            .await;
        let statement = RefreshHealthCheckStatement {
            domain: REFRESH_HEALTH_CHECK_DOMAIN.to_string(),
            session_id,
            ring_pk: ring_pk_hex,
            public_polynomial_sha256: sha256_hex(&pub_poly_bytes),
            peer_node_keys_sha256: refresh_health_check_peer_node_keys_sha256(&peer_node_keys),
            threshold: 2,
            total_participants: 2,
        };

        (state, statement, pub_poly_bytes)
    }

    #[tokio::test]
    async fn validate_accepts_staged_refreshed_bundle() {
        let (state, statement, _pub_poly_bytes) = fixture().await;

        let (ring_pk, _) = validate_refresh_health_check_statement(&state, &statement, None)
            .await
            .expect("valid");

        assert_eq!(ring_pk, statement.ring_pk);
    }

    #[tokio::test]
    async fn validate_rejects_message_mismatch() {
        let (state, statement, _pub_poly_bytes) = fixture().await;

        let err = validate_refresh_health_check_statement(&state, &statement, Some(b"wrong"))
            .await
            .expect_err("message mismatch should reject");

        assert!(matches!(err, SignError::Unauthorized(_)));
    }

    #[tokio::test]
    async fn validate_retries_when_staged_bundle_hash_differs() {
        let (state, mut statement, _pub_poly_bytes) = fixture().await;
        statement.public_polynomial_sha256 =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();

        let err = validate_refresh_health_check_statement(&state, &statement, None)
            .await
            .expect_err("hash mismatch should be retryable");

        assert!(matches!(err, SignError::ReshareInProgress));
    }

    #[test]
    fn peer_hash_is_order_independent() {
        let a = vec!["node-b".to_string(), "node-a".to_string()];
        let b = vec!["node-a".to_string(), "node-b".to_string()];

        assert_eq!(
            refresh_health_check_peer_node_keys_sha256(&a),
            refresh_health_check_peer_node_keys_sha256(&b)
        );
    }
}

#[cfg(test)]
mod sign_ticket_restriction_tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use orbis_zk_ticket_core::{ClaimConstraint, SignTicketRestrictions};

    fn signing_input(claims: serde_json::Value) -> Vec<u8> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"BLS_AUG_V1","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        format!("{header}.{payload}").into_bytes()
    }

    #[test]
    fn default_restrictions_allow_arbitrary_non_jwt_bytes() {
        enforce_sign_ticket_restrictions(&SignTicketRestrictions::default(), b"not a jwt at all")
            .expect("unconstrained ticket must allow any message");
    }

    #[test]
    fn restricted_ticket_rejects_non_jwt_bytes() {
        let restrictions = SignTicketRestrictions {
            allowed_audience: Some("defra".to_string()),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(&restrictions, b"not a jwt at all")
            .expect_err("a restricted ticket must reject a message that isn't a JWS");
    }

    #[test]
    fn restricted_ticket_rejects_a_full_three_segment_jwt() {
        // Deliberately 3 segments (header.payload.signature) -- the signing
        // *input* this check expects is always 2, since the signature is
        // what's being requested, not something the caller already has.
        let restrictions = SignTicketRestrictions {
            allowed_audience: Some("defra".to_string()),
            ..Default::default()
        };
        let mut message = signing_input(serde_json::json!({"aud": "defra"}));
        message.extend_from_slice(b".sig");
        enforce_sign_ticket_restrictions(&restrictions, &message)
            .expect_err("a 3-segment message must not be accepted as a signing input");
    }

    #[test]
    fn audience_restriction_matches_string_or_array_claim() {
        let restrictions = SignTicketRestrictions {
            allowed_audience: Some("defra".to_string()),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"aud": "defra"})),
        )
        .expect("a string aud matching the allowed audience must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"aud": ["other", "defra"]})),
        )
        .expect("an array aud containing the allowed audience must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"aud": "someone-else"})),
        )
        .expect_err("a mismatched aud must be rejected");
    }

    #[test]
    fn claim_constraint_requires_exact_string_match() {
        let restrictions = SignTicketRestrictions {
            allowed_claims: vec![ClaimConstraint {
                claim: "key_type".to_string(),
                value: "bls12381".to_string(),
            }],
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"key_type": "bls12381"})),
        )
        .expect("a matching claim constraint must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"key_type": "ed25519"})),
        )
        .expect_err("a mismatched claim constraint must be rejected");
        enforce_sign_ticket_restrictions(&restrictions, &signing_input(serde_json::json!({})))
            .expect_err("a missing claim must be rejected");
    }

    #[test]
    fn max_lifetime_restriction_rejects_a_longer_lived_jwt() {
        let restrictions = SignTicketRestrictions {
            max_jwt_lifetime_secs: Some(3600),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"iat": 1_000, "exp": 1_000 + 3600})),
        )
        .expect("a jwt at exactly the max lifetime must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"iat": 1_000, "exp": 1_000 + 3601})),
        )
        .expect_err("a jwt exceeding the max lifetime must be rejected");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"exp": 1_000 + 3600})),
        )
        .expect_err("a missing iat must be rejected when a max lifetime is set");
    }

    #[test]
    fn absolute_deadline_restriction_rejects_a_later_exp() {
        let restrictions = SignTicketRestrictions {
            absolute_jwt_deadline: Some(2_000),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"exp": 2_000})),
        )
        .expect("an exp exactly at the deadline must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"exp": 2_001})),
        )
        .expect_err("an exp past the absolute deadline must be rejected");
    }
}

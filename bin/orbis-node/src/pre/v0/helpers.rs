use crate::helpers::protocol_version::read_ring_for_route;
use crate::helpers::response_manager::ResponseStoreOutcome;
use crate::pre::v0::{
    error::{PreError, Result},
    messages::PreMessage,
    response_state::PreResponseManager,
};
use authn::endpoints::pre::PreClaims;
use authn::BearerToken;
use authz::r#trait::Authz;
use authz::request::{AccessCheckRequest, ValidWindow};
use bulletin::r#trait::{Bulletin, BulletinKind, DocumentPayload, RingPayload};
use common::blockchain::orbis::generate_document_id;
use crypto::context::{
    CiphertextContext, PetTagBinding, ReaderAuthorizationContext, ValidWindowBinding,
};
use crypto::r#trait::{EncryptionProof, PetTag, Secret, ThresholdDealer};
use crypto::{CryptoDeserialize, GroupAffine as G1Affine, PreImpl as ThresholdDealerNode};
use network::PeerId;
use sha2::{Digest, Sha256};
use std::sync::Arc;

async fn fetch_document_payload(
    bulletin: &(dyn Bulletin + Send + Sync),
    object_id: &str,
) -> Result<DocumentPayload> {
    let object_info = bulletin
        .read(object_id.to_string(), BulletinKind::Document)
        .await
        .map_err(|e| PreError::Storage(format!("Failed to read object '{}': {}", object_id, e)))?;

    serde_json::from_slice::<DocumentPayload>(&object_info.payload)
        .map_err(|e| PreError::Deserialization(format!("Failed to parse document payload: {}", e)))
}

/// Recomputes the deterministic document ID from `document`'s fields and checks it equals
/// `object_id`.
///
/// `object_id` is `generate_document_id` over every field of `DocumentPayload` — the same ID
/// Vera assigns when a document is posted to the bulletin (`crates/bulletin/src/vera/mod.rs`) and
/// the identity a PRE request is authorized against under ACP. Binding it back to the concrete
/// ciphertext/proof means a caller cannot pair an `object_id` they hold access to with a
/// different document's contents. Applied to both document sources: an inline document supplied
/// on the wire, and one read back from the bulletin (where a match is expected, but recomputing
/// it in-process fails PRE closed rather than re-encrypting to the wrong identity if the on-chain
/// and in-process canonicalizations ever diverge).
///
/// `pub(crate)` so `pet::v0::coordinator::verification::verify_pet_check_request` can reuse it
/// too: PET's own P2P round (`PetCheckRequest`/`PetCheckContext`) carries `document` and
/// `object_id` as independent fields, supplied directly by the initiator with no upstream check
/// — unlike PRE's own request handling, which always resolves both together via
/// `resolve_document_and_ring_payloads` (which already calls this). Without this reuse, a
/// malicious initiator could pair a genuine document A with a different document B's id, and an
/// honest PET responder would sign a statement claiming B's id for a proof it actually computed
/// over A — false evidence a report validator (who loads B by that signed id) could use to accuse
/// the honest responder.
pub(crate) fn check_document_id_binding(object_id: &str, document: &DocumentPayload) -> Result<()> {
    let expected = generate_document_id(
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
    .map_err(|e| PreError::InvalidInput(format!("malformed document: {e}")))?;

    if expected != object_id {
        return Err(PreError::Unauthorized(format!(
            "supplied document does not match object_id '{}'",
            object_id
        )));
    }

    Ok(())
}

/// Resolves the document and ring payloads for a PRE request, either from a caller-supplied
/// `DocumentPayload` or, when none is supplied, by reading the document from the bulletin by
/// `object_id`.
///
/// Order matters: the ring is read (and its protocol version gated for this route) *before* the
/// document is bound to `object_id`, so a request for a ring that has moved to another protocol
/// version is refused with a version error rather than a document-shape error. `ring_payload` is
/// always read live from the bulletin regardless of the document's source — ring
/// membership/threshold and the live ACP check are not made caller-suppliable.
pub async fn resolve_document_and_ring_payloads(
    bulletin: &(dyn Bulletin + Send + Sync),
    object_id: &str,
    protocol_version: u64,
    inline_document: Option<DocumentPayload>,
) -> Result<(DocumentPayload, RingPayload)> {
    let document_payload = match inline_document {
        Some(document) => document,
        None => fetch_document_payload(bulletin, object_id).await?,
    };

    let ring_payload = read_ring_for_route(bulletin, &document_payload.ring_id, protocol_version)
        .await
        .map_err(PreError::ProtocolError)?;

    check_document_id_binding(object_id, &document_payload)?;

    Ok((document_payload, ring_payload))
}

/// Checks whether the token issuer has the required policy access for a document.
pub async fn check_policy_access(
    authz: &(dyn Authz + Send + Sync),
    document_payload: &DocumentPayload,
    object_id: &str,
    issuer_id: &str,
    valid_window: Option<ValidWindow>,
) -> Result<()> {
    let permission = AccessCheckRequest::new(
        document_payload.policy_id.clone(),
        document_payload.resource.clone(),
        object_id.to_string(),
        document_payload.permission.clone(),
        document_payload.tier.clone(),
        document_payload.timestamp,
        valid_window,
    )
    .to_bytes()
    .map_err(|e| PreError::AuthZ(format!("Error formatting access request: {}", e)))?;

    let is_authorized = authz
        .check(permission, issuer_id)
        .await
        .map_err(|e| PreError::AuthZ(format!("Error in Authz request: {}", e)))?;

    if !is_authorized {
        return Err(PreError::Unauthorized(
            "Access denied: policy check failed".to_string(),
        ));
    }

    Ok(())
}

/// PRE's counterpart to `sign::v0::helpers::resolve_sign_zk_ticket` — no
/// restriction-subject toggle needed, since `rdr_pk` is always available
/// at both of PRE's Shape-A call sites (`authenticate_pre_request`,
/// `handle_reencrypt_request`), unlike Sign's FROST Round 1. Feeds
/// straight into `crate::helpers::auth::resolve_request_auth`'s
/// `zk_ticket` parameter, unchanged.
///
/// `zk_ticket_enabled` is checked first, same as Sign's counterpart — see
/// that function's own doc comment.
pub async fn resolve_pre_zk_ticket(
    zk_ticket_enabled: bool,
    bulletin: &(dyn Bulletin + Send + Sync),
    verifier: &dyn orbis_zk_ticket_core::ZkGrantVerifier,
    object_id: &str,
    ring_id: &str,
    fields: &authn::endpoints::pre::PreFields,
    assertion: &orbis_zk_ticket_core::pre_wire::PreTicketAssertionEvidence,
    current_time: u64,
) -> std::result::Result<orbis_zk_ticket_core::TicketAuthResolution<PreClaims>, String> {
    if !zk_ticket_enabled {
        return Err("zk ticket evidence is not enabled on this node".to_string());
    }
    orbis_zk_ticket_core::check_reader_pubkey_restriction(&assertion.restrictions, &fields.rdr_pk)?;
    orbis_zk_ticket_core::verify_ticket_evidence::<authn::endpoints::pre::PreEndpoint>(
        bulletin,
        verifier,
        object_id,
        ring_id,
        fields,
        &assertion.evidence,
        assertion.restrictions.clone(),
        current_time,
    )
    .await
}

/// Whether `object_id`'s registered `ZkTicketAuth` demands a ticket on
/// *every* request, not just ones that happen to present one -- see
/// `ZkTicketAuth::require_ticket_and_acp`'s own doc comment. Called at every call
/// site that also runs the ordinary (no-ticket) ACP check
/// (`authenticate_pre_request`, `handle_reencrypt_request`,
/// `check_share_access`), so `require_ticket_and_acp=true` can't be bypassed by a
/// request that simply omits `zk_ticket_assertion`. Mirrors Sign's
/// identical `sign_target_requires_ticket`.
pub async fn pre_target_requires_ticket(
    zk_ticket_enabled: bool,
    bulletin: &(dyn Bulletin + Send + Sync),
    object_id: &str,
) -> Result<bool> {
    if !zk_ticket_enabled {
        return Ok(false);
    }
    orbis_zk_ticket_core::target_requires_ticket(bulletin, object_id)
        .await
        .map_err(PreError::Storage)
}

/// Hex-decodes and deserializes the ring public key.
///
/// Returns both the raw bytes (for forwarding to peers) and the deserialized key.
pub fn decode_ring_pk(ring_pk_hex: &str) -> Result<(Vec<u8>, G1Affine)> {
    let ring_pk_bytes = hex::decode(ring_pk_hex)
        .map_err(|e| PreError::InvalidInput(format!("Invalid ring_pk hex encoding: {}", e)))?;

    let ring_pk = G1Affine::from_bytes(&ring_pk_bytes)
        .map_err(|e| PreError::Deserialization(format!("Failed to deserialize ring_pk: {}", e)))?;

    Ok((ring_pk_bytes, ring_pk))
}

/// Deserializes a `Secret` from the raw document JSON stored in a `DocumentPayload`.
pub fn deserialize_secret(document_json: &str) -> Result<Secret> {
    serde_json::from_slice(document_json.as_bytes())
        .map_err(|e| PreError::Deserialization(format!("Failed to deserialize secret: {}", e)))
}

/// Rebuilds the PET tag binding a `requires_pet` ring's encryptor folded into
/// the payload's own encryption proof (see [`PetTagBinding`]'s doc comment)
/// — `None` when the document
/// carries no tag at all (an ordinary, non-PET-gated document). Errors if the
/// document has a tag but no `pet_pk_hex` was supplied: an inconsistent
/// ring/document state must never silently verify against a mismatched or
/// absent binding. Shared with `pet::v0::coordinator::verification`'s own
/// `build_ciphertext_context`, mirroring how `check_document_id_binding` is
/// already reused across both modules.
pub(crate) fn build_pet_tag_binding(
    document: &DocumentPayload,
    pet_pk_hex: Option<&str>,
) -> Result<Option<PetTagBinding>> {
    let Some(tag_json) = document.pet_tag.as_deref() else {
        return Ok(None);
    };
    let pet_pk_hex = pet_pk_hex.ok_or_else(|| {
        PreError::InvalidState(
            "document has a PET tag but the ring has no PET checking key".to_string(),
        )
    })?;
    let tag = PetTag::try_from(tag_json.to_string())
        .map_err(|e| PreError::Deserialization(format!("Failed to deserialize PET tag: {}", e)))?;
    let pet_pk = hex::decode(pet_pk_hex)
        .map_err(|e| PreError::InvalidInput(format!("Invalid pet_pk hex encoding: {}", e)))?;
    Ok(Some(PetTagBinding {
        ring_id: document.ring_id.clone(),
        pet_pk,
        ephemeral_point: tag.ephemeral_point,
        masked_fingerprint: tag.masked_fingerprint,
    }))
}

/// Rebuilds the [`CiphertextContext`] that the encryptor bound into the
/// encryption proof: the ring key, the policy fields from the resolved on-chain
/// (or inline, id-checked) document, the reader-supplied `salt`, and (for a
/// `requires_pet` ring) the document's PET tag binding — see
/// [`build_pet_tag_binding`].
pub fn build_ciphertext_context(
    ring_pk_hex: &str,
    document: &DocumentPayload,
    salt: Option<&str>,
    pet_pk_hex: Option<&str>,
) -> Result<CiphertextContext> {
    let ring_pk = hex::decode(ring_pk_hex)
        .map_err(|e| PreError::InvalidInput(format!("Invalid ring_pk hex encoding: {}", e)))?;
    let pet_tag = build_pet_tag_binding(document, pet_pk_hex)?;
    Ok(CiphertextContext {
        ring_pk,
        policy_id: document.policy_id.clone(),
        resource: document.resource.clone(),
        permission: document.permission.clone(),
        tier: document.tier.clone(),
        timestamp: document.timestamp,
        salt: salt.map(str::to_string),
        pet_tag,
    })
}

/// Rebuilds the [`ReaderAuthorizationContext`] the client's
/// `sign_reader_authorization` call bound its signature to, from
/// already-authenticated/already-resolved inputs only — this function does no
/// I/O of its own.
///
/// `token.jwt_id` must be non-empty: there is no legacy tolerance for a token
/// minted before `jti` existed, since a request-unbound signature is exactly
/// the vulnerability this context exists to close.
///
/// `is_ticket_authenticated` must be `true` iff `token` came from
/// `verify_ticket_evidence`'s ZK ticket branch, not the ordinary JWT path.
/// A ticket-derived `BearerToken::issued_time` is this *server's* wall-clock
/// arrival time (`verify_ticket_auth` sets it to the `current_time` the
/// caller was processing the request at — see `orbis_zk_ticket_core`'s own
/// doc comment), which the client signing `sign_reader_authorization` has no
/// way to predict before sending the request — unlike every other
/// ticket-derived field here (`jwt_id`/`jwt_expiration_time`/`jwt_issuer`/
/// `resolved_actor` all come straight from the ticket's own
/// `nonce`/`redemption_deadline`/`ticket_id`, which Bob already knows). So
/// for a ticket-authenticated request this binds a fixed `0` instead of
/// `token.issued_time` — freshness still comes from `jwt_expiration_time`
/// (the ticket's `redemption_deadline`) and `jwt_id` (the ticket's `nonce`),
/// both already bound here; this field was only ever doing transcript
/// domain-separation, not freshness, in the ticket path.
#[allow(clippy::too_many_arguments)]
pub fn build_reader_authorization_context(
    chain_id: String,
    ring_pk_hex: &str,
    token: &BearerToken<PreClaims>,
    is_ticket_authenticated: bool,
    resolved_actor: &str,
    object_id: &str,
    rdr_pk_bytes: &[u8],
    derivation: Option<Vec<u8>>,
    salt: Option<String>,
    valid_window: Option<ValidWindow>,
    audit_target_object_id: Option<String>,
) -> Result<ReaderAuthorizationContext> {
    if token.jwt_id.is_empty() {
        return Err(PreError::Unauthorized(
            "JWT carries no jti; cannot bind a reader-authorization signature".to_string(),
        ));
    }
    let ring_pk = hex::decode(ring_pk_hex)
        .map_err(|e| PreError::InvalidInput(format!("Invalid ring_pk hex encoding: {}", e)))?;

    Ok(ReaderAuthorizationContext {
        chain_id,
        ring_pk,
        jwt_issuer: token.issuer_id.clone(),
        jwt_subject: token.subject_id.clone(),
        resolved_actor: resolved_actor.to_string(),
        jwt_id: token.jwt_id.clone(),
        jwt_issued_time: if is_ticket_authenticated {
            0
        } else {
            token.issued_time
        },
        jwt_expiration_time: token.expiration_time,
        jwt_not_before: token.not_before,
        object_id: object_id.to_string(),
        recipient_pk: rdr_pk_bytes.to_vec(),
        derivation,
        salt,
        valid_window: valid_window.map(|w| ValidWindowBinding {
            start: w.start,
            end: w.end,
        }),
        audit_target_object_id,
    })
}

/// Verifies that the stored encryption proof binds the ciphertext (`secret`) to
/// `context` — the exact `(ring_pk, policy fields, salt)` tuple and the exact
/// `(nonce, ciphertext)`. A tamper in any of those fails here.
pub fn verify_encryption_binding(
    context: &CiphertextContext,
    secret: &Secret,
    proof_str: String,
) -> Result<()> {
    let proof: EncryptionProof = EncryptionProof::try_from(proof_str).map_err(|e| {
        PreError::Deserialization(format!("Failed to deserialize encryption proof: {}", e))
    })?;

    ThresholdDealerNode::verify_encryption(&proof, context, secret)
        .map_err(|e| PreError::Crypto(format!("Policy binding verification failed: {}", e)))
}

/// Store a received response (called by protocol handler)
///
/// The response is only accepted if the authenticated `sender_peer_id` is in the
/// expected responder set (established at init time). This rejects both unknown peers
/// and duplicate responses from the same peer. Fake `from_node_id` values are caught
/// downstream by crypto verification (`dealer.verify()`).
pub async fn store_response(
    protocol_version: u64,
    message: PreMessage,
    sender_peer_id: &PeerId,
    pre_response_state: &Arc<PreResponseManager>,
) -> bool {
    let request_id = message.request_id().to_string();

    tracing::debug!(
        request_id = %request_id,
        from_node_id = ?message.sender_node_id(),
        sender_peer = %hex::encode(sender_peer_id.as_bytes()),
        "PRE Coordinator: Storing response"
    );

    pre_response_state
        .store_response_for_version(
            protocol_version,
            &request_id,
            message,
            sender_peer_id.as_bytes(),
        )
        .await
        == ResponseStoreOutcome::Stored
}

/// A named request always runs PET. General access uses the existing read_all
/// privilege on the same immutable document; the normal read check is mandatory.
pub(crate) async fn requires_pet(
    authz: &(dyn Authz + Send + Sync),
    ring: &RingPayload,
    document: &DocumentPayload,
    object_id: &str,
    actor: &str,
    window: Option<ValidWindow>,
    target: Option<&str>,
) -> Result<bool> {
    if !ring.requires_pet {
        return Ok(false);
    }
    if target.is_some() {
        return Ok(true);
    }
    let request = AccessCheckRequest::new(
        document.policy_id.clone(),
        document.resource.clone(),
        object_id.into(),
        "read_all".into(),
        document.tier.clone(),
        document.timestamp,
        window,
    )
    .to_bytes()
    .map_err(|e| PreError::AuthZ(e.to_string()))?;
    Ok(!authz
        .check(request, actor)
        .await
        .map_err(|e| PreError::AuthZ(e.to_string()))?)
}

/// Recheck the grant for this release mode and the document permission
/// before computing a share.
///
/// Ticket-authenticated requests normally never run ACP at all -- same
/// skip as `authorize_pre_request`'s and `handle_reencrypt_request`'s own
/// identical guards around their `check_policy_access` calls, unless the
/// ticket's own registered `ZkTicketAuth.require_ticket_and_acp` is set, in which
/// case `secondary_actor` is `Some` and this function additionally checks
/// ACP against that second, real identity -- see `secondary_actor`'s own
/// doc comment below. This is a fourth, independent call site the other
/// two didn't cover: a real gap, found via `zk_ticket_pre_scenario.rs`
/// actually running this path end to end against a 3-node cluster (a
/// single-node/local-only run never reaches the inter-node share-request
/// path this guards). The PET-required re-check above is unaffected
/// either way, matching the other two call sites' own doc comments on
/// why.
///
/// Deliberately the one shared place the `TicketSpendCache` reservation
/// lives, rather than duplicated at this function's own two call sites
/// (`coordinator::initiator.rs`'s leader-local path,
/// `coordinator::handlers.rs`'s peer-response path): this is the single
/// choke point every PRE share -- local or network -- passes through
/// right before it's computed, found by tracing where PRE's
/// leader-local-contribution shortcut (`compute_local_reencryption_share`,
/// which has no authorization of its own at all) actually gets checked
/// at all. Putting the reservation anywhere else risked silently missing
/// one of the two call sites, exactly the mistake almost made while
/// building this.
#[allow(clippy::too_many_arguments)]
pub(super) async fn check_share_access(
    authz: &(dyn Authz + Send + Sync),
    zk_ticket_enabled: bool,
    bulletin: &(dyn Bulletin + Send + Sync),
    ring: &RingPayload,
    document: &DocumentPayload,
    ctx: &super::messages::PreRequestContext,
    actor: &str,
    ticket_spend_cache: &orbis_zk_ticket_core::TicketSpendCache,
    // `Some` only for a `require_ticket_and_acp=true` ticket whose secondary identity
    // was already independently resolved and verified by the caller — see
    // this function's own doc comment above. `None` for every other case,
    // ticketed or not.
    secondary_actor: Option<&str>,
) -> Result<()> {
    if ring.requires_pet {
        if let Some(target) = ctx.audit_target_object_id.as_deref() {
            if ctx.pet_evidence.is_none() {
                return Err(PreError::Unauthorized("missing PET evidence".into()));
            }
            crate::pet::v0::coordinator::verification::check_pet_permission(
                authz,
                document,
                target,
                actor,
                ctx.valid_window.clone(),
            )
            .await
            .map_err(PreError::from)?;
        } else if requires_pet(
            authz,
            ring,
            document,
            &ctx.object_id,
            actor,
            ctx.valid_window.clone(),
            None,
        )
        .await?
        {
            return Err(PreError::Unauthorized(
                "PET exemption is no longer authorized".into(),
            ));
        }
    }
    match &ctx.zk_ticket_assertion {
        None => {
            // Independently re-verified here too, same reasoning as the
            // other two call sites' identical guard: `require_ticket_and_acp=true`
            // must make a ticket mandatory for this object, not merely an
            // extra check on redemptions that already carry one.
            if pre_target_requires_ticket(zk_ticket_enabled, bulletin, &ctx.object_id).await? {
                return Err(PreError::Unauthorized(
                    "this object's registered zk_ticket_auth requires a ticket for every \
                     request (require_ticket_and_acp=true)"
                        .to_string(),
                ));
            }
            check_policy_access(
                authz,
                document,
                &ctx.object_id,
                actor,
                ctx.valid_window.clone(),
            )
            .await?;
        }
        Some(ticket) => {
            // When the registered `ZkTicketAuth` demands it (see
            // `ZkTicketAuth::require_ticket_and_acp`'s doc comment), the ticket alone
            // no longer suffices: a second, independently resolved real
            // identity must also hold the normal ACP grant, checked here
            // exactly as the no-ticket branch above checks the primary
            // one.
            if let Some(secondary_actor) = secondary_actor {
                check_policy_access(
                    authz,
                    document,
                    &ctx.object_id,
                    secondary_actor,
                    ctx.valid_window.clone(),
                )
                .await?;
            }
            // the digest is the live `rdr_pk`'s own hash, not `object_id`
            // (already proof-bound, can't legitimately vary) and not a pinned
            // `allowed_reader_pubkey` (`check_reader_pubkey_restriction`
            // already enforces, earlier in the request's lifecycle, that one
            // matches `rdr_pk` whenever it's set, so hashing `rdr_pk` covers
            // both the pinned and unconstrained cases identically): unlike Sign's
            // `message`, PRE's `rdr_pk` is never bound into the proof at all
            // (`PreEndpoint::request_binding` returns empty --
            // `ReaderAuthorizationSignature` already covers `object_id`, see
            // that trait impl's own doc comment), so without this, the same
            // ticket could be freely redeemed toward any number of different
            // reader keys. A retry that happens to reuse the identical
            // `rdr_pk` resumes idempotently; any other `rdr_pk` is a competing
            // redemption and is rejected here, before this node computes
            // anything.
            ticket_spend_cache
                .reserve(
                    &hex::encode(&ticket.evidence.ticket_id),
                    &hex::encode(Sha256::digest(&ctx.rdr_pk_bytes)),
                    ticket.evidence.redemption_deadline,
                )
                .await
                .map_err(|e| PreError::Unauthorized(e.to_string()))?;
        }
    }
    Ok(())
}

/// PET exemption never exempts the document's tag-knowledge proof.
pub(crate) fn verify_tag_binding(
    context: &CiphertextContext,
    secret: &Secret,
    document: &DocumentPayload,
) -> Result<()> {
    use crypto::r#trait::{Pet, PetTag, TagKnowledgeProof};
    let binding = context.pet_tag.as_ref().ok_or_else(|| {
        PreError::InvalidInput("PET ring document is missing its ownership tag".into())
    })?;
    let tag = PetTag {
        ephemeral_point: binding.ephemeral_point.clone(),
        masked_fingerprint: binding.masked_fingerprint.clone(),
    };
    let proof = TagKnowledgeProof::try_from(
        document
            .pet_tag_proof
            .clone()
            .ok_or_else(|| PreError::InvalidInput("missing tag proof".into()))?,
    )
    .map_err(|e| PreError::Deserialization(e.to_string()))?;
    let payload = EncryptionProof::try_from(document.proof.clone())
        .map_err(|e| PreError::Deserialization(e.to_string()))?;
    let digest = crypto::pet_context::tag_proof_digest(
        &tag.ephemeral_point,
        &tag.masked_fingerprint,
        &binding.pet_pk,
        &binding.ring_id,
        context,
        secret,
        &payload,
    );
    crypto::PetImpl::verify_tag_knowledge(&tag, &proof, &digest)
        .map_err(|e| PreError::Crypto(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ScopedAuthz {
        read: bool,
        all: std::sync::atomic::AtomicBool,
        expected: AccessCheckRequest,
    }
    #[async_trait::async_trait]
    impl Authz for ScopedAuthz {
        async fn check(&self, bytes: Vec<u8>, actor: &str) -> authz::error::Result<bool> {
            assert_eq!(actor, "reader");
            let request = AccessCheckRequest::from_bytes(&bytes)?;
            let mut expected = self.expected.clone();
            expected.permission = request.permission.clone();
            assert_eq!(bytes, expected.to_bytes()?);
            Ok(match request.permission.as_str() {
                "read" => self.read,
                "read_all" => self.all.load(std::sync::atomic::Ordering::SeqCst),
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
    #[tokio::test]
    async fn pet_exemption_uses_current_exact_object_permission_without_mutating_document() {
        let mut document = document_b();
        document.permission = "read".into();
        let id = object_id_for(&document);
        let window = Some(ValidWindow { start: 10, end: 20 });
        let authz = ScopedAuthz {
            read: true,
            all: std::sync::atomic::AtomicBool::new(true),
            expected: AccessCheckRequest::new(
                document.policy_id.clone(),
                document.resource.clone(),
                id.clone(),
                "read".into(),
                document.tier.clone(),
                document.timestamp,
                window.clone(),
            ),
        };
        let ring = RingPayload {
            requires_pet: true,
            ..Default::default()
        };
        check_policy_access(&authz, &document, &id, "reader", window.clone())
            .await
            .unwrap();
        assert!(!requires_pet(
            &authz,
            &ring,
            &document,
            &id,
            "reader",
            window.clone(),
            None
        )
        .await
        .unwrap());
        assert!(requires_pet(
            &authz,
            &ring,
            &document,
            &id,
            "reader",
            window.clone(),
            Some("person")
        )
        .await
        .unwrap());
        authz.all.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(requires_pet(
            &authz,
            &ring,
            &document,
            &id,
            "reader",
            window.clone(),
            None
        )
        .await
        .unwrap());
        assert_eq!(object_id_for(&document), id);
        let denied = ScopedAuthz {
            read: false,
            all: std::sync::atomic::AtomicBool::new(true),
            expected: authz.expected,
        };
        assert!(
            check_policy_access(&denied, &document, &id, "reader", window)
                .await
                .is_err()
        );
    }

    /// A well-formed encrypted-`Secret` JSON; `tag` varies the ciphertext bytes.
    fn secret_json(tag: u8) -> String {
        format!(
            r#"{{"enc_cmt":[1,2,3],"encrypted_data":[{tag},{tag},{tag}],"nonce":[0,0,0,0,0,0,0,0,0,0,0,0]}}"#
        )
    }

    /// A well-formed `EncryptionProof` JSON; `tag` varies the scalar bytes.
    fn proof_json(tag: u8) -> String {
        format!(r#"{{"challenge":[{tag}],"response":[{tag}]}}"#)
    }

    fn document_b() -> DocumentPayload {
        DocumentPayload {
            ring_id: "ring-1".to_string(),
            document: secret_json(11),
            proof: proof_json(22),
            policy_id: "policy-b".to_string(),
            resource: "document".to_string(),
            permission: "read".to_string(),
            tier: Some("gold".to_string()),
            timestamp: Some(1_700_000_000),
            pet_tag: None,
            pet_tag_proof: None,
        }
    }

    fn object_id_for(document: &DocumentPayload) -> String {
        generate_document_id(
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
        .expect("well-formed test document")
    }

    #[test]
    fn check_document_id_binding_accepts_matching_document() {
        let document = document_b();
        let object_id = object_id_for(&document);
        assert!(check_document_id_binding(&object_id, &document).is_ok());
    }

    #[test]
    fn check_document_id_binding_rejects_tampered_fields() {
        let object_id = object_id_for(&document_b());

        let mutations: Vec<(&str, Box<dyn Fn(&mut DocumentPayload)>)> = vec![
            (
                "ring_id",
                Box::new(|d: &mut DocumentPayload| d.ring_id = "ring-2".to_string()),
            ),
            (
                "document",
                Box::new(|d: &mut DocumentPayload| d.document = secret_json(99)),
            ),
            (
                "proof",
                Box::new(|d: &mut DocumentPayload| d.proof = proof_json(99)),
            ),
            (
                "policy_id",
                Box::new(|d: &mut DocumentPayload| d.policy_id = "policy-attacker".to_string()),
            ),
            (
                "resource",
                Box::new(|d: &mut DocumentPayload| d.resource = "other-resource".to_string()),
            ),
            (
                "permission",
                Box::new(|d: &mut DocumentPayload| d.permission = "write".to_string()),
            ),
            (
                "tier",
                Box::new(|d: &mut DocumentPayload| d.tier = Some("silver".to_string())),
            ),
            (
                "timestamp",
                Box::new(|d: &mut DocumentPayload| d.timestamp = Some(1)),
            ),
            (
                "pet_tag+pet_tag_proof",
                Box::new(|d: &mut DocumentPayload| {
                    d.pet_tag =
                        Some(r#"{"ephemeral_point":[1],"masked_fingerprint":[2]}"#.to_string());
                    d.pet_tag_proof = Some(r#"{"challenge":[3],"response":[4]}"#.to_string());
                }),
            ),
        ];

        for (field, mutate) in mutations {
            let mut tampered = document_b();
            mutate(&mut tampered);
            assert!(
                matches!(
                    check_document_id_binding(&object_id, &tampered),
                    Err(PreError::Unauthorized(_))
                ),
                "tampering '{field}' should have been rejected"
            );
        }
    }

    /// Regression test for the confused-deputy scenario found while designing this feature:
    /// an attacker who is genuinely authorized for `object_id = B` cannot get a *different*,
    /// honestly-generated document C's ciphertext/proof re-encrypted by pairing them with `B`.
    /// `object_id` commits to every field of the document (including the ciphertext and proof),
    /// so C's fields can never hash to B's object_id.
    #[test]
    fn check_document_id_binding_rejects_a_different_honest_document_under_the_wrong_object_id() {
        let object_id_b = object_id_for(&document_b());

        let document_c = DocumentPayload {
            ring_id: "ring-1".to_string(),
            document: secret_json(33),
            proof: proof_json(44),
            policy_id: "policy-b".to_string(),
            resource: "document".to_string(),
            permission: "read".to_string(),
            tier: Some("gold".to_string()),
            timestamp: Some(1_700_000_000),
            pet_tag: None,
            pet_tag_proof: None,
        };
        // document_c is itself internally valid for its own object_id...
        assert!(check_document_id_binding(&object_id_for(&document_c), &document_c).is_ok());
        // ...but cannot be smuggled in under B's object_id.
        assert!(matches!(
            check_document_id_binding(&object_id_b, &document_c),
            Err(PreError::Unauthorized(_))
        ));
    }
}

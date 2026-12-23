use super::PreCoordinator;
use crate::constants::{JWT_CLOCK_SKEW_LEEWAY_SECS, MAX_JWT_BYTES, MAX_TOKEN_LIFETIME_SECS};
use crate::helpers::auth::request_actor;
use crate::pre::v0::error::{PreError, Result};
use crate::pre::v0::helpers::{
    build_ciphertext_context, build_reader_authorization_context, check_policy_access,
    decode_ring_pk, deserialize_secret, pre_target_requires_ticket,
    resolve_document_and_ring_payloads, resolve_pre_zk_ticket, verify_encryption_binding,
};
use crate::pre::v0::messages::{PreMessage, PreRequestContext, ReencryptRequest};
use crate::reporting::v0::types::{
    ring_state_sha256, PreReencryptResponseStatement, ReportedDocumentEvidence,
    PRE_REENCRYPT_RESPONSE_DOMAIN,
};
use crate::reporting::v0::{
    report_unauthorized_relay, validate_relay_request_binding, RelayRequestBinding,
    RelayRequestTimestampBinding,
};
use crate::ring_state::RingShareBundle;
use authn::endpoints::pre::PreClaims;
use authn::BearerToken;
use authz::request::AccessCheckRequest;
use common::blockchain::sign_node_message_with_hex_key;
use crypto::r#trait::{
    CryptoDeserialize, CryptoSerialize, DistKeyShare, Dkg, PriShare, PubShare, ReencryptReply,
    Secret, ThresholdDealer,
};
use crypto::{GroupAffine as G1Affine, ScalarField as Fr};
use crypto::{PolynomialCommitmentImpl, PubPolyImpl, SigShareInner, SignImpl, SignaturePoint};
use std::time::{SystemTime, UNIX_EPOCH};

use super::stored_delivery;
impl<D, T> PreCoordinator<D, T>
where
    D: Dkg<
            ShareValue = Fr,
            PublicKey = G1Affine,
            PolynomialCommitment = PolynomialCommitmentImpl,
            PubPoly = PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
    T: ThresholdDealer<
            ShareValue = Fr,
            PublicKey = G1Affine,
            DistKeyShare = DistKeyShare<Fr>,
            Secret = Secret,
            ReencryptReply = ReencryptReply<Fr, G1Affine>,
            PubPoly = D::PubPoly,
        > + Send
        + Sync
        + 'static,
    SignImpl: crypto::r#trait::ThresholdSigner<
            ShareValue = Fr,
            PublicKey = G1Affine,
            DistKeyShare = DistKeyShare<Fr>,
            PubPoly = PubPolyImpl,
            Signature = SignaturePoint,
            SigShare = PubShare<SigShareInner>,
        > + Send
        + Sync
        + 'static,
{
    /// Handle an incoming PRE message
    ///
    /// Routes the message to the appropriate handler based on message type.
    pub async fn handle_message(&self, message: PreMessage) -> Result<Option<PreMessage>> {
        match message {
            PreMessage::ReencryptRequest(req) => {
                tracing::info!(
                    request_id = %req.request_id,
                    from_node_id = req.from_node_id,
                    "PRE Coordinator: Received ReencryptRequest"
                );
                // Note: from_node_id is not validated here (initiator may not be in ring).
                self.handle_reencrypt_request(*req).await
            }
            PreMessage::ReencryptResponse { .. } => {
                tracing::debug!(
                    request_id = %message.request_id(),
                    "PRE Coordinator: Received ReencryptResponse"
                );
                // Responses are collected by initiate_reencryption, not here
                Ok(None)
            }
            PreMessage::ReencryptStored(_) => {
                tracing::debug!(
                    request_id = %message.request_id(),
                    "PRE Coordinator: Received ReencryptStored"
                );
                // Like ReencryptResponse, acks are captured by `try_store_response`
                // before `handle_message` is ever called, then collected by
                // `initiate_reencryption` — this arm only exists so `PreMessage` stays
                // exhaustively matched (and as a safety net if that capture is ever
                // bypassed).
                Ok(None)
            }
            PreMessage::Error { request_id, error } => {
                tracing::error!(
                    request_id = %request_id,
                    error = %error,
                    "PRE Coordinator: Received error"
                );
                Ok(None)
            }
        }
    }

    /// Attribute the relaying node for a request that failed either the ACP re-check or the
    /// PET admission check — both share this exact same attribution logic, since the relay
    /// statement binds to the request itself, not to which check rejected it. Best-effort:
    /// does nothing when the request carried no relay statement, and only logs (never fails
    /// the request) when the statement doesn't bind to it.
    async fn report_relay_if_bound(
        &self,
        request_id: &str,
        ctx: &PreRequestContext,
        binding: RelayRequestBinding,
        current_time: u64,
        document_evidence: Option<ReportedDocumentEvidence>,
        checked_at_permission: Vec<u8>,
    ) {
        let Some(statement) = ctx.relay_statement.as_ref() else {
            return;
        };
        match validate_relay_request_binding(statement, binding) {
            Ok(()) => {
                report_unauthorized_relay::<D, SignImpl>(
                    self.app_state.clone(),
                    self.routes,
                    statement.clone(),
                    ctx.relay_signature.clone(),
                    current_time,
                    document_evidence,
                    checked_at_permission,
                )
                .await;
            }
            Err(error) => {
                tracing::warn!(
                    request_id = %request_id,
                    %error,
                    "Skipping unauthorized_request report: relay statement is not bound to failed PRE request"
                );
            }
        }
    }

    /// Handle a reencryption request (responder side)
    async fn handle_reencrypt_request(&self, req: ReencryptRequest) -> Result<Option<PreMessage>> {
        let ReencryptRequest {
            request_id,
            from_node_id,
            context: ctx,
        } = req;
        // Get current timestamp (needed for both auth and response)
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| PreError::Generic(format!("Failed to get timestamp: {}", e)))?
            .as_secs();

        // Independently re-verified here regardless of method — never trust the
        // leader's word that authentication already passed. A ticket-authenticated
        // request independently re-verifies the proof itself from this node's own
        // bulletin read too, rather than trusting the leader's claim that it
        // already passed.
        let fields = authn::endpoints::pre::PreFields {
            object_id: ctx.object_id.clone(),
            rdr_pk: ctx.rdr_pk_bytes.clone(),
            derivation: ctx.derivation.clone(),
            salt: ctx.salt.clone(),
        };

        // When the caller supplied the document inline (ctx.document), it's used directly and
        // independently re-verified against object_id here — this node does not trust that the
        // relay/leader already checked it. Otherwise this reads from the bulletin exactly as
        // before. Read before the auth dispatch below (unlike Sign's two-stage pipeline, this
        // single-round function needs it either way, so a ticket-authenticated request's own
        // need for the ring id is covered by this one read, not a second one).
        let (document_payload, ring_payload) = resolve_document_and_ring_payloads(
            &*self.app_state.bulletin,
            &ctx.object_id,
            self.routes.version,
            ctx.document.clone(),
        )
        .await?;

        let zk_ticket_resolution = if let Some(ticket) = &ctx.zk_ticket_assertion {
            Some(
                resolve_pre_zk_ticket(
                    self.app_state.zk_ticket_enabled,
                    &*self.app_state.bulletin,
                    &*self.app_state.zk_ticket_verifier,
                    &ctx.object_id,
                    &document_payload.ring_id,
                    &fields,
                    ticket,
                    current_time,
                )
                .await,
            )
        } else {
            None
        };
        let require_ticket_and_acp =
            matches!(&zk_ticket_resolution, Some(Ok(r)) if r.require_ticket_and_acp);
        let zk_ticket_result = zk_ticket_resolution.map(|r| r.map(|r| r.token));
        let token: BearerToken<PreClaims> =
            crate::helpers::auth::resolve_request_auth::<authn::endpoints::pre::PreEndpoint>(
                &fields,
                zk_ticket_result,
                ctx.token_string.as_deref(),
                ctx.webauthn_assertion.as_ref(),
                self.app_state.webauthn_rp_id.as_deref(),
                self.app_state.webauthn_origin.as_deref(),
                ctx.email_assertion.as_ref(),
                self.app_state.email_authenticator.as_deref(),
                self.app_state.email_dns_cache.as_deref(),
                current_time,
                MAX_TOKEN_LIFETIME_SECS,
                MAX_JWT_BYTES,
                JWT_CLOCK_SKEW_LEEWAY_SECS,
            )
            .await
            .map_err(|e| PreError::Unauthorized(e.to_string()))?;

        let document_evidence = ctx.document.as_ref().map(|doc| ReportedDocumentEvidence {
            document: doc.document.clone(),
            proof: doc.proof.clone(),
            policy_id: doc.policy_id.clone(),
            resource: doc.resource.clone(),
            permission: doc.permission.clone(),
            tier: doc.tier.clone(),
            pet_tag: doc.pet_tag.clone(),
            pet_tag_proof: doc.pet_tag_proof.clone(),
        });
        let actor_id = request_actor(&token, ring_payload.trusted_auth_relay_dids.as_deref())
            .map_err(PreError::Unauthorized)?;

        // Note: We do NOT validate from_node_id here because the reencrypt request initiator
        // may not be in the ring (external requesters use node_id=0).

        // Rebuild the context the encryptor bound into the proof (before fields are moved).
        let ciphertext_context = build_ciphertext_context(
            &ring_payload.ring_pk,
            &document_payload,
            ctx.salt.as_deref(),
            ring_payload.pet_pk.as_deref(),
        )?;

        // Rebuild the request-bound transcript the client's `sign_reader_authorization`
        // call signed, independently of whatever the leader/relay claims — this node
        // verifies the reader's signature against its own resolution, never trusting a
        // coordinator-supplied context.
        let reader_auth_context = build_reader_authorization_context(
            self.app_state.bulletin.chain_id(),
            &ring_payload.ring_pk,
            &token,
            ctx.zk_ticket_assertion.is_some(),
            &actor_id,
            &ctx.object_id,
            &ctx.rdr_pk_bytes,
            ctx.derivation.clone(),
            ctx.salt.clone(),
            ctx.valid_window.clone(),
            ctx.audit_target_object_id.clone(),
        )?;

        // Both the ACP re-check below and the PET admission check further down reject on the
        // same request, so a relayer's signed statement binds identically to either failure —
        // built once and reused by `report_relay_if_bound` from whichever branch rejects.
        let relay_binding = RelayRequestBinding {
            ring: ring_payload.clone(),
            ring_id: document_payload.ring_id.clone(),
            protocol_version: self.routes.version,
            chain_id: self.app_state.bulletin.chain_id(),
            request_id: request_id.clone(),
            origin_protocol: "pre".to_string(),
            actor_id: actor_id.clone(),
            object_id: ctx.object_id.clone(),
            user_signed_at: token.issued_time,
            valid_window: ctx.valid_window.clone(),
            timestamp: RelayRequestTimestampBinding::Exact(document_payload.timestamp),
            from_node_id,
            document_inline: document_evidence.is_some(),
        };
        // Same `AccessCheckRequest` shape `check_policy_access` below builds and checks
        // internally — rebuilt here so a relay report (either failure branch below) can
        // capture ACP evidence for the exact permission/subject this responder just checked.
        let checked_at_permission = AccessCheckRequest::new(
            document_payload.policy_id.clone(),
            document_payload.resource.clone(),
            ctx.object_id.clone(),
            document_payload.permission.clone(),
            document_payload.tier.clone(),
            document_payload.timestamp,
            ctx.valid_window.clone(),
        )
        .to_bytes()
        .map_err(|e| PreError::AuthZ(format!("Error formatting access request: {}", e)))?;

        // Ticket-authenticated requests whose registered `ZkTicketAuth` leaves
        // `require_ticket_and_acp` at its default `false` never run ACP at all
        // (deliberate design choice) — the verified ZK proof plus the target's
        // registered `ZkTicketAuth` plus the ticket-possession signature
        // already *is* the complete authorization. A `require_ticket_and_acp=true`
        // ticket additionally needs a second, independently resolved real
        // identity — never trusting the leader's resolution of it either —
        // checked against ACP exactly like the no-ticket branch here, just
        // substituting that secondary identity for the primary one (see
        // `ZkTicketAuth::require_ticket_and_acp`'s doc comment). The PET-required check
        // and reader-authorization signature check further down are
        // unaffected either way.
        let mut secondary_actor_id: Option<String> = None;
        if ctx.zk_ticket_assertion.is_none() {
            // `require_ticket_and_acp=true` must make a ticket mandatory for this
            // object, not merely an extra check on redemptions that
            // already carry one -- checked here too (never trusting that
            // the leader already rejected a ticket-less request), same
            // reasoning as the service layer's identical guard in
            // `authenticate_pre_request`.
            if pre_target_requires_ticket(
                self.app_state.zk_ticket_enabled,
                &*self.app_state.bulletin,
                &ctx.object_id,
            )
            .await?
            {
                return Err(PreError::Unauthorized(
                    "this object's registered zk_ticket_auth requires a ticket for every \
                     request (require_ticket_and_acp=true)"
                        .to_string(),
                ));
            }
            if let Err(error) = check_policy_access(
                &*self.app_state.authz,
                &document_payload,
                &ctx.object_id,
                &actor_id,
                ctx.valid_window.clone(),
            )
            .await
            {
                // A relayed request that fails our ACP re-check is attributable to the relaying node,
                // provided it signed a statement vouching that it forwarded this exact request.
                if let PreError::Unauthorized(_) = &error {
                    self.report_relay_if_bound(
                        &request_id,
                        &ctx,
                        relay_binding.clone(),
                        current_time,
                        document_evidence.clone(),
                        checked_at_permission.clone(),
                    )
                    .await;
                }
                return Err(error);
            }
        } else if require_ticket_and_acp {
            let secondary_token: BearerToken<PreClaims> =
                crate::helpers::auth::resolve_request_auth::<authn::endpoints::pre::PreEndpoint>(
                    &fields,
                    None,
                    ctx.token_string.as_deref(),
                    ctx.webauthn_assertion.as_ref(),
                    self.app_state.webauthn_rp_id.as_deref(),
                    self.app_state.webauthn_origin.as_deref(),
                    ctx.email_assertion.as_ref(),
                    self.app_state.email_authenticator.as_deref(),
                    self.app_state.email_dns_cache.as_deref(),
                    current_time,
                    MAX_TOKEN_LIFETIME_SECS,
                    MAX_JWT_BYTES,
                    JWT_CLOCK_SKEW_LEEWAY_SECS,
                )
                .await
                .map_err(|e| PreError::Unauthorized(e.to_string()))?;
            let resolved_secondary_actor_id = request_actor(
                &secondary_token,
                ring_payload.trusted_auth_relay_dids.as_deref(),
            )
            .map_err(PreError::Unauthorized)?;
            if let Err(error) = check_policy_access(
                &*self.app_state.authz,
                &document_payload,
                &ctx.object_id,
                &resolved_secondary_actor_id,
                ctx.valid_window.clone(),
            )
            .await
            {
                if let PreError::Unauthorized(_) = &error {
                    let secondary_relay_binding = RelayRequestBinding {
                        actor_id: resolved_secondary_actor_id.clone(),
                        user_signed_at: secondary_token.issued_time,
                        ..relay_binding.clone()
                    };
                    self.report_relay_if_bound(
                        &request_id,
                        &ctx,
                        secondary_relay_binding,
                        current_time,
                        document_evidence.clone(),
                        checked_at_permission.clone(),
                    )
                    .await;
                }
                return Err(error);
            }
            secondary_actor_id = Some(resolved_secondary_actor_id);
        }

        // Each responder independently requires either the existing read_all
        // privilege or verified threshold PET evidence; a coordinator cannot
        // choose an exemption. Named requests always run PET.
        let pet_required = crate::pre::v0::helpers::requires_pet(
            &*self.app_state.authz,
            &ring_payload,
            &document_payload,
            &ctx.object_id,
            &actor_id,
            ctx.valid_window.clone(),
            ctx.audit_target_object_id.as_deref(),
        )
        .await?;
        if pet_required {
            let audit_target_object_id = ctx.audit_target_object_id.clone().ok_or_else(|| {
                PreError::Unauthorized(
                    "ring requires PET but the request carried no audit_target_object_id"
                        .to_string(),
                )
            })?;
            let pet_evidence = ctx.pet_evidence.clone().ok_or_else(|| {
                PreError::Unauthorized(
                    "ring requires PET but the request carried no pet_evidence".to_string(),
                )
            })?;
            let pet_coordinator =
                crate::pet::v0::coordinator::PetCoordinator::<D, crypto::PetImpl>::with_routes(
                    self.app_state.clone(),
                    self.routes,
                );
            if let Err(error) = pet_coordinator
                .verify_pet_admission(
                    &document_payload,
                    ctx.salt.as_deref(),
                    &ctx.object_id,
                    document_evidence.clone(),
                    &audit_target_object_id,
                    &actor_id,
                    ctx.valid_window.clone(),
                    &ring_payload,
                    &pet_evidence,
                )
                .await
                .map_err(PreError::from)
            {
                // A relayed request whose PET admission fails is attributable to the relaying
                // node exactly like an ACP failure above, provided it signed a statement
                // vouching that it forwarded this exact request. A node has no way to guess a
                // matching tag, so a relay that keeps forwarding PET-failing requests for a
                // `requires_pet` ring is misbehaving in exactly the same way as one that
                // forwards ACP-failing ones.
                if let PreError::Unauthorized(_) = &error {
                    self.report_relay_if_bound(
                        &request_id,
                        &ctx,
                        relay_binding.clone(),
                        current_time,
                        document_evidence.clone(),
                        checked_at_permission.clone(),
                    )
                    .await;
                }
                return Err(error);
            }
        }

        // Deserialize the reader public key once here so it's available both for
        // the fail-fast signature check immediately below and the reencryption
        // call further down.
        let rdr_pk = <D::PublicKey>::from_bytes(&ctx.rdr_pk_bytes[..]).map_err(|e| {
            PreError::Deserialization(format!("Failed to deserialize reader public key: {}", e))
        })?;

        // Verify the reader-authorization signature before the JTI guard below
        // records this token as used. `reencrypt` re-verifies this
        // independently further down (the actual security boundary — every
        // committee member checks it regardless), but checking it here too
        // means a tampered or malformed signature — e.g. from a misbehaving
        // relay forwarding a genuine client JWT alongside a corrupted
        // signature — can't burn the caller's one-time JWT on a request that
        // was never going to succeed. Mirrors the service layer's own stage 3
        // ordering (`PreServiceImpl::authorize_pre_request`).
        T::verify_reader_authorization(&rdr_pk, &reader_auth_context, &ctx.rdr_pk_signature)
            .map_err(|e| PreError::Unauthorized(format!("Invalid reader authorization: {}", e)))?;

        // Reject a forwarded JWT this node has already accepted. A responder sees
        // the client token exactly once per PRE, so a duplicate means the leader
        // (or a ring insider) replayed a captured `ReencryptRequest`. Recorded only
        // on this success path — after `check_policy_access` above already passed —
        // rather than right after JWT validation, so an unauthorized caller can't
        // burn capacity in the shared replay cache purely by presenting fresh,
        // never-authorized tokens. A captured request that fails the ACP re-check
        // above stays replayable against this guard, but repeatedly replaying it
        // can't spam the unauthorized-relay report either: `report_unauthorized_relay`
        // checks Vera's `accepted_report_session` first and skips a signing round
        // for an incident already accepted on-chain. Skipped for a ticket-authenticated
        // request: its single-use enforcement is the separate `TicketSpendCache`,
        // wired into `check_share_access` below — not this JWT-specific one —
        // same reasoning as the ACP skip above.
        if ctx.zk_ticket_assertion.is_none() {
            self.app_state
                .jti_guard
                .check_and_record(
                    &token.jwt_id,
                    token.expiration_time,
                    "pre_reencrypt_request",
                )
                .await
                .map_err(|e| PreError::Unauthorized(e.to_string()))?;
        }

        // 1. Deserialize the secret
        let secret = deserialize_secret(&document_payload.document)?;

        // 2. Deserialize ring public key to get the storage key
        let (_, ring_pk) = decode_ring_pk(&ring_payload.ring_pk)?;

        // 3. Load share bundle from local storage (single encrypted entry = atomic share+poly)
        let bundle = RingShareBundle::load(&self.app_state.local_storage, &ring_pk)
            .map_err(|e| PreError::Storage(format!("Failed to load share bundle: {}", e)))?;

        // Reject up front if our committed generation doesn't match what the coordinator
        // pinned this request to — releasing a share from the wrong generation would only
        // fail later, at decrypt time, for the reader. See `PreRequestContext::pinned_public_polynomial`.
        if bundle.public_polynomial != ctx.pinned_public_polynomial {
            return Err(PreError::PinnedGenerationMismatch {
                expected: ctx.pinned_public_polynomial.clone(),
                actual: bundle.public_polynomial.clone(),
            });
        }

        // 4. Deserialize final share from bundle
        let pri_share: PriShare<D::ShareValue> = PriShare::from_bytes(&bundle.share_bytes)
            .map_err(|e| {
                PreError::Deserialization(format!("Failed to deserialize final share: {}", e))
            })?;
        let node_id = pri_share.i;

        // 5. Create distributed key share
        let dist_key_share = DistKeyShare { pri_share };

        // 6. Perform reencryption
        let dealer = T::new();
        // Check permission binding - verify proof before re-encryption
        verify_encryption_binding(&ciphertext_context, &secret, document_payload.proof.clone())?;
        if ring_payload.requires_pet {
            crate::pre::v0::helpers::verify_tag_binding(
                &ciphertext_context,
                &secret,
                &document_payload,
            )?;
        }
        crate::pre::v0::helpers::check_share_access(
            &*self.app_state.authz,
            self.app_state.zk_ticket_enabled,
            &*self.app_state.bulletin,
            &ring_payload,
            &document_payload,
            &ctx,
            &actor_id,
            &self.app_state.ticket_spend_cache,
            secondary_actor_id.as_deref(),
        )
        .await?;
        let reply = dealer
            .reencrypt(
                &dist_key_share,
                &secret,
                &rdr_pk,
                &reader_auth_context,
                &ctx.rdr_pk_signature,
            )
            .map_err(|e| PreError::Crypto(format!("Reencryption failed: {}", e)))?;

        // This ring stores shares in Defra instead of returning them directly — build,
        // sign, and upload the envelope, and ack it, rather than steps 7-8 below.
        if let Some(endpoint) =
            stored_delivery::select_pre_share_endpoint(&ring_payload.pre_share_endpoints)
        {
            let ack = stored_delivery::build_and_store_envelope::<D, T>(
                &self.app_state,
                &reply,
                stored_delivery::StoredShareParams {
                    chain_id: self.app_state.bulletin.chain_id(),
                    ring_id: document_payload.ring_id.clone(),
                    ring_pk: ring_payload.ring_pk.clone(),
                    ring_state_sha256: ring_state_sha256(&ring_payload),
                    protocol_version: self.routes.version,
                    request_id: &request_id,
                    object_id: &ctx.object_id,
                    rdr_pk_bytes: &ctx.rdr_pk_bytes,
                    derivation: ctx.derivation.as_deref(),
                    document_inline: document_evidence.is_some(),
                    timestamp: document_payload.timestamp,
                    pinned_public_polynomial: ctx.pinned_public_polynomial.clone(),
                    endpoint,
                },
            )
            .await?;

            tracing::debug!(
                request_id = %request_id,
                to_node_id = from_node_id,
                "PRE Coordinator: Sending ReencryptStored"
            );

            return Ok(Some(PreMessage::ReencryptStored(ack)));
        }

        // 7. Serialize the reply components using trait methods
        let share_bytes = CryptoSerialize::to_bytes(&reply.share.v)
            .map_err(|e| PreError::Serialization(format!("Failed to serialize share: {}", e)))?;

        let challenge_bytes = CryptoSerialize::to_bytes(&reply.challenge).map_err(|e| {
            PreError::Serialization(format!("Failed to serialize challenge: {}", e))
        })?;

        let proof_bytes = CryptoSerialize::to_bytes(&reply.proof)
            .map_err(|e| PreError::Serialization(format!("Failed to serialize proof: {}", e)))?;

        let signed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| PreError::SystemTime(format!("Failed to get timestamp: {}", e)))?
            .as_secs();
        let statement = PreReencryptResponseStatement {
            domain: PRE_REENCRYPT_RESPONSE_DOMAIN.to_string(),
            chain_id: self.app_state.bulletin.chain_id(),
            ring_id: document_payload.ring_id.clone(),
            ring_pk: ring_payload.ring_pk.clone(),
            ring_state_sha256: ring_state_sha256(&ring_payload),
            protocol_version: self.routes.version,
            request_id: request_id.clone(),
            signed_at,
            responder_node_key: self.app_state.node_key.clone(),
            origin_protocol: "pre".to_string(),
            object_id: ctx.object_id.clone(),
            rdr_pk: ctx.rdr_pk_bytes.clone(),
            derivation: ctx.derivation.clone(),
            from_node_id: node_id,
            share: share_bytes.clone(),
            challenge: challenge_bytes.clone(),
            proof: proof_bytes.clone(),
            crypto_backend: T::name(),
            timestamp: document_payload.timestamp,
            document_inline: document_evidence.is_some(),
        };
        let signing_key_hex = stored_delivery::load_node_signing_key_hex(&self.app_state)?;
        let response_signature =
            sign_node_message_with_hex_key(&signing_key_hex, &statement.canonical_bytes())
                .map_err(|e| PreError::Crypto(format!("Failed to sign PRE response: {}", e)))?;

        // 8. Create response message
        let response = PreMessage::ReencryptResponse {
            request_id: request_id.clone(),
            from_node_id: node_id,
            share: share_bytes,
            challenge: challenge_bytes,
            proof: proof_bytes,
            signed_at,
            response_signature,
        };

        tracing::debug!(
            request_id = %request_id,
            to_node_id = from_node_id,
            "PRE Coordinator: Sending ReencryptResponse"
        );

        Ok(Some(response))
    }
}

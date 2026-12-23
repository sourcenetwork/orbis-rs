//! `start_pre`'s request pipeline, broken into named stages, each returning a small
//! state type that only exposes what later stages need:
//!
//!  1. [`PreServiceImpl::authenticate_pre_request`] (**authentication**) — JWT + claims
//!     + reader-key proof-of-possession. No IO.
//!  2. [`PreServiceImpl::resolve_pre_bulletin_state`] (**bulletin reads**) — resolves the
//!     document/ring payloads live from the bulletin.
//!  3. [`PreServiceImpl::authorize_pre_request`] (**policy checks**) — on-chain ACP
//!     check, then reader-authorization signature verification, then single-use JWT
//!     enforcement, then Schnorr ciphertext-binding verification.
//!  4. [`PreServiceImpl::check_pet_if_required`] (**PET check**) — a no-op unless
//!     the ring requires PET, in which case it runs the threshold ownership-tag
//!     check (see `pet::v0`) and rejects the request on a mismatch.
//!  5. [`PreServiceImpl::prepare_pre_relay`] (**relay setup**) — peer resolution, the
//!     signed relay-forwarding statement, and coordinator input assembly.
//!  6. [`PreServiceImpl::coordinate_pre_reencryption`] (**coordination**) — runs the
//!     threshold re-encryption round.
//!  7. [`encode_pre_response`] (**response encoding**) — turns the coordinator's raw
//!     result into the wire response.
//!
//! Security-sensitive ordering preserved from the original monolithic handler: stage 3
//! enforces single-use JWT consumption strictly *after* the ACP policy check and the
//! reader-authorization signature check both succeed (see `record_client_jti_after_acp`'s
//! docs) — swapping that order would let a request ACP was going to reject, or one
//! carrying an invalid signature, still burn the caller's one-time JWT.
//!
//! `start_pre` itself (the thin orchestrator that calls these in order) lives in
//! `super`, alongside `PreServiceImpl`.

use super::*;
use crate::constants::{JWT_CLOCK_SKEW_LEEWAY_SECS, MAX_JWT_BYTES, MAX_TOKEN_LIFETIME_SECS};
use crate::helpers::auth::{client_valid_window, request_actor};
use crate::helpers::jti_replay::record_client_jti_after_acp;
use crate::helpers::node_routes::resolve_and_validate_peer_ids;
use crate::helpers::ring::{resolve_ring_poly_state, RingConfig};
use crate::pre::v0::coordinator::{PreCoordinator, PreReportBinding};
use crate::pre::v0::email_auth;
use crate::pre::v0::helpers::{
    build_ciphertext_context, build_reader_authorization_context, check_policy_access,
    decode_ring_pk, deserialize_secret, pre_target_requires_ticket,
    resolve_document_and_ring_payloads, resolve_pre_zk_ticket, verify_encryption_binding,
};
use crate::pre::v0::messages::PreRequestContext;
use crate::pre::v0::webauthn_auth;
use crate::reporting::v0::types::ReportedDocumentEvidence;
use crate::reporting::v0::{build_signed_relay_statement, RelayStatementInputs};
use authn::endpoints::pre::PreClaims;
use authn::BearerToken;
use authz::request::ValidWindow;
use bulletin::r#trait::{DocumentPayload, RingPayload};
use crypto::context::{CiphertextContext, ReaderAuthorizationContext};
use crypto::r#trait::ReaderAuthorizationSignature;
use orbis_email::EmailEvidence;
use orbis_webauthn::WebAuthnEvidence;

/// Output of stage 1. The parsed inline document (if any) is returned alongside rather
/// than folded into this type, since only stage 2 consumes it.
pub(super) struct AuthenticatedPreRequest {
    token_str: Option<String>,
    webauthn_assertion: Option<WebAuthnEvidence>,
    email_assertion: Option<EmailEvidence>,
    zk_ticket_assertion: Option<orbis_zk_ticket_core::pre_wire::PreTicketAssertionEvidence>,
    /// Independently resolved, real identity `zk_ticket_assertion`'s own
    /// registered `ZkTicketAuth::require_ticket_and_acp` demands alongside it — see
    /// that field's own doc comment for the full design. Mirrors Sign's
    /// identical field of the same name.
    pub(super) secondary_token: Option<BearerToken<PreClaims>>,
    pub(super) token: BearerToken<PreClaims>,
    pub(super) object_id: String,
    rdr_pk: Vec<u8>,
    rdr_pk_signature: ReaderAuthorizationSignature,
    derivation: Option<Vec<u8>>,
    salt: Option<String>,
    valid_window: Option<ValidWindow>,
    /// The ACP object naming the audit target, required (and only enforced)
    /// on a ring that requires PET — see `check_pet_if_required`.
    audit_target_object_id: Option<String>,
}

/// Output of stage 2: the document and ring state this request resolves to, plus the
/// actor derived from the token and the ring's trusted-relay configuration.
pub(super) struct PreBulletinState {
    document_payload: DocumentPayload,
    ring_payload: RingPayload,
    is_inline: bool,
    document_evidence: Option<ReportedDocumentEvidence>,
    actor_id: String,
    /// Mirrors `actor_id`, resolved from `AuthenticatedPreRequest::secondary_token`
    /// the same way — `None` whenever that field is `None`.
    secondary_actor_id: Option<String>,
}

/// Output of stage 3: a request that has passed authentication, bulletin resolution,
/// on-chain policy authorization, single-use JWT enforcement, and Schnorr
/// ciphertext-binding verification. The remaining stages only set up and run the
/// threshold coordination round.
pub(super) struct AuthorizedPreRequest {
    token_str: Option<String>,
    webauthn_assertion: Option<WebAuthnEvidence>,
    email_assertion: Option<EmailEvidence>,
    zk_ticket_assertion: Option<orbis_zk_ticket_core::pre_wire::PreTicketAssertionEvidence>,
    secondary_token: Option<BearerToken<PreClaims>>,
    secondary_actor_id: Option<String>,
    token: BearerToken<PreClaims>,
    object_id: String,
    rdr_pk: Vec<u8>,
    rdr_pk_signature: ReaderAuthorizationSignature,
    derivation: Option<Vec<u8>>,
    salt: Option<String>,
    valid_window: Option<ValidWindow>,
    document_payload: DocumentPayload,
    ring_payload: RingPayload,
    is_inline: bool,
    document_evidence: Option<ReportedDocumentEvidence>,
    actor_id: String,
    pub(super) ciphertext_context: CiphertextContext,
    audit_target_object_id: Option<String>,
    reader_auth_context: ReaderAuthorizationContext,
}

/// Output of stage 4: everything the coordination stage needs to run the threshold
/// round.
pub(super) struct PreRelaySetup {
    request_id: String,
    ring: RingConfig,
    secret_bytes: Vec<u8>,
    ctx: PreRequestContext,
    report_binding: PreReportBinding,
    /// This node's own reader-authorization context, built once in stage 3 for
    /// ingress acceptance — reused by the local-share path in
    /// `PreCoordinator::initiate_reencryption` instead of being independently
    /// re-derived a second time for the same request. Never serialized onto
    /// `PreRequestContext`/the wire; every other node rebuilds its own.
    reader_auth_context: ReaderAuthorizationContext,
    /// Resolved from `AuthorizedPreRequest::secondary_actor_id` — passed
    /// into `PreCoordinator::initiate_reencryption` as a new plain
    /// parameter (never folded into `reader_auth_context`, which is
    /// cryptographically bound into the reader-authorization signature
    /// transcript) for the leader-local path's own `check_share_access`
    /// call, which doesn't independently re-resolve anything — it reuses
    /// this already-authorized context. See
    /// `orbis_zk_ticket_core::ZkTicketAuth::require_ticket_and_acp`'s doc comment.
    secondary_actor_id: Option<String>,
}

/// Rejects an oversized inline document before any JWT or crypto work — mirrors Sign's
/// message-size gate. Redundant with the gRPC transport's
/// `max_decoding_message_size(MAX_PRE_REQUEST_BYTES)` (`runtime.rs`), which already
/// bounds the whole request; this is defense-in-depth so a maximal-but-still-under-that-
/// cap document doesn't spend a JWT signature verification before being rejected.
pub(super) fn validate_pre_request_size(
    request: &Request<StartPreRequest>,
) -> Result<(), PreError> {
    if let Some(document) = request.get_ref().document.as_ref() {
        if document.encrypted_document.len() > crate::constants::MAX_PRE_REQUEST_BYTES {
            return Err(PreError::InvalidInput(format!(
                "Inline document too large: {} bytes exceeds maximum {}",
                document.encrypted_document.len(),
                crate::constants::MAX_PRE_REQUEST_BYTES
            )));
        }
    }
    Ok(())
}

/// Response-encoding stage (6): parses the coordinator's raw result and attaches the
/// verified ciphertext-binding context — for `Direct`, directly on the wire response;
/// for `Stored`, inside the completed `PreShareRetrievalManifest` (see
/// `PreResponse::Stored`'s doc comment for why the coordinator itself can't fill this
/// in: only the *service* layer resolved `ciphertext_context`).
pub(super) fn encode_pre_response(
    result: Vec<u8>,
    ciphertext_context: CiphertextContext,
    created_at: i64,
) -> Result<StartPreResponse, PreError> {
    use crate::pre::v0::coordinator::{
        DirectPreReencryptResponse, PreReencryptResponse, PreResponse,
    };
    use pre_share::{PreShareRetrievalManifest, PRE_SHARE_MANIFEST_VERSION};

    let pre_response: PreResponse = serde_json::from_slice(&result)
        .map_err(|e| PreError::Deserialization(format!("Failed to parse PRE result: {}", e)))?;
    let wire_response = match pre_response {
        PreResponse::Direct { xnc_cmt, secret } => {
            PreReencryptResponse::Direct(Box::new(DirectPreReencryptResponse {
                xnc_cmt,
                secret,
                context: ciphertext_context,
            }))
        }
        PreResponse::Stored(stored) => PreReencryptResponse::Stored {
            manifest: Box::new(PreShareRetrievalManifest {
                manifest_version: PRE_SHARE_MANIFEST_VERSION,
                request_id: stored.request_id,
                ring_id: stored.ring_id,
                ring_pk: stored.ring_pk,
                threshold: stored.threshold,
                total_participants: stored.total_participants,
                pinned_public_polynomial: stored.pinned_public_polynomial,
                rdr_pk_bytes: stored.rdr_pk_bytes,
                object_id: stored.object_id,
                secret: stored.secret,
                context: ciphertext_context,
                pre_share_endpoints: stored.pre_share_endpoints,
                entries: stored.entries,
            }),
        },
    };

    let encrypted_secret = serde_json::to_vec(&wire_response)
        .map_err(|e| PreError::Serialization(format!("Failed to serialize response: {}", e)))?;

    Ok(StartPreResponse {
        status: "completed".to_string(),
        message: "PRE completed successfully".to_string(),
        created_at,
        encrypted_secret,
    })
}

impl<D, T> PreServiceImpl<D, T>
where
    D: Dkg<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            PolynomialCommitment = crypto::PolynomialCommitmentImpl,
            PubPoly = crypto::PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
    T: ThresholdDealer<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            DistKeyShare = DistKeyShare<crypto::ScalarField>,
            Secret = Secret,
            ReencryptReply = ReencryptReply<crypto::ScalarField, crypto::GroupAffine>,
            PubPoly = D::PubPoly,
        > + Send
        + Sync
        + 'static,
{
    /// Stage 1 (authentication): extracts and validates the JWT and checks its claims
    /// against the request. The reader-authorization signature is only deserialized
    /// here, not yet verified — it cannot be checked until stage 3, once the ring key
    /// and document are resolved and the full
    /// [`crypto::context::ReaderAuthorizationContext`] transcript can be rebuilt (see
    /// `authorize_pre_request`).
    pub(super) async fn authenticate_pre_request(
        &self,
        request: Request<StartPreRequest>,
        current_time: u64,
    ) -> Result<(AuthenticatedPreRequest, Option<DocumentPayload>), PreError> {
        // Mutually exclusive by convention (see `WebAuthnAssertion`'s/
        // `EmailAssertion`'s proto doc comments): a WebAuthn- or
        // email-bearing request's bearer header, if any, is never even
        // read, so it can never end up on the wire to peers alongside the
        // evidence that actually authenticates it. A ticket's presence no
        // longer belongs in this OR — see Sign's identical gate in
        // `sign::v0::service::stages::authenticate_sign_request` for why.
        let has_evidence = request.get_ref().webauthn_assertion.is_some()
            || request.get_ref().email_assertion.is_some();
        let token_str = if has_evidence {
            None
        } else {
            authn::extract_bearer_token(&request)
                .ok()
                .map(str::to_string)
        };

        let mut req = request.into_inner();
        let webauthn_assertion = req
            .webauthn_assertion
            .take()
            .map(webauthn_auth::evidence_from_proto);
        let email_assertion = req
            .email_assertion
            .take()
            .map(email_auth::evidence_from_proto);
        let zk_ticket_assertion = req
            .zk_ticket_assertion
            .take()
            .map(|a| orbis_zk_ticket_core::pre_wire::assertion_evidence_from_proto(&a));

        let fields = authn::endpoints::pre::PreFields {
            object_id: req.object_id.clone(),
            rdr_pk: req.rdr_pk.clone(),
            derivation: req.derivation.clone(),
            salt: req.salt.clone(),
        };

        let inline_document = req
            .document
            .take()
            .map(document_payload_from_inline)
            .transpose()?;

        // A ticket-bearing request needs its own, earlier bulletin read: the
        // ring id the statement's context needs (`verify_ticket_evidence`
        // reads the registered `ZkTicketAuth` itself) is read here in stage
        // 1, ahead of stage 2's normal bulletin resolution (which still
        // runs its own, separate read afterwards — same shape as Sign's
        // identical treatment; the minor double read is deliberately
        // accepted, not engineered around).
        let zk_ticket_resolution = if let Some(assertion) = &zk_ticket_assertion {
            let (document_payload, _ring_payload) = resolve_document_and_ring_payloads(
                &*self.state.bulletin,
                &req.object_id,
                self.routes.version,
                inline_document.clone(),
            )
            .await?;
            Some(
                resolve_pre_zk_ticket(
                    self.state.zk_ticket_enabled,
                    &*self.state.bulletin,
                    &*self.state.zk_ticket_verifier,
                    &req.object_id,
                    &document_payload.ring_id,
                    &fields,
                    assertion,
                    current_time,
                )
                .await,
            )
        } else {
            // `require_ticket_and_acp=true` must make a ticket mandatory for this
            // object, not merely an extra check on redemptions that
            // already carry one -- see Sign's identical guard in
            // `authenticate_sign_request` and
            // `pre_target_requires_ticket`'s own doc comment.
            if pre_target_requires_ticket(
                self.state.zk_ticket_enabled,
                &*self.state.bulletin,
                &req.object_id,
            )
            .await?
            {
                return Err(PreError::Unauthorized(
                    "this object's registered zk_ticket_auth requires a ticket for every \
                     request (require_ticket_and_acp=true)"
                        .to_string(),
                ));
            }
            None
        };
        // Split off before feeding into `resolve_request_auth` below:
        // that function only ever needs the bare token, never this flag.
        let require_ticket_and_acp =
            matches!(&zk_ticket_resolution, Some(Ok(r)) if r.require_ticket_and_acp);
        let zk_ticket_result = zk_ticket_resolution.map(|r| r.map(|r| r.token));

        let token =
            crate::helpers::auth::resolve_request_auth::<authn::endpoints::pre::PreEndpoint>(
                &fields,
                zk_ticket_result,
                token_str.as_deref(),
                webauthn_assertion.as_ref(),
                self.state.webauthn_rp_id.as_deref(),
                self.state.webauthn_origin.as_deref(),
                email_assertion.as_ref(),
                self.state.email_authenticator.as_deref(),
                self.state.email_dns_cache.as_deref(),
                current_time,
                MAX_TOKEN_LIFETIME_SECS,
                MAX_JWT_BYTES,
                JWT_CLOCK_SKEW_LEEWAY_SECS,
            )
            .await
            .map_err(|e| PreError::Unauthorized(e.to_string()))?;

        // Resolves the *second*, real identity `require_ticket_and_acp` demands,
        // alongside the ticket itself — see Sign's identical block in
        // `sign::v0::service::stages::authenticate_sign_request` for the
        // full rationale.
        let secondary_token = if require_ticket_and_acp {
            Some(
                crate::helpers::auth::resolve_request_auth::<authn::endpoints::pre::PreEndpoint>(
                    &fields,
                    None,
                    token_str.as_deref(),
                    webauthn_assertion.as_ref(),
                    self.state.webauthn_rp_id.as_deref(),
                    self.state.webauthn_origin.as_deref(),
                    email_assertion.as_ref(),
                    self.state.email_authenticator.as_deref(),
                    self.state.email_dns_cache.as_deref(),
                    current_time,
                    MAX_TOKEN_LIFETIME_SECS,
                    MAX_JWT_BYTES,
                    JWT_CLOCK_SKEW_LEEWAY_SECS,
                )
                .await
                .map_err(|e| {
                    PreError::Unauthorized(format!(
                        "require_ticket_and_acp ticket needs a second, independently verified identity: {e}"
                    ))
                })?,
            )
        } else {
            None
        };

        let valid_window = client_valid_window(req.valid_window.map(|w| (w.start, w.end)));

        let rdr_pk_signature = req
            .rdr_pk_signature
            .take()
            .map(|p| ReaderAuthorizationSignature {
                challenge: p.challenge,
                response: p.response,
            })
            .ok_or_else(|| PreError::InvalidInput("Missing rdr_pk_signature".to_string()))?;

        Ok((
            AuthenticatedPreRequest {
                token_str,
                webauthn_assertion,
                email_assertion,
                zk_ticket_assertion,
                secondary_token,
                token,
                object_id: req.object_id,
                rdr_pk: req.rdr_pk,
                rdr_pk_signature,
                derivation: req.derivation,
                salt: req.salt,
                valid_window,
                audit_target_object_id: req.audit_target_object_id,
            },
            inline_document,
        ))
    }

    /// Stage 2 (bulletin reads): resolves the document (from the caller-supplied inline
    /// payload or, when absent, from the bulletin by `object_id`) and the ring's live
    /// payload, then derives the acting identity from the token and the ring's
    /// trusted-relay configuration.
    pub(super) async fn resolve_pre_bulletin_state(
        &self,
        object_id: &str,
        inline_document: Option<DocumentPayload>,
        token: &BearerToken<PreClaims>,
        secondary_token: Option<&BearerToken<PreClaims>>,
    ) -> Result<PreBulletinState, PreError> {
        let is_inline = inline_document.is_some();
        let (document_payload, ring_payload) = resolve_document_and_ring_payloads(
            &*self.state.bulletin,
            object_id,
            self.routes.version,
            inline_document,
        )
        .await?;
        let document_evidence = is_inline.then(|| ReportedDocumentEvidence {
            document: document_payload.document.clone(),
            proof: document_payload.proof.clone(),
            policy_id: document_payload.policy_id.clone(),
            resource: document_payload.resource.clone(),
            permission: document_payload.permission.clone(),
            tier: document_payload.tier.clone(),
            pet_tag: document_payload.pet_tag.clone(),
            pet_tag_proof: document_payload.pet_tag_proof.clone(),
        });
        let actor_id = request_actor(token, ring_payload.trusted_auth_relay_dids.as_deref())
            .map_err(PreError::Unauthorized)?;
        let secondary_actor_id = secondary_token
            .map(|token| {
                request_actor(token, ring_payload.trusted_auth_relay_dids.as_deref())
                    .map_err(PreError::Unauthorized)
            })
            .transpose()?;

        Ok(PreBulletinState {
            document_payload,
            ring_payload,
            is_inline,
            document_evidence,
            actor_id,
            secondary_actor_id,
        })
    }

    /// Stage 3 (policy checks): checks on-chain ACP access, enforces single-use JWT
    /// consumption, and verifies the Schnorr proof binding the ciphertext to the
    /// resolved ring/document/salt context.
    ///
    /// Security-sensitive ordering: `record_client_jti_after_acp` must run *after* the
    /// ACP check succeeds (see that function's docs) — this stage preserves that order
    /// so a caller cannot burn a client's one-time JWT against a request ACP would have
    /// rejected.
    pub(super) async fn authorize_pre_request(
        &self,
        authenticated: AuthenticatedPreRequest,
        bulletin_state: PreBulletinState,
    ) -> Result<AuthorizedPreRequest, PreError> {
        // Which identity, if any, ACP must check against: `None` for a
        // `require_ticket_and_acp=false` (today's default) ticket, which skips ACP
        // entirely as before — the verified ZK proof plus the target's
        // registered `ZkTicketAuth` plus the ticket-possession signature
        // already *is* the complete authorization; the independently
        // resolved secondary identity for a `require_ticket_and_acp=true` one (never
        // the ticket's own pseudonym — see `ZkTicketAuth::require_ticket_and_acp`'s
        // doc comment); the primary identity, unchanged, when there's no
        // ticket at all. The reader-authorization signature check right
        // below is unaffected either way: it proves possession of the reader private
        // key, a completely independent fact from ticket possession (see
        // `crypto::context::ReaderAuthorizationContext`'s own doc comment).
        let acp_identity: Option<(&str, &BearerToken<PreClaims>)> = match (
            &authenticated.zk_ticket_assertion,
            &authenticated.secondary_token,
        ) {
            (Some(_), None) => None,
            (Some(_), Some(secondary)) => Some((
                bulletin_state
                    .secondary_actor_id
                    .as_deref()
                    .expect("secondary_token implies secondary_actor_id was resolved in stage 2"),
                secondary,
            )),
            (None, _) => Some((bulletin_state.actor_id.as_str(), &authenticated.token)),
        };
        if let Some((actor_id, _token)) = acp_identity {
            check_policy_access(
                &*self.state.authz,
                &bulletin_state.document_payload,
                &authenticated.object_id,
                actor_id,
                authenticated.valid_window.clone(),
            )
            .await?;
        }

        // Rebuild the request-bound transcript the client's `sign_reader_authorization`
        // call signed, now that the ring key and the id-checked `object_id` are both
        // resolved, and verify the reader's signature against it before the JTI guard
        // below records this token as used. This is the actual security boundary
        // (re-verified independently by every ring committee member inside
        // `ThresholdDealer::reencrypt`); checking it here too fails fast, before a
        // threshold round trip, on a missing, malformed, or request-mismatched
        // signature — and doing so *before* single-use JWT enforcement means a
        // tampered or malformed signature can't burn the caller's one-time JWT on a
        // request that was never going to succeed (same reasoning as ACP running
        // before `record_client_jti_after_acp` below).
        let reader_auth_context = build_reader_authorization_context(
            self.state.bulletin.chain_id(),
            &bulletin_state.ring_payload.ring_pk,
            &authenticated.token,
            authenticated.zk_ticket_assertion.is_some(),
            &bulletin_state.actor_id,
            &authenticated.object_id,
            &authenticated.rdr_pk,
            authenticated.derivation.clone(),
            authenticated.salt.clone(),
            authenticated.valid_window.clone(),
            authenticated.audit_target_object_id.clone(),
        )?;
        let rdr_pk_point =
            <T::PublicKey as crypto::r#trait::CryptoDeserialize>::from_bytes(&authenticated.rdr_pk)
                .map_err(|e| {
                    PreError::Deserialization(format!(
                        "Failed to deserialize reader public key: {}",
                        e
                    ))
                })?;
        T::verify_reader_authorization(
            &rdr_pk_point,
            &reader_auth_context,
            &authenticated.rdr_pk_signature,
        )
        .map_err(|e| PreError::Unauthorized(format!("Invalid reader authorization: {}", e)))?;

        // Single-use JWT enforcement, for whichever identity ACP just ran against
        // above (`acp_identity`) — see `record_client_jti_after_acp`'s docs for why
        // this must come after the ACP check. Skipped for a `require_ticket_and_acp=false`
        // (today's default) ticket-authenticated request: its single-use
        // enforcement is the separate `TicketSpendCache` mechanism (wired into
        // `check_share_access`), not this JWT-specific one — same reasoning as the
        // ACP skip above.
        if let Some((_actor_id, token)) = acp_identity {
            record_client_jti_after_acp(
                &self.state.jti_guard,
                &token.jwt_id,
                token.expiration_time,
                "start_pre",
            )
            .await
            .map_err(|e| PreError::Unauthorized(e.to_string()))?;
        }

        let secret = deserialize_secret(&bulletin_state.document_payload.document)?;

        // Rebuild the context the encryptor bound into the proof (ring key + policy
        // fields from the id-checked document + reader-supplied salt) and verify the
        // Schnorr proof against it. A tampered policy field, ring key, nonce, or
        // ciphertext fails here.
        let ciphertext_context = build_ciphertext_context(
            &bulletin_state.ring_payload.ring_pk,
            &bulletin_state.document_payload,
            authenticated.salt.as_deref(),
            bulletin_state.ring_payload.pet_pk.as_deref(),
        )?;
        verify_encryption_binding(
            &ciphertext_context,
            &secret,
            bulletin_state.document_payload.proof.clone(),
        )?;
        if bulletin_state.ring_payload.requires_pet {
            crate::pre::v0::helpers::verify_tag_binding(
                &ciphertext_context,
                &secret,
                &bulletin_state.document_payload,
            )?;
        }

        tracing::info!(
            ring_id = %bulletin_state.document_payload.ring_id,
            ring_pk = %bulletin_state.ring_payload.ring_pk,
            reader_pk = ?authenticated.rdr_pk,
            peer_node_keys = ?bulletin_state.ring_payload.peer_node_keys,
            issuer = %authenticated.token.issuer_id,
            actor = %bulletin_state.actor_id,
            "Authenticated StartPre request"
        );

        Ok(AuthorizedPreRequest {
            token_str: authenticated.token_str,
            webauthn_assertion: authenticated.webauthn_assertion,
            email_assertion: authenticated.email_assertion,
            zk_ticket_assertion: authenticated.zk_ticket_assertion,
            secondary_token: authenticated.secondary_token,
            secondary_actor_id: bulletin_state.secondary_actor_id,
            token: authenticated.token,
            object_id: authenticated.object_id,
            rdr_pk: authenticated.rdr_pk,
            rdr_pk_signature: authenticated.rdr_pk_signature,
            derivation: authenticated.derivation,
            salt: authenticated.salt,
            valid_window: authenticated.valid_window,
            document_payload: bulletin_state.document_payload,
            ring_payload: bulletin_state.ring_payload,
            is_inline: bulletin_state.is_inline,
            document_evidence: bulletin_state.document_evidence,
            actor_id: bulletin_state.actor_id,
            ciphertext_context,
            audit_target_object_id: authenticated.audit_target_object_id,
            reader_auth_context,
        })
    }

    /// Stage 4 (PET check): when the ring requires PET, runs the threshold
    /// ownership-tag check and rejects the request unless it matches the
    /// authenticated audit target. A no-op (returning no attestations) for a
    /// ring that doesn't require PET — `audit_target_object_id` is only ever
    /// required in that case.
    ///
    /// Placed after `authorize_pre_request` (ACP access to the document
    /// itself must already have passed) and before `prepare_pre_relay` (no
    /// point resolving peers/building the relay statement for a request that
    /// fails the ownership check).
    ///
    /// The returned evidence is forwarded by `prepare_pre_relay` into every
    /// `ReencryptRequest` so each PRE peer can independently verify this same
    /// check before releasing its share, instead of trusting this node's
    /// pass/fail result alone — see
    /// `pet::v0::coordinator::verification::verify_pet_admission`'s doc
    /// comment for why that closes a real gap: without it, nothing on the
    /// peer side ever consulted `requires_pet` at all.
    pub(super) async fn check_pet_if_required(
        &self,
        authorized: &AuthorizedPreRequest,
    ) -> Result<Option<crate::pet::v0::attestation::PetBlindEvidence>, PreError> {
        if !crate::pre::v0::helpers::requires_pet(
            &*self.state.authz,
            &authorized.ring_payload,
            &authorized.document_payload,
            &authorized.object_id,
            &authorized.actor_id,
            authorized.valid_window.clone(),
            authorized.audit_target_object_id.as_deref(),
        )
        .await?
        {
            return Ok(None);
        }
        let audit_target_object_id =
            authorized.audit_target_object_id.clone().ok_or_else(|| {
                PreError::InvalidInput(
                    "ring requires PET but no audit_target_object_id was supplied".to_string(),
                )
            })?;

        let coordinator =
            crate::pet::v0::coordinator::PetCoordinator::<D, crypto::PetImpl>::with_routes(
                self.state.clone(),
                self.routes,
            );
        let request_id = rand::random::<u64>().to_string();
        coordinator
            .initiate_pet_check(
                request_id,
                authorized.document_payload.clone(),
                authorized.salt.clone(),
                authorized.object_id.clone(),
                authorized.document_evidence.clone(),
                audit_target_object_id,
                authorized.actor_id.clone(),
                authorized.valid_window.clone(),
                // The peer-side audit re-check (`verify_pet_audit_authorization`)
                // re-derives the actor from whichever one of these three is
                // actually present, via the same `resolve_request_auth`
                // dispatch this request's own authentication already went
                // through — so all three are forwarded, not just the JWT.
                authorized.token_str.clone().unwrap_or_default(),
                authorized.rdr_pk.clone(),
                authorized.derivation.clone(),
                authorized.webauthn_assertion.clone(),
                authorized.email_assertion.clone(),
            )
            .await
            .map(Some)
            .map_err(PreError::from)
    }

    /// Stage 5 (relay setup): resolves and validates the ring's peers, builds this
    /// node's signed relay-forwarding statement (so a peer whose own ACP re-check fails
    /// can attribute the request back to this relay), and assembles the ring/request
    /// context the coordination stage hands to `PreCoordinator`.
    pub(super) async fn prepare_pre_relay(
        &self,
        authorized: AuthorizedPreRequest,
        pet_evidence: Option<crate::pet::v0::attestation::PetBlindEvidence>,
    ) -> Result<PreRelaySetup, PreError> {
        let secret_bytes = authorized.document_payload.document.as_bytes().to_vec();

        let peer_ids = resolve_and_validate_peer_ids(
            &self.state.bulletin,
            &authorized.ring_payload.peer_node_keys,
            "No peer node keys provided for reencryption",
        )
        .await
        .map_err(PreError::InvalidInput)?;

        let request_id = rand::random::<u64>().to_string();
        let total_participants = peer_ids.len();

        let (ring_pk_bytes, _ring_pk) = decode_ring_pk(&authorized.ring_payload.ring_pk)?;
        let poly_state = resolve_ring_poly_state::<D>(
            &self.state.local_storage,
            &self.state.network,
            &self.state.peer_connection_pool,
            self.routes.ring_poly_alpn,
            &ring_pk_bytes,
            &peer_ids,
        )
        .await
        .map_err(|e| {
            tracing::error!("Failed to resolve ring polynomial state: {}", e);
            PreError::RingState("Failed to resolve ring polynomial state".to_string())
        })?;

        // Chain/ring binding for invalid-proof reporting, taken from the same payloads
        // that authorized this request (must be built before
        // `ring_payload.peer_node_keys` is moved into the RingConfig below).
        let report_binding = PreReportBinding::from_ring(
            self.state.bulletin.chain_id(),
            authorized.document_payload.ring_id.clone(),
            &authorized.ring_payload,
            authorized.document_payload.timestamp,
            authorized.document_evidence,
        );

        // The relayer signs a record that it forwarded this request (after passing its
        // own ACP check above), so a peer whose re-check fails can attribute it via
        // `unauthorized_request`. `document_inline` (set when this request's document
        // was supplied inline) tells the report verifier to expect the document
        // out-of-band rather than read it from the bulletin; the ciphertext itself is
        // never signed into the statement.
        //
        // Only attempted when this node is itself a ring member -- see the matching
        // comment in `sign::v0::service::stages::prepare_sign_relay` for why a pure,
        // never-joined relay has no committee seat to sign such a statement about, and
        // why leaving `relay_statement`/`relay_signature` as `None`/empty here (already
        // their wire-level default) is safe: `pre::v0::coordinator::handlers`'
        // `report_relay_if_bound` already treats a missing statement as best-effort
        // "nothing to attribute", not an error.
        // A `require_ticket_and_acp=false` (today's default) ticket never ran ACP, so
        // it has no actor_id/ACP timestamp for this statement to attribute
        // and nothing for a peer's `unauthorized_request` attribution to
        // react to either — skipped for the same reason a non-ring-member
        // relay already skips it below. A `require_ticket_and_acp=true` ticket *did*
        // just run ACP, against its independently resolved secondary
        // identity, so it gets a statement like any non-ticket request —
        // just attributed to that secondary identity instead of the
        // primary one. Mirrors Sign's identical fix in
        // `sign::v0::service::stages::prepare_sign_relay`.
        let acp_ran =
            authorized.zk_ticket_assertion.is_none() || authorized.secondary_token.is_some();
        let is_ring_member = acp_ran
            && authorized
                .ring_payload
                .peer_node_keys
                .iter()
                .any(|key| key == &self.state.node_key);
        let (relay_statement, relay_signature) = if is_ring_member {
            let (statement_actor_id, statement_user_signed_at) =
                match (&authorized.secondary_actor_id, &authorized.secondary_token) {
                    (Some(secondary_actor_id), Some(secondary_token)) => {
                        (secondary_actor_id.clone(), secondary_token.issued_time)
                    }
                    _ => (authorized.actor_id.clone(), authorized.token.issued_time),
                };
            let (statement, signature) = build_signed_relay_statement(
                RelayStatementInputs {
                    ring: authorized.ring_payload.clone(),
                    ring_id: authorized.document_payload.ring_id.clone(),
                    protocol_version: self.routes.version,
                    chain_id: self.state.bulletin.chain_id(),
                    request_id: request_id.clone(),
                    origin_protocol: "pre".to_string(),
                    relayer_node_key: self.state.node_key.clone(),
                    actor_id: statement_actor_id,
                    object_id: authorized.object_id.clone(),
                    user_signed_at: statement_user_signed_at,
                    acp_timestamp: authorized.document_payload.timestamp,
                    valid_window: authorized.valid_window.clone(),
                    document_inline: authorized.is_inline,
                },
                &self.state.local_storage,
            )
            .map_err(|e| PreError::Generic(format!("Failed to build relay statement: {}", e)))?;
            (Some(statement), signature)
        } else {
            (None, Vec::new())
        };

        let ctx_document = authorized
            .is_inline
            .then(|| authorized.document_payload.clone());

        let ring = RingConfig {
            ring_id: authorized.document_payload.ring_id.clone(),
            ring_pk_bytes,
            peer_ids,
            peer_node_keys: authorized.ring_payload.peer_node_keys,
            threshold: authorized.ring_payload.threshold as usize,
            total_participants,
            public_polynomial_hex: poly_state.public_polynomial,
            pre_share_endpoints: authorized.ring_payload.pre_share_endpoints,
        };
        let ctx = PreRequestContext {
            rdr_pk_bytes: authorized.rdr_pk,
            rdr_pk_signature: authorized.rdr_pk_signature,
            object_id: authorized.object_id,
            token_string: authorized.token_str,
            webauthn_assertion: authorized.webauthn_assertion,
            email_assertion: authorized.email_assertion,
            zk_ticket_assertion: authorized.zk_ticket_assertion,
            derivation: authorized.derivation,
            salt: authorized.salt,
            valid_window: authorized.valid_window,
            relay_statement,
            relay_signature,
            document: ctx_document,
            audit_target_object_id: authorized.audit_target_object_id,
            pet_evidence,
            // Left empty here deliberately — overwritten in
            // `PreCoordinator::initiate_reencryption_inner` from the same atomic
            // local-storage snapshot used for the coordinator's own local share and for
            // verifying every peer's response, not from `poly_state` above. See
            // `PreRequestContext::pinned_public_polynomial`'s doc comment for why this
            // read, done here, is not authoritative enough to pin from.
            pinned_public_polynomial: String::new(),
        };

        Ok(PreRelaySetup {
            request_id,
            ring,
            secret_bytes,
            ctx,
            report_binding,
            reader_auth_context: authorized.reader_auth_context,
            secondary_actor_id: authorized.secondary_actor_id,
        })
    }

    /// Stage 6 (coordination): runs the threshold re-encryption round across the ring's
    /// peers.
    pub(super) async fn coordinate_pre_reencryption(
        &self,
        setup: PreRelaySetup,
    ) -> Result<Vec<u8>, PreError> {
        let coordinator = PreCoordinator::<D, T>::with_routes(self.state.clone(), self.routes);
        coordinator
            .initiate_reencryption(
                setup.request_id,
                setup.ring,
                setup.secret_bytes,
                setup.ctx,
                setup.report_binding,
                setup.reader_auth_context,
                setup.secondary_actor_id,
            )
            .await
    }
}

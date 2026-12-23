//! `start_sign`'s request pipeline, broken into named stages, each returning a small
//! state type that only exposes what later stages need (mirrors PRE's `start_pre`
//! pipeline — see `pre::v0::service::stages`'s module docs):
//!
//!  1. [`authenticate_sign_request`] (**authentication**) — JWT + claims. No IO.
//!  2. [`SignServiceImpl::resolve_sign_bulletin_state`] (**bulletin reads**) — resolves
//!     the key-derivation/ring payloads live from the bulletin.
//!  3. [`SignServiceImpl::authorize_sign_request`] (**policy checks**) — on-chain ACP
//!     check, then single-use JWT enforcement.
//!  4. [`SignServiceImpl::prepare_sign_relay`] (**relay setup**) — peer resolution, the
//!     signed relay-forwarding statement, and coordinator input assembly.
//!  5. [`SignServiceImpl::coordinate_sign`] (**coordination**) — runs the threshold
//!     signing round.
//!  6. [`encode_sign_response`] (**response encoding**) — turns the coordinator's raw
//!     result into the wire response.
//!
//! Security-sensitive ordering preserved from the original monolithic handler: stage 3
//! enforces single-use JWT consumption strictly *after* the ACP policy check succeeds
//! (see `record_client_jti_after_acp`'s docs) — swapping that order would let a request
//! ACP was going to reject still burn the caller's one-time JWT.
//!
//! `start_sign` itself (the thin orchestrator that calls these in order) lives in
//! `super`, alongside `SignServiceImpl`.

use super::*;
use crate::constants::{JWT_CLOCK_SKEW_LEEWAY_SECS, MAX_JWT_BYTES, MAX_TOKEN_LIFETIME_SECS};
use crate::helpers::auth::{client_valid_window, request_actor};
use crate::helpers::jti_replay::record_client_jti_after_acp;
use crate::helpers::node_routes::resolve_and_validate_peer_ids;
use crate::helpers::ring::{resolve_ring_poly_state, RingConfig};
use crate::reporting::v0::{build_signed_relay_statement, RelayStatementInputs};
use crate::sign::v0::coordinator::{SignCoordinator, SigningOptions};
use crate::sign::v0::email_auth;
use crate::sign::v0::helpers::{
    check_policy_access_at, fetch_bulletin_payloads_for_version, policy_access_timestamp,
    reserve_sign_ticket_spend, resolve_sign_zk_ticket, sign_target_requires_ticket,
};
use crate::sign::v0::messages::{PolicyContext, SignContext};
use crate::sign::v0::webauthn_auth;
use authn::endpoints::sign::SignClaims;
use authn::BearerToken;
use authz::request::ValidWindow;
use bulletin::r#trait::{KeyDerivation, RingPayload};
use orbis_email::EmailEvidence;
use orbis_webauthn::WebAuthnEvidence;
use sha2::{Digest, Sha256};

/// Output of stage 1.
pub(super) struct AuthenticatedSignRequest {
    token_string: Option<String>,
    webauthn_assertion: Option<WebAuthnEvidence>,
    email_assertion: Option<EmailEvidence>,
    zk_ticket_assertion: Option<orbis_zk_ticket_core::sign_wire::SignTicketAssertionEvidence>,
    /// Independently resolved, real identity `zk_ticket_assertion`'s own
    /// registered `ZkTicketAuth::require_ticket_and_acp` demands alongside it — see
    /// that field's own doc comment for the full design. `None` whenever
    /// `zk_ticket_assertion` is `None`, or when it's `Some` but its
    /// registered config leaves `require_ticket_and_acp` at its default `false`
    /// (today's unchanged "ticket alone suffices" behavior).
    pub(super) secondary_token: Option<BearerToken<SignClaims>>,
    /// Computed once here (needed either way: the WebAuthn branch requires
    /// it for verification itself, and it must reach `PolicyContext` so
    /// FROST's Round 1 peer re-check can verify WebAuthn evidence without
    /// having the raw message — see `PolicyContext::message_sha256`).
    message_sha256: Vec<u8>,
    pub(super) token: BearerToken<SignClaims>,
    pub(super) derivation_id: String,
    message: Vec<u8>,
    valid_window: Option<ValidWindow>,
}

/// Output of stage 2: the key-derivation and ring state this request resolves to, plus
/// the actor derived from the token and the ring's trusted-relay configuration.
pub(super) struct SignBulletinState {
    key_derivation: KeyDerivation,
    ring_payload: RingPayload,
    actor_id: String,
    /// Mirrors `actor_id`, resolved from `AuthenticatedSignRequest::secondary_token`
    /// the same way — `None` whenever that field is `None`.
    secondary_actor_id: Option<String>,
}

/// Output of stage 3: a request that has passed authentication, bulletin resolution,
/// on-chain policy authorization, and single-use JWT enforcement. The remaining stages
/// only set up and run the threshold coordination round.
pub(super) struct AuthorizedSignRequest {
    token_string: Option<String>,
    webauthn_assertion: Option<WebAuthnEvidence>,
    email_assertion: Option<EmailEvidence>,
    zk_ticket_assertion: Option<orbis_zk_ticket_core::sign_wire::SignTicketAssertionEvidence>,
    secondary_token: Option<BearerToken<SignClaims>>,
    secondary_actor_id: Option<String>,
    message_sha256: Vec<u8>,
    token: BearerToken<SignClaims>,
    derivation_id: String,
    message: Vec<u8>,
    valid_window: Option<ValidWindow>,
    key_derivation: KeyDerivation,
    ring_payload: RingPayload,
    actor_id: String,
    relay_acp_timestamp: Option<u64>,
}

/// Output of stage 4: everything the coordination stage needs to run the threshold
/// round.
pub(super) struct SignRelaySetup {
    request_id: String,
    ring: RingConfig,
    message: Vec<u8>,
    context: SignContext,
}

/// Rejects an oversized message before any crypto work.
pub(super) fn validate_sign_message_size(
    request: &Request<StartSignRequest>,
) -> Result<(), SignError> {
    if request.get_ref().message.len() > crate::constants::MAX_SIGN_MESSAGE_BYTES {
        return Err(SignError::InvalidInput(format!(
            "Message too large: {} bytes exceeds maximum {}",
            request.get_ref().message.len(),
            crate::constants::MAX_SIGN_MESSAGE_BYTES
        )));
    }
    Ok(())
}

/// Response-encoding stage (6): parses the coordinator's raw result into the wire
/// response.
pub(super) fn encode_sign_response(
    result: Vec<u8>,
    created_at: i64,
) -> Result<StartSignResponse, SignError> {
    let sign_response: crate::sign::v0::coordinator::SignResponse = serde_json::from_slice(&result)
        .map_err(|e| SignError::Deserialization(format!("Failed to parse sign result: {}", e)))?;

    Ok(StartSignResponse {
        status: "completed".to_string(),
        message: "Sign completed successfully".to_string(),
        created_at,
        signature: sign_response.signature,
    })
}

impl<D, S> SignServiceImpl<D, S>
where
    D: Dkg<ShareValue = crypto::ScalarField, PublicKey = crypto::GroupAffine>
        + Clone
        + Send
        + Sync
        + 'static,
    S: ThresholdSigner<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            DistKeyShare = DistKeyShare<crypto::ScalarField>,
            PubPoly = D::PubPoly,
            Signature = SignaturePoint,
            SigShare = PubShare<SigShareInner>,
        > + Send
        + Sync
        + 'static,
{
    /// Stage 1 (authentication): either extracts and validates the JWT and
    /// checks its claims against the request, or — when the request carries
    /// a WebAuthn assertion instead — independently verifies it and
    /// produces the same `BearerToken<SignClaims>` shape, so every
    /// downstream stage runs unchanged regardless of which method was
    /// used. No IO either way.
    pub(super) async fn authenticate_sign_request(
        &self,
        request: Request<StartSignRequest>,
        current_time: u64,
    ) -> Result<AuthenticatedSignRequest, SignError> {
        // Mutually exclusive by convention (see `WebAuthnAssertion`'s/
        // `EmailAssertion`'s proto doc comments): a WebAuthn- or
        // email-bearing request's bearer header, if any, is never even
        // read, so it can never end up on the wire to peers alongside the
        // evidence that actually authenticates it. A ticket's presence no
        // longer belongs in this OR: when its registered config sets
        // `require_ticket_and_acp`, the bearer token (or WebAuthn/email evidence,
        // whichever is present) is this request's *secondary* identity,
        // resolved further down — not a competing primary mechanism this
        // gate should suppress.
        let has_evidence = request.get_ref().webauthn_assertion.is_some()
            || request.get_ref().email_assertion.is_some();
        let token_string = if has_evidence {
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
            .map(|a| orbis_zk_ticket_core::sign_wire::assertion_evidence_from_proto(&a));
        let message_sha256 = Sha256::digest(&req.message).to_vec();
        let fields = authn::endpoints::sign::SignFields {
            derivation_id: req.derivation_id.clone(),
            message_sha256: message_sha256.clone(),
        };

        // A ticket-bearing request needs its own, earlier bulletin read: the
        // ring id the statement's context needs (`verify_ticket_evidence`
        // reads the registered `ZkTicketAuth` itself) is read here in stage
        // 1, ahead of stage 2's normal bulletin resolution (which still
        // runs its own, separate read afterwards — the minor double read is
        // deliberately accepted, not engineered around).
        let zk_ticket_resolution = if let Some(assertion) = &zk_ticket_assertion {
            let (key_derivation, _ring_payload) = fetch_bulletin_payloads_for_version(
                &*self.state.bulletin,
                &req.derivation_id,
                false,
                self.routes.version,
            )
            .await?;
            Some(
                resolve_sign_zk_ticket(
                    self.state.zk_ticket_enabled,
                    &*self.state.bulletin,
                    &*self.state.zk_ticket_verifier,
                    &req.derivation_id,
                    &key_derivation.ring_id,
                    &fields,
                    assertion,
                    Some(&req.message),
                    current_time,
                )
                .await,
            )
        } else {
            // `require_ticket_and_acp=true` must make a ticket mandatory for this
            // derivation, not merely an extra check on redemptions that
            // already carry one -- otherwise an ordinary ACP-granted
            // caller could bypass the ticket requirement entirely just
            // by never presenting one. See
            // `sign_target_requires_ticket`'s own doc comment.
            if sign_target_requires_ticket(
                self.state.zk_ticket_enabled,
                &*self.state.bulletin,
                &req.derivation_id,
            )
            .await?
            {
                return Err(SignError::Unauthorized(
                    "this key derivation's registered zk_ticket_auth requires a ticket for \
                     every request (require_ticket_and_acp=true)"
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
            crate::helpers::auth::resolve_request_auth::<authn::endpoints::sign::SignEndpoint>(
                &fields,
                zk_ticket_result,
                token_string.as_deref(),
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
            .map_err(|e| SignError::Unauthorized(e.to_string()))?;

        // Resolves the *second*, real identity `require_ticket_and_acp` demands,
        // alongside the ticket itself — via the exact same webauthn/
        // email/JWT dispatch the non-ticket path above already uses
        // (`None` in the `zk_ticket` slot here, so it falls through to
        // that, unchanged). Both must succeed, or the whole request
        // fails — see `orbis_zk_ticket_core::ZkTicketAuth::require_ticket_and_acp`'s
        // own doc comment for why this is never checked against the
        // ticket's own non-ACP-resolvable pseudonym.
        let secondary_token = if require_ticket_and_acp {
            Some(
                crate::helpers::auth::resolve_request_auth::<authn::endpoints::sign::SignEndpoint>(
                    &fields,
                    None,
                    token_string.as_deref(),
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
                    SignError::Unauthorized(format!(
                        "require_ticket_and_acp ticket needs a second, independently verified identity: {e}"
                    ))
                })?,
            )
        } else {
            None
        };

        // Reserve this ticket's spend here, in the service layer --
        // not only in the coordinator's own independent peer-recheck
        // (`authorize_policy_sign_request`). This node's own local
        // signature-share contribution (`compute_local_signature_share`)
        // is computed directly from `resolve_signing_material`, which has
        // no authorization recheck of its own at all for `SignContext::
        // Policy` -- it relies entirely on this one, single, upstream
        // check having already run for this exact request. Without this,
        // a ticket's single-use enforcement would be silently bypassed
        // for whichever one of `threshold` shares this node itself
        // contributes locally, every time this node happens to be the one
        // a client's request landed on.
        if let Some(assertion) = &zk_ticket_assertion {
            reserve_sign_ticket_spend(
                &self.state.ticket_spend_cache,
                &assertion.evidence,
                &message_sha256,
            )
            .await?;
        }

        let valid_window = client_valid_window(req.valid_window.map(|w| (w.start, w.end)));

        Ok(AuthenticatedSignRequest {
            token_string,
            webauthn_assertion,
            email_assertion,
            zk_ticket_assertion,
            secondary_token,
            message_sha256,
            token,
            derivation_id: req.derivation_id,
            message: req.message,
            valid_window,
        })
    }

    /// Stage 2 (bulletin reads): resolves the key-derivation and ring payloads live
    /// from the bulletin, then derives the acting identity from the token and the
    /// ring's trusted-relay configuration.
    pub(super) async fn resolve_sign_bulletin_state(
        &self,
        derivation_id: &str,
        token: &BearerToken<SignClaims>,
        secondary_token: Option<&BearerToken<SignClaims>>,
    ) -> Result<SignBulletinState, SignError> {
        let (key_derivation, ring_payload) = fetch_bulletin_payloads_for_version(
            &*self.state.bulletin,
            derivation_id,
            true,
            self.routes.version,
        )
        .await?;
        let actor_id = request_actor(token, ring_payload.trusted_auth_relay_dids.as_deref())
            .map_err(SignError::Unauthorized)?;
        let secondary_actor_id = secondary_token
            .map(|token| {
                request_actor(token, ring_payload.trusted_auth_relay_dids.as_deref())
                    .map_err(SignError::Unauthorized)
            })
            .transpose()?;

        Ok(SignBulletinState {
            key_derivation,
            ring_payload,
            actor_id,
            secondary_actor_id,
        })
    }

    /// Stage 3 (policy checks): checks on-chain ACP access at a timestamp pinned before
    /// the check began, then enforces single-use JWT consumption — except for a
    /// ticket-authenticated request, which skips both entirely (deliberate design
    /// choice): the verified ZK proof plus the target's registered
    /// `ZkTicketAuth` plus the ticket-possession signature already *is* the complete
    /// authorization, and single-use enforcement for a ticket is the separate
    /// `TicketSpendCache` mechanism, not this JWT-specific one.
    ///
    /// Security-sensitive ordering (non-ticket path): `record_client_jti_after_acp`
    /// must run *after* the ACP check succeeds (see that function's docs) — this stage
    /// preserves that order so a caller cannot burn a client's one-time JWT against a
    /// request ACP would have rejected.
    pub(super) async fn authorize_sign_request(
        &self,
        authenticated: AuthenticatedSignRequest,
        bulletin_state: SignBulletinState,
    ) -> Result<AuthorizedSignRequest, SignError> {
        // Which identity, if any, ACP must check against: `None` for a
        // `require_ticket_and_acp=false` (today's default) ticket, which skips ACP
        // entirely as before; the independently resolved secondary
        // identity for a `require_ticket_and_acp=true` one (never the ticket's own
        // pseudonym — see `ZkTicketAuth::require_ticket_and_acp`'s doc comment); the
        // primary identity, unchanged, when there's no ticket at all.
        let acp_identity: Option<(&str, &BearerToken<SignClaims>)> = match (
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

        let relay_acp_timestamp = match acp_identity {
            None => None,
            Some((actor_id, token)) => {
                // Sign's ACP check only stamps a timestamp when a valid window is present.
                // The exact timestamp is reused for the relay statement in the next stage so
                // it cannot drift across a window boundary while JWT/bulletin IO is in flight.
                let relay_acp_timestamp =
                    policy_access_timestamp(authenticated.valid_window.as_ref())?;
                check_policy_access_at(
                    &*self.state.authz,
                    &bulletin_state.key_derivation,
                    &authenticated.derivation_id,
                    actor_id,
                    authenticated.valid_window.clone(),
                    relay_acp_timestamp,
                )
                .await?;

                // Single-use JWT enforcement — see `record_client_jti_after_acp`'s docs for
                // why this must come after the ACP check above.
                record_client_jti_after_acp(
                    &self.state.jti_guard,
                    &token.jwt_id,
                    token.expiration_time,
                    "start_sign",
                )
                .await
                .map_err(|e| SignError::Unauthorized(e.to_string()))?;

                relay_acp_timestamp
            }
        };

        tracing::info!(
            derivation_id = %authenticated.derivation_id,
            ring_id = %bulletin_state.key_derivation.ring_id,
            ring_pk = %bulletin_state.ring_payload.ring_pk,
            peer_node_keys = ?bulletin_state.ring_payload.peer_node_keys,
            issuer = %authenticated.token.issuer_id,
            actor = %bulletin_state.actor_id,
            "Authenticated StartSign request"
        );

        Ok(AuthorizedSignRequest {
            token_string: authenticated.token_string,
            webauthn_assertion: authenticated.webauthn_assertion,
            email_assertion: authenticated.email_assertion,
            zk_ticket_assertion: authenticated.zk_ticket_assertion,
            secondary_token: authenticated.secondary_token,
            secondary_actor_id: bulletin_state.secondary_actor_id,
            message_sha256: authenticated.message_sha256,
            token: authenticated.token,
            derivation_id: authenticated.derivation_id,
            message: authenticated.message,
            valid_window: authenticated.valid_window,
            key_derivation: bulletin_state.key_derivation,
            ring_payload: bulletin_state.ring_payload,
            actor_id: bulletin_state.actor_id,
            relay_acp_timestamp,
        })
    }

    /// Stage 4 (relay setup): resolves and validates the ring's peers, builds this
    /// node's signed relay-forwarding statement (so a peer whose own ACP re-check fails
    /// can attribute the request back to this relay), and assembles the ring/policy
    /// context the coordination stage hands to `SignCoordinator`.
    pub(super) async fn prepare_sign_relay(
        &self,
        authorized: AuthorizedSignRequest,
    ) -> Result<SignRelaySetup, SignError> {
        let peer_ids = resolve_and_validate_peer_ids(
            &self.state.bulletin,
            &authorized.ring_payload.peer_node_keys,
            "No peer node keys found for ring",
        )
        .await
        .map_err(SignError::InvalidInput)?;

        let ring_pk_bytes = hex::decode(&authorized.ring_payload.ring_pk).map_err(|e| {
            SignError::Deserialization(format!("Failed to decode ring_pk hex: {}", e))
        })?;

        let request_id = rand::random::<u64>().to_string();
        let total_participants = peer_ids.len();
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
            SignError::RingState(format!("Failed to resolve ring polynomial state: {}", e))
        })?;

        // The relayer signs a record that it forwarded this request (after passing its
        // own ACP check above), so a peer whose re-check fails can attribute it via
        // `unauthorized_request`. `relay_acp_timestamp` is the exact timestamp taken
        // during authorization, reused here so it cannot drift across a window
        // boundary.
        //
        // Only attempted when this node is itself a ring member: `unauthorized_request`
        // attribution is inherently about a *committee member* misbehaving, encoded via
        // that member's seat number (`determine_session_node_id`), so a pure relay that
        // never joined this ring has no such seat to sign a statement about --
        // `build_signed_relay_statement` would just reject it
        // (`relay_statement_builder_rejects_relayer_key_outside_ring`). That's fine:
        // `relay_statement`/`relay_signature` are already `Option`/empty on the wire for
        // exactly this case, and every receiving peer's attribution attempt already
        // treats a missing statement as "nothing to attribute" rather than an error (see
        // `sign::v0::coordinator::handlers`' `ctx.relay_statement` checks) -- so skipping
        // it here only means this relay can't later be blamed through this one
        // mechanism, never that the relayed request itself is blocked.
        // A `require_ticket_and_acp=false` (today's default) ticket never ran ACP, so
        // it has no actor_id/acp_timestamp for this statement to attribute
        // and nothing for a peer's `unauthorized_request` attribution to
        // react to either — skipped for the same reason a non-ring-member
        // relay already skips it below. A `require_ticket_and_acp=true` ticket *did*
        // just run ACP, against its independently resolved secondary
        // identity, so it gets a statement like any non-ticket request —
        // just attributed to that secondary identity instead of the
        // primary one.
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
                    ring_id: authorized.key_derivation.ring_id.clone(),
                    protocol_version: self.routes.version,
                    chain_id: self.state.bulletin.chain_id(),
                    request_id: request_id.clone(),
                    origin_protocol: "sign".to_string(),
                    relayer_node_key: self.state.node_key.clone(),
                    actor_id: statement_actor_id,
                    object_id: authorized.derivation_id.clone(),
                    user_signed_at: statement_user_signed_at,
                    acp_timestamp: authorized.relay_acp_timestamp,
                    valid_window: authorized.valid_window.clone(),
                    document_inline: false,
                },
                &self.state.local_storage,
            )
            .map_err(|e| SignError::Generic(format!("Failed to build relay statement: {}", e)))?;
            (Some(statement), signature)
        } else {
            (None, Vec::new())
        };

        let ring = RingConfig {
            ring_id: authorized.key_derivation.ring_id.clone(),
            ring_pk_bytes,
            peer_ids,
            peer_node_keys: authorized.ring_payload.peer_node_keys,
            threshold: authorized.ring_payload.threshold as usize,
            total_participants,
            public_polynomial_hex: poly_state.public_polynomial,
            pre_share_endpoints: vec![],
        };

        let context = SignContext::Policy(Box::new(PolicyContext {
            token_string: authorized.token_string,
            webauthn_assertion: authorized.webauthn_assertion,
            email_assertion: authorized.email_assertion,
            zk_ticket_assertion: authorized.zk_ticket_assertion,
            message_sha256: authorized.message_sha256,
            derivation_id: authorized.derivation_id,
            valid_window: authorized.valid_window,
            key_derivation: authorized.key_derivation,
            relay_statement,
            relay_signature,
        }));

        Ok(SignRelaySetup {
            request_id,
            ring,
            message: authorized.message,
            context,
        })
    }

    /// Stage 5 (coordination): runs the threshold signing round across the ring's
    /// peers.
    pub(super) async fn coordinate_sign(
        &self,
        setup: SignRelaySetup,
    ) -> Result<Vec<u8>, SignError> {
        let coordinator = SignCoordinator::<D, S>::with_routes(self.state.clone(), self.routes);
        coordinator
            .initiate_signing(
                setup.request_id,
                setup.ring,
                setup.message,
                setup.context,
                SigningOptions::default(),
            )
            .await
    }
}

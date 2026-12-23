use super::verification::{
    verify_peer_ack, PeerAckVerification, PeerResponseVerification, PreResponseReportContext,
};
use super::{PreCoordinator, PreResponse};
use crate::app_state::AppState;
use crate::constants::PRE_COLLECTION_TIMEOUT;
use crate::helpers::identity::{
    determine_ring_node_id_from_peer_id, determine_session_node_id, extract_node_part,
    is_self_peer_id,
};
use crate::helpers::response_manager::ResponseInitOutcome;
use crate::helpers::ring::{
    is_ring_reshare_in_progress, load_ring_pub_poly_and_bundle, RingConfig,
};
use crate::pre::v0::error::{PreError, Result};
use crate::pre::v0::messages::{PreMessage, PreRequestContext, ReencryptRequest};
use crate::reporting::v0::observation::{offline_observation_from_pre_error, ReportObservation};
use crate::reporting::v0::queue_report;
use crate::reporting::v0::types::{ring_state_sha256, ReportedDocumentEvidence};
use crate::ring_state::RingShareBundle;
use bulletin::r#trait::RingPayload;
use crypto::context::ReaderAuthorizationContext;
use crypto::r#trait::{
    CryptoDeserialize, CryptoSerialize, DistKeyShare, Dkg, PriShare, PubShare, ReencryptReply,
    Secret, ThresholdDealer,
};
use crypto::{GroupAffine as G1Affine, ScalarField as Fr};
use crypto::{PolynomialCommitmentImpl, PubPolyImpl, SigShareInner, SignImpl, SignaturePoint};
use std::collections::HashSet;
use std::sync::Arc;

struct PreResponseDrainArgs<D: Dkg> {
    set: tokio::task::JoinSet<(String, Result<Option<PreMessage>>)>,
    ring: RingConfig,
    report_binding: PreReportBinding,
    request_id: String,
    object_id: String,
    rdr_pk_bytes: Vec<u8>,
    derivation: Option<Vec<u8>>,
    rdr_pk: D::PublicKey,
    pub_poly: D::PubPoly,
    enc_cmt: D::PublicKey,
    seen_node_ids: HashSet<u32>,
}

/// The polynomial for the ring's current PSS generation, and (when
/// `self_in_list`) this node's own share bundle for that same generation —
/// loaded from a single atomic `RingShareBundle` read (see the TOCTOU comment
/// in `resolve_reencryption_material`). `public_polynomial_hex` is the exact
/// hex string that read resolved to, on whichever branch — the authoritative
/// value `PreRequestContext::pinned_public_polynomial` is set from, since it
/// comes from the same snapshot as `pub_poly`/`local_share_bundle` rather than
/// an earlier, possibly-stale read.
struct ReencryptionMaterial<D: Dkg> {
    pub_poly: D::PubPoly,
    local_share_bundle: Option<RingShareBundle>,
    public_polynomial_hex: String,
}

/// The reader public key and ciphertext commitment this reencryption request
/// operates on, deserialized once up front.
struct ReencryptionRequestMaterial<D: Dkg> {
    rdr_pk: D::PublicKey,
    secret: Secret,
    enc_cmt: D::PublicKey,
}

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
    /// Initiate reencryption (initiator side)
    ///
    /// Sends reencryption requests to all ring nodes, collects responses,
    /// verifies them, and recovers the reencrypted commitment.
    ///
    /// Ring information is read from the bulletin by the service layer and
    /// provided via `ring`; the chain/ring binding for invalid-proof reports
    /// comes from the same payload fetch via `report_binding`. Request auth
    /// and object identity are in `ctx`.
    ///
    /// `local_reader_auth_context` is this node's own reader-authorization
    /// context, already built once by the service layer's stage 3 for ingress
    /// acceptance — reused here for the local-share path rather than being
    /// independently re-derived a second time for the same request (mirrors
    /// the existing precedent that `ciphertext_context` is likewise built
    /// once in stage 3 and never rebuilt for the local path; only the remote
    /// responder path in `handlers.rs` re-derives its own, for *other* nodes'
    /// requests). `reencrypt` still cryptographically re-verifies the
    /// signature regardless, so no check is skipped here.
    #[allow(clippy::too_many_arguments)]
    pub async fn initiate_reencryption(
        &self,
        request_id: String,
        ring: RingConfig,
        secret_bytes: Vec<u8>,
        ctx: PreRequestContext,
        report_binding: PreReportBinding,
        local_reader_auth_context: ReaderAuthorizationContext,
        secondary_actor_id: Option<String>,
    ) -> Result<Vec<u8>> {
        // Determine our node_id (if we're in the ring) - single source of truth
        let node_id_opt = determine_session_node_id(&self.app_state.node_key, &ring.peer_node_keys);

        // self_in_list derived from node_id - guarantees consistency
        let self_in_list = node_id_opt.is_some();

        // 0 is a safe sentinel: DKG node_ids are 1-indexed, so 0 means "external requester"
        let node_id = node_id_opt.unwrap_or(0);

        // Count how many peers we'll actually contact (excluding self)
        let actual_peer_count = if self_in_list {
            ring.peer_ids.len() - 1
        } else {
            ring.peer_ids.len()
        };

        tracing::info!(
            request_id = %request_id,
            peer_count = actual_peer_count,
            self_in_list = self_in_list,
            threshold = ring.threshold,
            "PRE Coordinator: Initiating reencryption"
        );

        // Build the list of peers we expect responses from (everyone except self)
        let expected_peers: Vec<String> = ring
            .peer_ids
            .iter()
            .filter(|pid| !is_self_peer_id(&self.app_state.network, pid))
            .cloned()
            .collect();

        // Initialize response collection before calling inner function
        // This allows us to guarantee cleanup regardless of how inner function exits
        let request_id_for_cleanup = request_id.clone();
        match self
            .app_state
            .pre_response_state
            .init_response_for_version(self.routes.version, request_id.clone(), &expected_peers)
            .await
        {
            ResponseInitOutcome::Created => {}
            ResponseInitOutcome::AlreadyExists => {
                return Err(PreError::ProtocolError(format!(
                    "PRE response state already exists for request {request_id}"
                )));
            }
            ResponseInitOutcome::LimitReached => {
                return Err(PreError::ProtocolError(
                    "PRE response limit exceeded, too many pending requests".to_string(),
                ));
            }
        }

        // Execute inner function and ensure cleanup happens regardless of result
        let result = self
            .initiate_reencryption_inner(
                request_id,
                ring,
                secret_bytes,
                node_id,
                self_in_list,
                actual_peer_count,
                ctx,
                report_binding,
                local_reader_auth_context,
                secondary_actor_id,
            )
            .await;

        // Always cleanup response state regardless of success or failure.
        // Pool connections are permanent — no per-request eviction needed.
        self.app_state
            .pre_response_state
            .remove_response_for_version(self.routes.version, &request_id_for_cleanup)
            .await;

        result
    }

    /// Inner implementation of initiate_reencryption
    ///
    /// This is separated so that cleanup can be guaranteed by the outer function.
    /// Assumes init_pre_response has already been called.
    ///
    /// The pipeline is a sequence of named stages: resolve key material for the
    /// right PSS generation, deserialize the request's reader key/secret,
    /// collect verified shares (local + network), then recover and encode the
    /// reencrypted commitment.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn initiate_reencryption_inner(
        &self,
        request_id: String,
        ring: RingConfig,
        secret_bytes: Vec<u8>,
        node_id: u32,
        self_in_list: bool,
        actual_peer_count: usize,
        mut ctx: PreRequestContext,
        report_binding: PreReportBinding,
        local_reader_auth_context: ReaderAuthorizationContext,
        secondary_actor_id: Option<String>,
    ) -> Result<Vec<u8>> {
        let material = self
            .resolve_reencryption_material(&ring, self_in_list, actual_peer_count)
            .await?;
        // Pin from the exact snapshot `material` was just resolved from — not from
        // whatever `prepare_pre_relay` left on `ctx` — so every peer this request
        // dispatches to, and our own local share below, are checked against the same
        // generation this node is itself using. See `ReencryptionMaterial`'s doc comment.
        ctx.pinned_public_polynomial = material.public_polynomial_hex.clone();
        let request_material = Self::resolve_reencryption_request(&ctx, &secret_bytes)?;

        if self_in_list {
            let (document, ring_payload) =
                crate::pre::v0::helpers::resolve_document_and_ring_payloads(
                    &*self.app_state.bulletin,
                    &ctx.object_id,
                    self.routes.version,
                    ctx.document.clone(),
                )
                .await?;
            crate::pre::v0::helpers::check_share_access(
                &*self.app_state.authz,
                self.app_state.zk_ticket_enabled,
                &*self.app_state.bulletin,
                &ring_payload,
                &document,
                &ctx,
                &local_reader_auth_context.resolved_actor,
                &self.app_state.ticket_spend_cache,
                secondary_actor_id.as_deref(),
            )
            .await?;
        }

        let dealer = T::new();

        // Note: Cleanup is handled by the outer initiate_reencryption function, on
        // either branch below.
        let Some(endpoint) =
            super::stored_delivery::select_pre_share_endpoint(&ring.pre_share_endpoints)
        else {
            let mut verified_shares: Vec<PubShare<D::PublicKey>> = Vec::new();
            let mut seen_node_ids: HashSet<u32> = HashSet::new();

            if let Some(share) = Self::compute_local_reencryption_share(
                &dealer,
                self_in_list,
                &material,
                &request_material,
                &ctx,
                &local_reader_auth_context,
            )? {
                seen_node_ids.insert(share.i);
                verified_shares.push(share);
            }

            let already_verified = verified_shares.len();
            verified_shares.extend(
                self.collect_network_reencryption_shares(
                    &dealer,
                    &request_id,
                    &ring,
                    node_id,
                    &ctx,
                    &report_binding,
                    &material,
                    &request_material,
                    &mut seen_node_ids,
                    already_verified,
                )
                .await?,
            );

            return self
                .finalize_reencryption(&dealer, verified_shares, &ring, secret_bytes, &request_id)
                .await;
        };

        // This ring stores shares in Defra instead of collecting them directly — the
        // same pipeline shape (local contribution + network collection + finalize),
        // but acks replace shares and there is no Lagrange recovery. See
        // `verify_peer_ack`'s doc comment for why this is a parallel pipeline rather
        // than a generalization of the one above: an ack has no cryptographic proof
        // to verify, only identity/context.
        let mut entries: Vec<pre_share::PreShareManifestEntry> = Vec::new();
        let mut seen_node_ids: HashSet<u32> = HashSet::new();

        if let Some(entry) = self
            .compute_local_stored_contribution(
                &dealer,
                self_in_list,
                &material,
                &request_material,
                &ctx,
                &local_reader_auth_context,
                &report_binding,
                &request_id,
                endpoint,
            )
            .await?
        {
            seen_node_ids.insert(entry.from_node_id);
            entries.push(entry);
        }

        let already_verified = entries.len();
        entries.extend(
            self.collect_network_reencryption_acks(
                &request_id,
                &ring,
                node_id,
                &ctx,
                &mut seen_node_ids,
                already_verified,
            )
            .await?,
        );

        self.finalize_stored_reencryption(entries, &ring, &ctx, secret_bytes, &request_id)
            .await
    }

    /// Load the public polynomial and (when self_in_list) the local share bundle
    /// from a SINGLE atomic read of RingShareBundle.
    ///
    /// Without this, there is a TOCTOU race: the service layer reads the polynomial
    /// in one bundle read, then `self_in_list` reads the share in a second bundle
    /// read.  If PSS Phase 4 fires between those two reads it updates the bundle
    /// atomically (new share + new polynomial together), so the two reads can see
    /// different generations.  A self-share from generation N+1 combined via
    /// Lagrange with peer shares from generation N produces a wrong xnc_cmt,
    /// which passes AES-GCM tag verification with a wrong key → "authentication
    /// failed".
    ///
    /// Loading both fields from the same snapshot guarantees they are always from
    /// the same PSS generation, so Lagrange interpolation is correct. Also
    /// validates threshold feasibility before any network round-trip.
    async fn resolve_reencryption_material(
        &self,
        ring: &RingConfig,
        self_in_list: bool,
        actual_peer_count: usize,
    ) -> Result<ReencryptionMaterial<D>> {
        let (pub_poly, local_share_bundle, public_polynomial_hex) =
            load_ring_pub_poly_and_bundle::<D>(&self.app_state.local_storage, ring, self_in_list)
                .map_err(PreError::Deserialization)?;

        // Validate we have enough potential shares to meet threshold
        // If we're in the list, we can contribute our own share locally
        let potential_shares = if self_in_list {
            actual_peer_count + 1 // peers + our local share
        } else {
            actual_peer_count
        };

        if potential_shares < ring.threshold {
            return Err(PreError::InsufficientShares {
                got: potential_shares,
                need: ring.threshold,
            });
        }

        Ok(ReencryptionMaterial {
            pub_poly,
            local_share_bundle,
            public_polynomial_hex,
        })
    }

    /// Deserialize the reader public key and secret (to get `enc_cmt`) this
    /// request operates on.
    fn resolve_reencryption_request(
        ctx: &PreRequestContext,
        secret_bytes: &[u8],
    ) -> Result<ReencryptionRequestMaterial<D>> {
        let rdr_pk = <D::PublicKey>::from_bytes(&ctx.rdr_pk_bytes[..]).map_err(|e| {
            PreError::Deserialization(format!("Failed to deserialize reader public key: {}", e))
        })?;

        let secret: Secret = serde_json::from_slice(secret_bytes).map_err(|e| {
            PreError::Deserialization(format!("Failed to deserialize secret: {}", e))
        })?;

        let enc_cmt = <D::PublicKey>::from_bytes(&secret.enc_cmt[..]).map_err(|e| {
            PreError::Deserialization(format!("Failed to deserialize enc_cmt: {}", e))
        })?;

        Ok(ReencryptionRequestMaterial {
            rdr_pk,
            secret,
            enc_cmt,
        })
    }

    /// Compute and verify our own reencryption share, if we're in the peer
    /// list. Unlike the network path, a missing local bundle here is a hard
    /// error (not a soft skip) — `self_in_list` means the caller expects us to
    /// contribute a share.
    fn compute_local_reencryption_share(
        dealer: &T,
        self_in_list: bool,
        material: &ReencryptionMaterial<D>,
        request_material: &ReencryptionRequestMaterial<D>,
        ctx: &PreRequestContext,
        local_reader_auth_context: &ReaderAuthorizationContext,
    ) -> Result<Option<PubShare<D::PublicKey>>> {
        if !self_in_list {
            return Ok(None);
        }

        let bundle = material.local_share_bundle.as_ref().ok_or_else(|| {
            PreError::Storage("Local share bundle missing for ring member".to_string())
        })?;
        let pri_share =
            PriShare::<D::ShareValue>::from_bytes(&bundle.share_bytes).map_err(|error| {
                PreError::Deserialization(format!("Failed to deserialize local share: {}", error))
            })?;
        let dist_key_share = DistKeyShare { pri_share };

        let reply = dealer
            .reencrypt(
                &dist_key_share,
                &request_material.secret,
                &request_material.rdr_pk,
                local_reader_auth_context,
                &ctx.rdr_pk_signature,
            )
            .map_err(|error| PreError::Crypto(format!("Local reencryption failed: {}", error)))?;

        if dealer
            .verify(
                &request_material.rdr_pk,
                &material.pub_poly,
                &request_material.enc_cmt,
                &reply,
                ctx.derivation.as_deref(),
            )
            .inspect_err(|error| {
                tracing::error!(
                    from_node_id = reply.share.i,
                    error = %error,
                    "PRE Coordinator: Local share verification failed"
                );
            })
            .is_ok()
        {
            tracing::debug!(
                from_node_id = reply.share.i,
                "PRE Coordinator: Added local share"
            );
            Ok(Some(reply.share.clone()))
        } else {
            Ok(None)
        }
    }

    /// Compute, sign, and upload our own stored-delivery share, if we're in the peer
    /// list. Mirrors `compute_local_reencryption_share`'s shape (a missing local
    /// bundle is a hard error when `self_in_list`, matching that function's own
    /// reasoning), but unlike direct mode, our own share is never implicitly trusted
    /// just because we computed it locally — every participant's contribution,
    /// including ours, becomes a signed, Defra-stored envelope the reader verifies
    /// independently later.
    #[allow(clippy::too_many_arguments)]
    async fn compute_local_stored_contribution(
        &self,
        dealer: &T,
        self_in_list: bool,
        material: &ReencryptionMaterial<D>,
        request_material: &ReencryptionRequestMaterial<D>,
        ctx: &PreRequestContext,
        local_reader_auth_context: &ReaderAuthorizationContext,
        report_binding: &PreReportBinding,
        request_id: &str,
        endpoint: &str,
    ) -> Result<Option<pre_share::PreShareManifestEntry>> {
        if !self_in_list {
            return Ok(None);
        }

        let bundle = material.local_share_bundle.as_ref().ok_or_else(|| {
            PreError::Storage("Local share bundle missing for ring member".to_string())
        })?;
        let pri_share =
            PriShare::<D::ShareValue>::from_bytes(&bundle.share_bytes).map_err(|error| {
                PreError::Deserialization(format!("Failed to deserialize local share: {}", error))
            })?;
        let dist_key_share = DistKeyShare { pri_share };

        let reply = dealer
            .reencrypt(
                &dist_key_share,
                &request_material.secret,
                &request_material.rdr_pk,
                local_reader_auth_context,
                &ctx.rdr_pk_signature,
            )
            .map_err(|error| PreError::Crypto(format!("Local reencryption failed: {}", error)))?;

        dealer
            .verify(
                &request_material.rdr_pk,
                &material.pub_poly,
                &request_material.enc_cmt,
                &reply,
                ctx.derivation.as_deref(),
            )
            .map_err(|error| {
                PreError::Crypto(format!("Local share failed self-verification: {}", error))
            })?;

        let ack = super::stored_delivery::build_and_store_envelope::<D, T>(
            &self.app_state,
            &reply,
            super::stored_delivery::StoredShareParams {
                chain_id: report_binding.chain_id.clone(),
                ring_id: report_binding.ring_id.clone(),
                ring_pk: report_binding.ring_pk.clone(),
                ring_state_sha256: report_binding.ring_state_sha256.clone(),
                protocol_version: self.routes.version,
                request_id,
                object_id: &ctx.object_id,
                rdr_pk_bytes: &ctx.rdr_pk_bytes,
                derivation: ctx.derivation.as_deref(),
                document_inline: report_binding.inline_document.is_some(),
                timestamp: report_binding.timestamp,
                pinned_public_polynomial: ctx.pinned_public_polynomial.clone(),
                endpoint,
            },
        )
        .await?;

        tracing::debug!(
            from_node_id = ack.from_node_id,
            "PRE Coordinator: Added local stored-delivery contribution"
        );

        Ok(Some(pre_share::PreShareManifestEntry {
            from_node_id: ack.from_node_id,
            responder_node_key: self.app_state.node_key.clone(),
            defra_locator: ack.defra_locator,
        }))
    }

    /// Request reencryption shares from peers, collect verified responses
    /// until threshold or timeout, hand off stragglers to a background drain,
    /// then pick up anything that was already stored before cancellation.
    /// Threaded via `seen_node_ids` so the drain and the already-stored pass
    /// don't double count a share this call already saw.
    #[allow(clippy::too_many_arguments)]
    async fn collect_network_reencryption_shares(
        &self,
        dealer: &T,
        request_id: &str,
        ring: &RingConfig,
        node_id: u32,
        ctx: &PreRequestContext,
        report_binding: &PreReportBinding,
        material: &ReencryptionMaterial<D>,
        request_material: &ReencryptionRequestMaterial<D>,
        seen_node_ids: &mut HashSet<u32>,
        already_verified_count: usize,
    ) -> Result<Vec<PubShare<D::PublicKey>>> {
        let pub_poly = &material.pub_poly;
        let rdr_pk = &request_material.rdr_pk;
        let enc_cmt = &request_material.enc_cmt;

        let mut verified_shares: Vec<PubShare<D::PublicKey>> = Vec::new();
        let min_needed_from_network = ring.threshold.saturating_sub(already_verified_count);

        // 4. Send reencryption requests to all peers concurrently and receive responses
        // Note: init_pre_response is called by the outer function to ensure cleanup on all paths
        // node_id is already obtained from DKG session above
        let mut set = tokio::task::JoinSet::new();

        if min_needed_from_network > 0 {
            for peer_id_str in &ring.peer_ids {
                // Skip self - don't try to connect to ourselves
                if is_self_peer_id(&self.app_state.network, peer_id_str) {
                    tracing::debug!(peer_id = %peer_id_str, "Skipping self when sending reencrypt request");
                    continue;
                }

                let request = PreMessage::ReencryptRequest(Box::new(ReencryptRequest {
                    request_id: request_id.to_string(),
                    from_node_id: node_id,
                    context: ctx.clone(),
                }));

                let peer_id = peer_id_str.clone();
                let req_id = request_id.to_string();
                let app_state = self.app_state.clone();
                let routes = self.routes;

                // Spawn a task for each peer to send request and receive response
                // Note: Creating new coordinator is cheap (just holds Arc<AppState>)
                set.spawn(async move {
                    let coordinator = PreCoordinator::<D, T>::with_routes(app_state, routes);
                    let result = coordinator
                        .send_request_and_receive_response(&peer_id, request, &req_id)
                        .await;
                    (peer_id, result)
                });
            }
        }

        // Wait until we have enough verified shares from the network or the overall
        // deadline fires.
        let mut successful_responses = 0usize;
        if min_needed_from_network > 0 {
            match tokio::time::timeout(PRE_COLLECTION_TIMEOUT, async {
                while let Some(res) = set.join_next().await {
                    match res {
                        Ok((peer_id, Ok(Some(response)))) => {
                            let Some(expected_node_id) =
                                determine_ring_node_id_from_peer_id(&peer_id, ring)
                            else {
                                tracing::error!(
                                    peer_id = %peer_id,
                                    "PRE Coordinator: accepted response from peer outside ring"
                                );
                                continue;
                            };
                            let Some((accused_node_key, accused_route)) =
                                ring_member_for_peer(ring, &peer_id)
                            else {
                                tracing::error!(
                                    peer_id = %peer_id,
                                    "PRE Coordinator: accepted response from peer without node key"
                                );
                                continue;
                            };
                            let report_context = report_binding.response_report_context(
                                self.routes.version,
                                request_id,
                                accused_node_key,
                                accused_route,
                                &ctx.object_id,
                                ctx.rdr_pk_bytes.clone(),
                                ctx.derivation.clone(),
                            );
                            match Self::verify_peer_response(
                                dealer,
                                response,
                                rdr_pk,
                                pub_poly,
                                enc_cmt,
                                ctx.derivation.as_deref(),
                                expected_node_id,
                                &report_context,
                                seen_node_ids,
                            ) {
                                PeerResponseVerification::Verified(share) => {
                                    verified_shares.push(share);
                                    successful_responses += 1;
                                    if successful_responses >= min_needed_from_network {
                                        break;
                                    }
                                }
                                PeerResponseVerification::InvalidProof(observation) => {
                                    let _ = queue_report::<D, SignImpl>(
                                        self.app_state.clone(),
                                        self.routes,
                                        ReportObservation::InvalidCryptoResponse(observation),
                                    )
                                    .await
                                    .inspect_err(|error| {
                                        tracing::warn!(
                                            peer_id = %peer_id,
                                            error = %error,
                                            "Failed to queue PRE invalid-proof report observation"
                                        );
                                    });
                                }
                                PeerResponseVerification::Rejected => {}
                            }
                        }
                        Ok((_, Ok(None))) => {}
                        Ok((peer_id, Err(e))) => {
                            tracing::warn!(
                                request_id = %request_id,
                                peer_id = %peer_id,
                                error = %e,
                                "PRE peer request failed"
                            );
                            if let Some(observation) = offline_observation_from_pre_error(
                                ring,
                                &peer_id,
                                &e,
                                self.routes.version,
                                request_id,
                            ) {
                                let _ = queue_report::<D, SignImpl>(
                                    self.app_state.clone(),
                                    self.routes,
                                    ReportObservation::NodeOffline(observation),
                                )
                                .await
                                .inspect_err(|error| {
                                    tracing::warn!(
                                        peer_id = %peer_id,
                                        error = %error,
                                        "Failed to queue offline report observation"
                                    );
                                });
                            }
                        }
                        Err(e) => {
                            tracing::error!(error = ?e, "Peer reencrypt task panicked");
                        }
                    }
                }
                Ok::<(), PreError>(())
            })
            .await
            {
                Ok(result) => result?,
                Err(_) => {
                    tracing::warn!(
                        request_id = %request_id,
                        "PRE collection timed out; proceeding with partial responses"
                    );
                }
            }
        }

        // Drain remaining peer tasks in the background so results that arrive after
        // the collection loop broke early (threshold met or timeout) still trigger
        // reports: transport errors map to offline observations, and signed responses
        // whose proofs fail verification map to invalid-proof observations. Without
        // the latter, a bad proof that loses the race against threshold completion —
        // the common case in a healthy ring — would go unreported.
        self.spawn_response_drain(PreResponseDrainArgs {
            set,
            ring: ring.clone(),
            report_binding: report_binding.clone(),
            request_id: request_id.to_string(),
            object_id: ctx.object_id.clone(),
            rdr_pk_bytes: ctx.rdr_pk_bytes.clone(),
            derivation: ctx.derivation.clone(),
            rdr_pk: *rdr_pk,
            pub_poly: pub_poly.clone(),
            enc_cmt: *enc_cmt,
            seen_node_ids: seen_node_ids.clone(),
        });

        // 5. Collect any responses that were already stored before cancellation and
        // verify the ones we have not counted yet.
        let collected_responses = self
            .app_state
            .pre_response_state
            .take_authenticated_responses_for_version(self.routes.version, request_id)
            .await
            .ok_or_else(|| {
                PreError::Timeout(format!("No responses found for request {}", request_id))
            })?;

        for response in collected_responses {
            let Some(expected_node_id) =
                determine_ring_node_id_from_peer_id(&response.sender_peer_hex, ring)
            else {
                tracing::error!(
                    sender_peer = %response.sender_peer_hex,
                    "PRE Coordinator: stored response from peer outside ring"
                );
                continue;
            };
            let Some((accused_node_key, accused_route)) =
                ring_member_for_peer(ring, &response.sender_peer_hex)
            else {
                tracing::error!(
                    sender_peer = %response.sender_peer_hex,
                    "PRE Coordinator: stored response from peer without node key"
                );
                continue;
            };
            let report_context = report_binding.response_report_context(
                self.routes.version,
                request_id,
                accused_node_key,
                accused_route,
                &ctx.object_id,
                ctx.rdr_pk_bytes.clone(),
                ctx.derivation.clone(),
            );
            match Self::verify_peer_response(
                dealer,
                response.message,
                rdr_pk,
                pub_poly,
                enc_cmt,
                ctx.derivation.as_deref(),
                expected_node_id,
                &report_context,
                seen_node_ids,
            ) {
                PeerResponseVerification::Verified(share) => {
                    verified_shares.push(share);
                }
                PeerResponseVerification::InvalidProof(observation) => {
                    let _ = queue_report::<D, SignImpl>(
                        self.app_state.clone(),
                        self.routes,
                        ReportObservation::InvalidCryptoResponse(observation),
                    )
                    .await
                    .inspect_err(|error| {
                        tracing::warn!(
                            sender_peer = %response.sender_peer_hex,
                            error = %error,
                            "Failed to queue PRE invalid-proof report observation"
                        );
                    });
                }
                PeerResponseVerification::Rejected => {}
            }
        }

        Ok(verified_shares)
    }

    /// Request stored-delivery acks from peers, collect verified ones until
    /// threshold or timeout, hand off stragglers to a background drain, then pick
    /// up anything already stored before cancellation. Mirrors
    /// `collect_network_reencryption_shares`'s shape exactly, but there is no
    /// cryptographic proof to verify here (see `verify_peer_ack`'s doc comment) —
    /// only identity/context — so there is no `InvalidProof` branch, just
    /// `Verified`/`Rejected`.
    async fn collect_network_reencryption_acks(
        &self,
        request_id: &str,
        ring: &RingConfig,
        node_id: u32,
        ctx: &PreRequestContext,
        seen_node_ids: &mut HashSet<u32>,
        already_verified_count: usize,
    ) -> Result<Vec<pre_share::PreShareManifestEntry>> {
        let mut entries: Vec<pre_share::PreShareManifestEntry> = Vec::new();
        let min_needed_from_network = ring.threshold.saturating_sub(already_verified_count);

        let mut set = tokio::task::JoinSet::new();

        if min_needed_from_network > 0 {
            for peer_id_str in &ring.peer_ids {
                if is_self_peer_id(&self.app_state.network, peer_id_str) {
                    tracing::debug!(peer_id = %peer_id_str, "Skipping self when sending reencrypt request");
                    continue;
                }

                let request = PreMessage::ReencryptRequest(Box::new(ReencryptRequest {
                    request_id: request_id.to_string(),
                    from_node_id: node_id,
                    context: ctx.clone(),
                }));

                let peer_id = peer_id_str.clone();
                let req_id = request_id.to_string();
                let app_state = self.app_state.clone();
                let routes = self.routes;

                set.spawn(async move {
                    let coordinator = PreCoordinator::<D, T>::with_routes(app_state, routes);
                    let result = coordinator
                        .send_request_and_receive_response(&peer_id, request, &req_id)
                        .await;
                    (peer_id, result)
                });
            }
        }

        let mut successful_acks = 0usize;
        if min_needed_from_network > 0 {
            match tokio::time::timeout(PRE_COLLECTION_TIMEOUT, async {
                while let Some(res) = set.join_next().await {
                    match res {
                        Ok((peer_id, Ok(Some(response)))) => {
                            let Some(expected_node_id) =
                                determine_ring_node_id_from_peer_id(&peer_id, ring)
                            else {
                                tracing::error!(
                                    peer_id = %peer_id,
                                    "PRE Coordinator: accepted ack from peer outside ring"
                                );
                                continue;
                            };
                            let Some(accused_node_key) = node_key_for_peer(ring, &peer_id) else {
                                tracing::error!(
                                    peer_id = %peer_id,
                                    "PRE Coordinator: accepted ack from peer without node key"
                                );
                                continue;
                            };
                            match verify_peer_ack(
                                response,
                                expected_node_id,
                                accused_node_key,
                                request_id,
                                &ctx.pinned_public_polynomial,
                                seen_node_ids,
                            ) {
                                PeerAckVerification::Verified(entry) => {
                                    entries.push(entry);
                                    successful_acks += 1;
                                    if successful_acks >= min_needed_from_network {
                                        break;
                                    }
                                }
                                PeerAckVerification::Rejected => {}
                            }
                        }
                        Ok((_, Ok(None))) => {}
                        Ok((peer_id, Err(e))) => {
                            tracing::warn!(
                                request_id = %request_id,
                                peer_id = %peer_id,
                                error = %e,
                                "PRE peer stored-delivery request failed"
                            );
                            if let Some(observation) = offline_observation_from_pre_error(
                                ring,
                                &peer_id,
                                &e,
                                self.routes.version,
                                request_id,
                            ) {
                                let _ = queue_report::<D, SignImpl>(
                                    self.app_state.clone(),
                                    self.routes,
                                    ReportObservation::NodeOffline(observation),
                                )
                                .await
                                .inspect_err(|error| {
                                    tracing::warn!(
                                        peer_id = %peer_id,
                                        error = %error,
                                        "Failed to queue offline report observation"
                                    );
                                });
                            }
                        }
                        Err(e) => {
                            tracing::error!(error = ?e, "Peer stored-delivery task panicked");
                        }
                    }
                }
                Ok::<(), PreError>(())
            })
            .await
            {
                Ok(result) => result?,
                Err(_) => {
                    tracing::warn!(
                        request_id = %request_id,
                        "PRE ack collection timed out; proceeding with partial acks"
                    );
                }
            }
        }

        // Drain remaining peer tasks in the background so late transport failures
        // still trigger offline-observation reports. Unlike the direct-mode drain,
        // a late *valid* ack has no in-flight upload to clean up — the upload it
        // describes already finished (that's how the ack exists at all) — so there's
        // nothing to do with it once the manifest (if threshold was already met) has
        // already been returned; see the plan's cleanup-policy note.
        self.spawn_stored_ack_drain(StoredAckDrainArgs {
            set,
            ring: ring.clone(),
            request_id: request_id.to_string(),
            pinned_public_polynomial: ctx.pinned_public_polynomial.clone(),
            seen_node_ids: seen_node_ids.clone(),
        });

        let collected_responses = self
            .app_state
            .pre_response_state
            .take_authenticated_responses_for_version(self.routes.version, request_id)
            .await
            .ok_or_else(|| {
                PreError::Timeout(format!("No responses found for request {}", request_id))
            })?;

        for response in collected_responses {
            let Some(expected_node_id) =
                determine_ring_node_id_from_peer_id(&response.sender_peer_hex, ring)
            else {
                tracing::error!(
                    sender_peer = %response.sender_peer_hex,
                    "PRE Coordinator: stored ack from peer outside ring"
                );
                continue;
            };
            let Some(accused_node_key) = node_key_for_peer(ring, &response.sender_peer_hex) else {
                tracing::error!(
                    sender_peer = %response.sender_peer_hex,
                    "PRE Coordinator: stored ack from peer without node key"
                );
                continue;
            };
            match verify_peer_ack(
                response.message,
                expected_node_id,
                accused_node_key,
                request_id,
                &ctx.pinned_public_polynomial,
                seen_node_ids,
            ) {
                PeerAckVerification::Verified(entry) => entries.push(entry),
                PeerAckVerification::Rejected => {}
            }
        }

        Ok(entries)
    }

    /// Check we recovered enough shares, recover the reencrypted commitment,
    /// and encode the final response bytes.
    async fn finalize_reencryption(
        &self,
        dealer: &T,
        verified_shares: Vec<PubShare<D::PublicKey>>,
        ring: &RingConfig,
        secret_bytes: Vec<u8>,
        request_id: &str,
    ) -> Result<Vec<u8>> {
        // 6. Check if we have enough verified shares
        if verified_shares.len() < ring.threshold {
            if is_ring_reshare_in_progress(&ring.ring_pk_bytes, &self.app_state.dkg_session_state)
                .await
            {
                tracing::info!(
                    request_id = %request_id,
                    "PRE Coordinator: insufficient shares due to ongoing reshare"
                );
                return Err(PreError::ReshareInProgress);
            }
            return Err(PreError::InsufficientShares {
                got: verified_shares.len(),
                need: ring.threshold,
            });
        }

        // 7. Recover the reencrypted commitment
        let xnc_cmt_opt = dealer
            .recover(&verified_shares, ring.threshold, ring.total_participants)
            .map_err(|e| {
                PreError::RecoveryFailed(format!("Failed to recover commitment: {}", e))
            })?;

        let xnc_cmt = xnc_cmt_opt
            .ok_or_else(|| PreError::RecoveryFailed("Recovery returned None".to_string()))?;

        // 8. Serialize xnc_cmt to bytes then hex using trait method
        let xnc_cmt_bytes = CryptoSerialize::to_bytes(&xnc_cmt)
            .map_err(|e| PreError::Serialization(format!("Failed to serialize xnc_cmt: {}", e)))?;
        let xnc_cmt_hex = hex::encode(&xnc_cmt_bytes);

        // 9. Deserialize secret from bytes
        let secret: Secret = serde_json::from_slice(&secret_bytes).map_err(|e| {
            PreError::Deserialization(format!("Failed to deserialize secret: {}", e))
        })?;

        // 10. Create the coordinator output. The service layer wraps this into a
        // PreReencryptResponse with the ciphertext-binding context it verified.
        let pre_response = PreResponse::Direct {
            xnc_cmt: xnc_cmt_hex,
            secret,
        };

        // 11. Serialize response to JSON bytes
        let response_bytes = serde_json::to_vec(&pre_response)
            .map_err(|e| PreError::Serialization(format!("Failed to serialize response: {}", e)))?;

        tracing::info!(
            request_id = %request_id,
            "PRE Coordinator: Successfully recovered reencrypted commitment"
        );

        Ok(response_bytes)
    }

    /// Check we collected enough stored-delivery acks and assemble the coordinator's
    /// half of the retrieval manifest (everything but `context` — see
    /// `PreResponse::Stored`'s doc comment for why that's the service layer's job).
    /// No Lagrange recovery: unlike `finalize_reencryption`, this never touches the
    /// share contents themselves.
    async fn finalize_stored_reencryption(
        &self,
        entries: Vec<pre_share::PreShareManifestEntry>,
        ring: &RingConfig,
        ctx: &PreRequestContext,
        secret_bytes: Vec<u8>,
        request_id: &str,
    ) -> Result<Vec<u8>> {
        if entries.len() < ring.threshold {
            if is_ring_reshare_in_progress(&ring.ring_pk_bytes, &self.app_state.dkg_session_state)
                .await
            {
                tracing::info!(
                    request_id = %request_id,
                    "PRE Coordinator: insufficient stored-delivery acks due to ongoing reshare"
                );
                return Err(PreError::ReshareInProgress);
            }
            return Err(PreError::InsufficientShares {
                got: entries.len(),
                need: ring.threshold,
            });
        }

        let secret: Secret = serde_json::from_slice(&secret_bytes).map_err(|e| {
            PreError::Deserialization(format!("Failed to deserialize secret: {}", e))
        })?;

        let pre_response = PreResponse::Stored(Box::new(super::StoredPreResponse {
            request_id: request_id.to_string(),
            ring_id: ring.ring_id.clone(),
            ring_pk: hex::encode(&ring.ring_pk_bytes),
            threshold: ring.threshold,
            total_participants: ring.total_participants,
            pinned_public_polynomial: ctx.pinned_public_polynomial.clone(),
            rdr_pk_bytes: ctx.rdr_pk_bytes.clone(),
            object_id: ctx.object_id.clone(),
            secret,
            pre_share_endpoints: ring.pre_share_endpoints.clone(),
            entries,
        }));

        let response_bytes = serde_json::to_vec(&pre_response)
            .map_err(|e| PreError::Serialization(format!("Failed to serialize response: {}", e)))?;

        tracing::info!(
            request_id = %request_id,
            "PRE Coordinator: Successfully assembled stored-delivery manifest"
        );

        Ok(response_bytes)
    }

    /// Drain remaining peer tasks in the background so results that arrive
    /// after the collection loop broke early still reach `queue_report`:
    /// transport errors become offline observations and signed responses that
    /// fail proof verification become invalid-proof observations. Verified
    /// shares arriving here are simply logged — the request already completed.
    fn spawn_response_drain(&self, args: PreResponseDrainArgs<D>) {
        let app_state = self.app_state.clone();
        let routes = self.routes;
        tokio::spawn(async move {
            Self::run_pre_response_drain(app_state, routes, args).await;
        });
    }

    async fn run_pre_response_drain(
        app_state: Arc<AppState<D>>,
        routes: &'static network::ProtocolRoutes,
        mut args: PreResponseDrainArgs<D>,
    ) {
        let dealer = T::new();
        let deadline = tokio::time::Instant::now() + PRE_COLLECTION_TIMEOUT;
        while let Ok(Some(result)) = tokio::time::timeout_at(deadline, args.set.join_next()).await {
            Self::handle_pre_drain_result(&app_state, routes, &dealer, &mut args, result).await;
        }
    }

    async fn handle_pre_drain_result(
        app_state: &Arc<AppState<D>>,
        routes: &'static network::ProtocolRoutes,
        dealer: &T,
        args: &mut PreResponseDrainArgs<D>,
        result: std::result::Result<(String, Result<Option<PreMessage>>), tokio::task::JoinError>,
    ) {
        match result {
            Ok((peer_id, Ok(Some(response)))) => {
                Self::handle_pre_drain_response(app_state, routes, dealer, args, peer_id, response)
                    .await;
            }
            Ok((peer_id, Err(e))) => {
                tracing::warn!(
                    peer_id = %peer_id,
                    error = %e,
                    "PRE peer request failed (post-threshold drain)"
                );
                if let Some(observation) = offline_observation_from_pre_error(
                    &args.ring,
                    &peer_id,
                    &e,
                    routes.version,
                    &args.request_id,
                ) {
                    let _ = queue_report::<D, SignImpl>(
                        app_state.clone(),
                        routes,
                        ReportObservation::NodeOffline(observation),
                    )
                    .await
                    .inspect_err(|error| {
                        tracing::warn!(
                            peer_id = %peer_id,
                            error = %error,
                            "Failed to queue offline report observation (post-threshold drain)"
                        );
                    });
                }
            }
            Ok((_, Ok(None))) => {}
            Err(join_err) => {
                tracing::error!(
                    error = ?join_err,
                    "Peer reencrypt task panicked in response drain"
                );
            }
        }
    }

    async fn handle_pre_drain_response(
        app_state: &Arc<AppState<D>>,
        routes: &'static network::ProtocolRoutes,
        dealer: &T,
        args: &mut PreResponseDrainArgs<D>,
        peer_id: String,
        response: PreMessage,
    ) {
        let Some((expected_node_id, report_context)) =
            Self::build_pre_drain_report_context(routes, args, &peer_id)
        else {
            return;
        };

        match Self::verify_peer_response(
            dealer,
            response,
            &args.rdr_pk,
            &args.pub_poly,
            &args.enc_cmt,
            args.derivation.as_deref(),
            expected_node_id,
            &report_context,
            &mut args.seen_node_ids,
        ) {
            PeerResponseVerification::InvalidProof(observation) => {
                let _ = queue_report::<D, SignImpl>(
                    app_state.clone(),
                    routes,
                    ReportObservation::InvalidCryptoResponse(observation),
                )
                .await
                .inspect_err(|error| {
                    tracing::warn!(
                        peer_id = %peer_id,
                        error = %error,
                        "Failed to queue PRE invalid-proof report observation (post-threshold drain)"
                    );
                });
            }
            PeerResponseVerification::Verified(_) => {
                tracing::debug!(
                    peer_id = %peer_id,
                    "PRE Coordinator: valid share arrived after collection completed"
                );
            }
            PeerResponseVerification::Rejected => {}
        }
    }

    fn build_pre_drain_report_context(
        routes: &'static network::ProtocolRoutes,
        args: &PreResponseDrainArgs<D>,
        peer_id: &str,
    ) -> Option<(u32, PreResponseReportContext)> {
        let Some(expected_node_id) = determine_ring_node_id_from_peer_id(peer_id, &args.ring)
        else {
            tracing::error!(
                peer_id = %peer_id,
                "PRE Coordinator: late response from peer outside ring"
            );
            return None;
        };
        let Some((accused_node_key, accused_route)) = ring_member_for_peer(&args.ring, peer_id)
        else {
            tracing::error!(
                peer_id = %peer_id,
                "PRE Coordinator: late response from peer without node key"
            );
            return None;
        };

        Some((
            expected_node_id,
            args.report_binding.response_report_context(
                routes.version,
                &args.request_id,
                accused_node_key,
                accused_route,
                &args.object_id,
                args.rdr_pk_bytes.clone(),
                args.derivation.clone(),
            ),
        ))
    }

    /// Stored-delivery sibling of `spawn_response_drain`/`run_pre_response_drain`:
    /// late transport failures still trigger offline-observation reports; a late
    /// *valid* ack is just logged (see `collect_network_reencryption_acks`'s doc
    /// comment on why there's nothing left to do with one).
    fn spawn_stored_ack_drain(&self, args: StoredAckDrainArgs) {
        let app_state = self.app_state.clone();
        let routes = self.routes;
        tokio::spawn(async move {
            Self::run_stored_ack_drain(app_state, routes, args).await;
        });
    }

    async fn run_stored_ack_drain(
        app_state: Arc<AppState<D>>,
        routes: &'static network::ProtocolRoutes,
        mut args: StoredAckDrainArgs,
    ) {
        let deadline = tokio::time::Instant::now() + PRE_COLLECTION_TIMEOUT;
        while let Ok(Some(result)) = tokio::time::timeout_at(deadline, args.set.join_next()).await {
            Self::handle_stored_ack_drain_result(&app_state, routes, &mut args, result).await;
        }
    }

    async fn handle_stored_ack_drain_result(
        app_state: &Arc<AppState<D>>,
        routes: &'static network::ProtocolRoutes,
        args: &mut StoredAckDrainArgs,
        result: std::result::Result<(String, Result<Option<PreMessage>>), tokio::task::JoinError>,
    ) {
        match result {
            Ok((peer_id, Ok(Some(response)))) => {
                Self::handle_stored_ack_drain_response(args, peer_id, response);
            }
            Ok((peer_id, Err(e))) => {
                tracing::warn!(
                    peer_id = %peer_id,
                    error = %e,
                    "PRE peer stored-delivery request failed (post-threshold drain)"
                );
                if let Some(observation) = offline_observation_from_pre_error(
                    &args.ring,
                    &peer_id,
                    &e,
                    routes.version,
                    &args.request_id,
                ) {
                    let _ = queue_report::<D, SignImpl>(
                        app_state.clone(),
                        routes,
                        ReportObservation::NodeOffline(observation),
                    )
                    .await
                    .inspect_err(|error| {
                        tracing::warn!(
                            peer_id = %peer_id,
                            error = %error,
                            "Failed to queue offline report observation (post-threshold drain)"
                        );
                    });
                }
            }
            Ok((_, Ok(None))) => {}
            Err(join_err) => {
                tracing::error!(
                    error = ?join_err,
                    "Peer stored-delivery task panicked in response drain"
                );
            }
        }
    }

    fn handle_stored_ack_drain_response(
        args: &mut StoredAckDrainArgs,
        peer_id: String,
        response: PreMessage,
    ) {
        let Some(expected_node_id) = determine_ring_node_id_from_peer_id(&peer_id, &args.ring)
        else {
            tracing::error!(
                peer_id = %peer_id,
                "PRE Coordinator: late ack from peer outside ring"
            );
            return;
        };
        let Some(accused_node_key) = node_key_for_peer(&args.ring, &peer_id) else {
            tracing::error!(
                peer_id = %peer_id,
                "PRE Coordinator: late ack from peer without node key"
            );
            return;
        };

        match verify_peer_ack(
            response,
            expected_node_id,
            accused_node_key,
            &args.request_id,
            &args.pinned_public_polynomial,
            &mut args.seen_node_ids,
        ) {
            PeerAckVerification::Verified(_) => {
                tracing::debug!(
                    peer_id = %peer_id,
                    "PRE Coordinator: valid ack arrived after collection completed"
                );
            }
            PeerAckVerification::Rejected => {}
        }
    }
}

struct StoredAckDrainArgs {
    set: tokio::task::JoinSet<(String, Result<Option<PreMessage>>)>,
    ring: RingConfig,
    request_id: String,
    pinned_public_polynomial: String,
    seen_node_ids: HashSet<u32>,
}

/// Chain/ring context an invalid-proof report needs, captured from the same
/// bulletin payloads the service layer fetched to authorize the PRE request.
/// (Report envelope timing derives from the evidence's own `signed_at`, so no
/// timestamp is captured here.)
#[derive(Clone)]
pub struct PreReportBinding {
    chain_id: String,
    ring_id: String,
    ring_pk: String,
    ring_state_sha256: String,
    /// The document's ACP timestamp (`DocumentPayload.timestamp`) — carried into every
    /// `PreResponseReportContext` built from this binding so `object_id` can be re-derived from
    /// the inline-document evidence when `inline_document` is `Some`.
    timestamp: Option<u64>,
    /// Set when this request's document was supplied inline rather than read from the bulletin.
    /// Copied into every `PreResponseReportContext` built from this binding, and from there onto
    /// the report observation as out-of-band co-signer evidence (never into the signed statement,
    /// which keeps only a `document_inline` bool) — see `ReportedDocumentEvidence`.
    inline_document: Option<ReportedDocumentEvidence>,
}

impl PreReportBinding {
    pub(crate) fn new(
        chain_id: String,
        ring_id: String,
        ring_pk: String,
        ring_state_sha256: String,
        timestamp: Option<u64>,
        inline_document: Option<ReportedDocumentEvidence>,
    ) -> Self {
        Self {
            chain_id,
            ring_id,
            ring_pk,
            ring_state_sha256,
            timestamp,
            inline_document,
        }
    }

    /// Build the binding from the ring payload the caller already fetched.
    /// `ring_id` is the document's ring id (the value responders bind into
    /// their signed response statements). `inline_document` should be `Some`
    /// when the request's document was supplied inline rather than read from
    /// the bulletin.
    pub(crate) fn from_ring(
        chain_id: String,
        ring_id: String,
        ring_payload: &RingPayload,
        timestamp: Option<u64>,
        inline_document: Option<ReportedDocumentEvidence>,
    ) -> Self {
        Self::new(
            chain_id,
            ring_id,
            ring_payload.ring_pk.clone(),
            ring_state_sha256(ring_payload),
            timestamp,
            inline_document,
        )
    }

    /// Build the report context for one PRE response accused of an invalid proof.
    fn response_report_context(
        &self,
        protocol_version: u64,
        request_id: &str,
        accused_node_key: &str,
        accused_peer_id: &str,
        object_id: &str,
        rdr_pk: Vec<u8>,
        derivation: Option<Vec<u8>>,
    ) -> PreResponseReportContext {
        PreResponseReportContext {
            chain_id: self.chain_id.clone(),
            ring_id: self.ring_id.clone(),
            ring_pk: self.ring_pk.clone(),
            ring_state_sha256: self.ring_state_sha256.clone(),
            protocol_version,
            request_id: request_id.to_string(),
            accused_node_key: accused_node_key.to_string(),
            accused_peer_id: accused_peer_id.to_string(),
            object_id: object_id.to_string(),
            rdr_pk,
            derivation,
            timestamp: self.timestamp,
            inline_document: self.inline_document.clone(),
        }
    }
}

fn node_key_for_peer<'a>(ring: &'a RingConfig, peer_id: &str) -> Option<&'a str> {
    ring_member_for_peer(ring, peer_id).map(|(node_key, _)| node_key)
}

/// The ring member whose route names `peer_id`'s node, as its node key and
/// its route exactly as resolved from NodeInfo. A report accuses the route,
/// not the authenticated sender's bare node ID, because report validation
/// compares it with the accused node's NodeInfo `peer_id`, which may carry
/// an `@address` suffix.
fn ring_member_for_peer<'a>(ring: &'a RingConfig, peer_id: &str) -> Option<(&'a str, &'a str)> {
    let peer_node_part = extract_node_part(peer_id).to_lowercase();
    ring.peer_node_keys
        .iter()
        .zip(ring.peer_ids.iter())
        .find(|(_, route)| extract_node_part(route).to_lowercase() == peer_node_part)
        .map(|(node_key, route)| (node_key.as_str(), route.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_member_for_authenticated_sender_returns_its_nodeinfo_route() {
        let node_a = "a".repeat(64);
        let node_b = "b".repeat(64);
        let ring = RingConfig {
            ring_id: "ring".to_string(),
            ring_pk_bytes: vec![],
            peer_ids: vec![
                format!("{node_a}@node1:9001"),
                format!("{node_b}@node2:9001"),
            ],
            peer_node_keys: vec!["node-key-a".to_string(), "node-key-b".to_string()],
            threshold: 2,
            total_participants: 2,
            public_polynomial_hex: String::new(),
            pre_share_endpoints: vec![],
        };
        let route_b = format!("{node_b}@node2:9001");

        assert_eq!(
            ring_member_for_peer(&ring, &node_b),
            Some(("node-key-b", route_b.as_str()))
        );
        assert_eq!(
            ring_member_for_peer(&ring, &route_b),
            Some(("node-key-b", route_b.as_str()))
        );
        assert_eq!(ring_member_for_peer(&ring, &"c".repeat(64)), None);
    }
}

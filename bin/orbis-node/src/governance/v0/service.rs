//! `GovernanceService::StartRingUpdate` — collects a threshold signature
//! for an already-approved ring governance proposal and submits it
//! on-chain, synchronously, same as every other signing-backed service in
//! this node (`StoreSecretService`, `SignService`, ...).
//!
//! Deliberately lightweight: the caller supplies the proposal's full
//! content (`update`/`expected_sequence`/`expires_at` -- the same content
//! every real signer's own local manifest holds), so coordinating never
//! requires a manifest of its own. That's safe because coordinating is not
//! approving: every actual signer -- this node included, if it also
//! happens to be a ring member -- independently loads its own manifest and
//! checks it before contributing a share (see
//! `sign::v0::helpers::validate_ring_state_update_statement`, and the
//! dedicated `SignContext::RingStateUpdate` branch in
//! `resolve_signing_material` that applies the same check to this node's
//! own local contribution). An unauthorized or malicious caller supplying
//! bogus content just fails to collect a valid signature; it cannot forge
//! or install an approval.
//!
//! The coordinator resolves the ring's public polynomial (needed to verify
//! each peer's signature share as it arrives, and to derive the key FROST
//! binds into its signature) from its own locally-cached DKG bundle when
//! it's a current or former ring member, and otherwise -- a genuinely
//! non-member node acting as a pure relay -- by asking one of the ring's
//! own members over the network instead
//! (`helpers::ring::resolve_ring_poly_state`). That peer's answer is
//! trusted only once its polynomial's constant term is checked against the
//! chain-registered `ring_pk`, so a dishonest peer can make this one
//! request fail but can't forge a result or get an innocent peer punished;
//! see that function's doc comment for the full argument.
//!
//! No dedup, no persisted status: a failed attempt (e.g. a transient
//! network hiccup) is simply retried by calling this again, and a
//! successful one that's retried anyway is harmless, since the chain's own
//! sequence check rejects a stale resubmission. The chain itself is the
//! durable record of success; this call's response is just that result.

use crate::app_state::AppState;
use crate::governance::v0::error::GovernanceError;
use crate::helpers::node_routes::{peer_ids_from_routes, resolve_node_routes};
use crate::helpers::protocol_version::read_ring_for_route;
use crate::helpers::ring::{resolve_ring_poly_state, RingConfig};
use crate::sign::v0::coordinator::{SignCoordinator, SignResponse, SigningOptions};
use crate::sign::v0::helpers::ring_state_update_message;
use crate::sign::v0::messages::{
    RingStateUpdateContext, RingStateUpdateStatement, SignContext, RING_STATE_UPDATE_DOMAIN,
};
use bulletin::r#trait::BulletinGovernanceUpdateSubmission;
use crypto::r#trait::Dkg;
use proto::v0::governance::{
    governance_service_server::GovernanceService, StartRingUpdateRequest, StartRingUpdateResponse,
};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status};

#[derive(Debug)]
pub struct GovernanceServiceImpl<D, S>
where
    D: Dkg + Clone + 'static,
    S: crypto::r#trait::ThresholdSigner,
{
    pub state: Arc<AppState<D>>,
    pub routes: &'static network::ProtocolRoutes,
    _phantom: std::marker::PhantomData<S>,
}

impl<D, S> GovernanceServiceImpl<D, S>
where
    D: Dkg + Clone + 'static,
    S: crypto::r#trait::ThresholdSigner,
{
    pub fn with_routes(
        state: impl Into<Arc<AppState<D>>>,
        routes: &'static network::ProtocolRoutes,
    ) -> Self {
        Self {
            state: state.into(),
            routes,
            _phantom: std::marker::PhantomData,
        }
    }
}

#[tonic::async_trait]
impl<D, S> GovernanceService for GovernanceServiceImpl<D, S>
where
    D: Dkg<ShareValue = crypto::ScalarField, PublicKey = crypto::GroupAffine>
        + Clone
        + Send
        + Sync
        + 'static,
    S: crypto::r#trait::ThresholdSigner<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            DistKeyShare = crypto::r#trait::DistKeyShare<crypto::ScalarField>,
            PubPoly = D::PubPoly,
            Signature = crypto::SignaturePoint,
            SigShare = crypto::r#trait::PubShare<crypto::SigShareInner>,
        > + Send
        + Sync
        + 'static,
{
    #[tracing::instrument(skip_all, fields(request))]
    async fn start_ring_update(
        &self,
        request: Request<StartRingUpdateRequest>,
    ) -> Result<Response<StartRingUpdateResponse>, Status> {
        let req = request.into_inner();
        if req.ring_id.is_empty() || req.proposal_id.is_empty() || req.update.is_empty() {
            return Err(GovernanceError::InvalidInput(
                "ring_id, proposal_id and update are required".into(),
            )
            .into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| GovernanceError::SystemTime(format!("Failed to get timestamp: {e}")))?;
        if now >= req.expires_at {
            return Err(GovernanceError::InvalidInput("proposal has expired".into()).into());
        }

        let ring_payload =
            read_ring_for_route(&*self.state.bulletin, &req.ring_id, self.routes.version)
                .await
                .map_err(GovernanceError::ProtocolError)?;

        let statement = RingStateUpdateStatement {
            domain: RING_STATE_UPDATE_DOMAIN.to_string(),
            chain_id: self.state.bulletin.chain_id(),
            ring_pk: ring_payload.ring_pk.clone(),
            ring_id: req.ring_id.clone(),
            block_number_nonce: req.expected_sequence,
            expires_at: req.expires_at,
            proposal_id: req.proposal_id.clone(),
            update: req.update.clone(),
        };
        let message = ring_state_update_message(&*self.state.bulletin, &statement)
            .map_err(|e| GovernanceError::Signing(e.to_string()))?;

        let ring_pk_bytes = hex::decode(&ring_payload.ring_pk)
            .map_err(|e| GovernanceError::InvalidInput(format!("Invalid ring_pk hex: {e}")))?;
        let routes_resolved =
            resolve_node_routes(&self.state.bulletin, &ring_payload.peer_node_keys)
                .await
                .map_err(GovernanceError::InvalidInput)?;
        let peer_ids = peer_ids_from_routes(&routes_resolved);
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
            GovernanceError::Storage(format!("Failed to resolve ring polynomial state: {e}"))
        })?;
        let ring = RingConfig {
            ring_id: req.ring_id.clone(),
            ring_pk_bytes,
            peer_ids,
            peer_node_keys: ring_payload.peer_node_keys,
            threshold: ring_payload.threshold as usize,
            total_participants,
            public_polynomial_hex: poly_state.public_polynomial,
            pre_share_endpoints: vec![],
        };

        let session_id: u128 = rand::random();
        let coordinator = SignCoordinator::<D, S>::with_routes(self.state.clone(), self.routes);
        let response_bytes = coordinator
            .initiate_signing(
                session_id.to_string(),
                ring,
                message,
                SignContext::RingStateUpdate(Box::new(RingStateUpdateContext { statement })),
                SigningOptions::default(),
            )
            .await
            .map_err(|e| GovernanceError::Signing(format!("Signing failed: {e}")))?;
        let sign_response: SignResponse = serde_json::from_slice(&response_bytes)
            .map_err(|e| GovernanceError::Signing(format!("Failed to parse sign response: {e}")))?;
        let signature = hex::decode(&sign_response.signature)
            .map_err(|e| GovernanceError::Signing(format!("Invalid signature hex: {e}")))?;

        let tx_hash = self
            .state
            .bulletin
            .apply_governance_update(BulletinGovernanceUpdateSubmission {
                ring_id: req.ring_id,
                update: req.update,
                expected_sequence: req.expected_sequence,
                expires_at: req.expires_at,
                signature_scheme: crypto::THRESHOLD_SIGNATURE_SCHEME.to_string(),
                signature,
            })
            .await
            .map_err(|e| GovernanceError::Chain(e.to_string()))?;

        Ok(Response::new(StartRingUpdateResponse { tx_hash }))
    }
}

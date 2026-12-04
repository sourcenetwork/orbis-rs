//! Minimal, stateless network protocol for fetching a ring's current public
//! polynomial from one of its own members.
//!
//! The public polynomial is exactly that — public. A node that's actually a
//! ring member already has it locally, as part of its own `RingShareBundle`.
//! This protocol exists only so a node acting purely as a relay (never a
//! ring member, so it holds no local bundle for the ring at all) can still
//! obtain it, which `governance::v0::service::start_ring_update`,
//! `sign::v0::service::stages::prepare_sign_relay`, and
//! `pre::v0::service::stages::prepare_pre_relay` all need before they can
//! forward a request to the ring. See
//! [`crate::helpers::ring::resolve_ring_poly_state`], which wraps this as a
//! fallback behind the ordinary local (member) read.
//!
//! No authentication: anyone who already knows a ring's public key can ask
//! any node for its polynomial, and the answer reveals nothing a caller of
//! `InfoService::GetRingState` (also unauthenticated) couldn't already read.
//! Only a member's *private share* is secret, and this protocol never
//! touches it.

use crate::app_state::PeerConnectionPool;
use crate::ring_state::RingPolyState;
use async_trait::async_trait;
use local_storage::LocalStorageImpl;
use network::{Connection, Message, Network, ProtocolHandler};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// How long a single ask-a-peer attempt is allowed before giving up. Short,
/// because this gates only the *start* of a relay request — a slow or
/// unreachable peer should fail fast so the caller can retry and (per
/// `resolve_ring_poly_state`'s random peer choice) land on a different peer,
/// rather than stall the whole relayed request behind one slow answer.
const RING_POLY_FETCH_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Serialize, Deserialize)]
enum RingPolyMessage {
    Request {
        ring_pk_hex: String,
    },
    Response {
        public_polynomial: String,
        last_pss: u64,
    },
    NotFound,
}

/// Answers a [`RingPolyMessage::Request`] from this node's local
/// `RingShareBundle`, when it has one for the requested ring —
/// `RingPolyMessage::NotFound` otherwise. Stateless and unauthenticated; see
/// the module doc for why that's safe.
pub struct RingPolyProtocolHandler {
    local_storage: LocalStorageImpl,
}

impl RingPolyProtocolHandler {
    pub fn new(local_storage: LocalStorageImpl) -> Self {
        Self { local_storage }
    }
}

#[async_trait]
impl ProtocolHandler for RingPolyProtocolHandler {
    async fn handle(&self, connection: Box<dyn Connection>) -> network::Result<()> {
        let request = connection.recv().await?;
        let message: RingPolyMessage = serde_json::from_slice(&request.data)
            .map_err(|error| network::NetworkError::Serialization(error.to_string()))?;
        let RingPolyMessage::Request { ring_pk_hex } = message else {
            return Err(network::NetworkError::Protocol(
                "ring-poly stream expected a request".to_string(),
            ));
        };
        let response = match RingPolyState::load_from_ring_pk_hex(&self.local_storage, &ring_pk_hex)
        {
            Ok(state) => RingPolyMessage::Response {
                public_polynomial: state.public_polynomial,
                last_pss: state.last_pss,
            },
            Err(_) => RingPolyMessage::NotFound,
        };
        let bytes = serde_json::to_vec(&response)
            .map_err(|error| network::NetworkError::Serialization(error.to_string()))?;
        connection.send(Message::new(bytes, request.protocol)).await
    }
}

/// Asks `peer_id` directly for `ring_pk_hex`'s current public polynomial. No
/// retry and no fan-out here — see
/// [`crate::helpers::ring::resolve_ring_poly_state`] for peer selection
/// (random) and for the fact that a failed attempt is left for the caller's
/// own retry to pick a different peer, rather than retried internally.
pub(crate) async fn request_public_polynomial(
    network: &Arc<dyn Network>,
    pool: &Arc<PeerConnectionPool>,
    peer_id: &str,
    protocol: &[u8],
    ring_pk_hex: &str,
) -> Result<RingPolyState, String> {
    let attempt = async {
        let stream = pool
            .open_stream(network, peer_id, protocol)
            .await
            .map_err(|error| format!("failed to open stream to peer {peer_id}: {error}"))?;
        let payload = serde_json::to_vec(&RingPolyMessage::Request {
            ring_pk_hex: ring_pk_hex.to_string(),
        })
        .map_err(|error| format!("failed to encode request: {error}"))?;
        stream
            .send(Message::new(payload, protocol))
            .await
            .map_err(|error| format!("failed to send request to peer {peer_id}: {error}"))?;
        let response = stream
            .recv()
            .await
            .map_err(|error| format!("failed to receive response from peer {peer_id}: {error}"))?;
        match serde_json::from_slice::<RingPolyMessage>(&response.data)
            .map_err(|error| format!("failed to decode response from peer {peer_id}: {error}"))?
        {
            RingPolyMessage::Response {
                public_polynomial,
                last_pss,
            } => Ok(RingPolyState {
                public_polynomial,
                last_pss,
            }),
            RingPolyMessage::NotFound => Err(format!(
                "peer {peer_id} has no local ring state for this ring"
            )),
            RingPolyMessage::Request { .. } => {
                Err(format!("peer {peer_id} returned a request, not a response"))
            }
        }
    };
    tokio::time::timeout(RING_POLY_FETCH_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_| {
            Err(format!(
                "timed out asking peer {peer_id} for the ring public polynomial"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::test_helpers::test_db_path;
    use local_storage::r#trait::LocalStorage;
    use network::{NetworkImpl, Router};

    #[tokio::test]
    async fn live_ring_poly_protocol_answers_not_found_for_unknown_ring() {
        let target: Arc<dyn Network> = Arc::new(
            NetworkImpl::builder()
                .bind_addr_v4("127.0.0.1:0".parse().unwrap())
                .private_routes_only()
                .build()
                .await
                .unwrap(),
        );
        let local_storage = LocalStorageImpl::new(
            "test-password".to_string(),
            test_db_path("ring_poly_protocol_not_found"),
        )
        .expect("failed to create local storage");
        let mut builder = target.create_router_builder().unwrap();
        builder = builder.accept(
            network::V0.ring_poly_alpn.to_vec(),
            Arc::new(RingPolyProtocolHandler::new(local_storage)),
        );
        let router: Box<dyn Router> = builder.spawn().unwrap();

        let source: Arc<dyn Network> = Arc::new(
            NetworkImpl::builder()
                .bind_addr_v4("127.0.0.1:0".parse().unwrap())
                .private_routes_only()
                .build()
                .await
                .unwrap(),
        );
        let target_peer = format!(
            "{}@{}",
            hex::encode(target.local_peer_id().as_bytes()),
            target.bound_addresses()[0]
        );
        let pool = Arc::new(PeerConnectionPool::new());

        let result = request_public_polynomial(
            &source,
            &pool,
            &target_peer,
            network::V0.ring_poly_alpn,
            "deadbeef",
        )
        .await;
        assert!(result.unwrap_err().contains("no local ring state"));

        router.shutdown().await.unwrap();
    }
}

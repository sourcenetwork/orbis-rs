use crate::app_state::PeerConnectionPool;
use crate::dkg::v0::session_state::SessionStateManager;
use crate::helpers::identity::is_self_peer_id;
use crate::helpers::ring_poly_protocol::request_public_polynomial;
use crate::ring_state::{RingPolyState, RingShareBundle};
use crypto::r#trait::{CryptoDeserialize, CryptoSerialize, Dkg, PubPoly as PubPolyTrait};
use crypto::GroupAffine as G1Affine;
use local_storage::r#trait::LocalStorage;
use network::Network;
use rand::rngs::OsRng;
use rand::seq::IndexedRandom;
use rand::TryRngCore;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct RingConfig {
    pub ring_id: String,
    pub ring_pk_bytes: Vec<u8>,
    pub peer_ids: Vec<String>,
    pub peer_node_keys: Vec<String>,
    pub threshold: usize,
    pub total_participants: usize,
    pub public_polynomial_hex: String,
    /// Mirrors `RingPayload::pre_share_endpoints` — non-empty selects the
    /// Defra-backed storage delivery mode over today's direct response.
    pub pre_share_endpoints: Vec<String>,
}

pub async fn is_ring_reshare_in_progress<D: Dkg + 'static>(
    ring_pk_bytes: &[u8],
    session_state: &SessionStateManager<D>,
) -> bool {
    let Ok(ring_pk) = G1Affine::from_bytes(ring_pk_bytes) else {
        return false;
    };
    session_state.is_ring_pss_active(&ring_pk.to_string()).await
}

/// Resolves the ring's public polynomial for this node, the local share bundle (when
/// `self_in_list`), and the hex-encoded polynomial actually used — the same single
/// snapshot on every branch. Callers that need to pin this request to a specific
/// generation (see `PreRequestContext::pinned_public_polynomial`) must pin from the
/// returned hex string, not from `ring.public_polynomial_hex` independently — when
/// `self_in_list`, this function ignores that field in favor of a fresher read, so a
/// pin taken from `ring.public_polynomial_hex` could disagree with it.
pub fn load_ring_pub_poly_and_bundle<D>(
    storage: &impl LocalStorage,
    ring: &RingConfig,
    self_in_list: bool,
) -> Result<(D::PubPoly, Option<RingShareBundle>, String), String>
where
    D: Dkg<PublicKey = G1Affine>,
{
    if !self_in_list {
        let hex = ring.public_polynomial_hex.clone();
        return Ok((decode_pub_poly_hex::<D>(&hex)?, None, hex));
    }

    let ring_pk = G1Affine::from_bytes(&ring.ring_pk_bytes)
        .map_err(|error| format!("Failed to deserialize ring public key: {error}"))?;
    let Some(bundle) = RingShareBundle::load(storage, &ring_pk)
        .inspect_err(|error| {
            tracing::warn!(
                error = %error,
                "local bundle missing, falling back to ring config polynomial"
            );
        })
        .ok()
    else {
        let hex = ring.public_polynomial_hex.clone();
        return Ok((decode_pub_poly_hex::<D>(&hex)?, None, hex));
    };

    let polynomial = decode_pub_poly_hex::<D>(&bundle.public_polynomial)
        .map_err(|error| format!("bundle polynomial: {error}"))?;
    let hex = bundle.public_polynomial.clone();
    Ok((polynomial, Some(bundle), hex))
}

fn decode_pub_poly_hex<D: Dkg>(hex_str: &str) -> Result<D::PubPoly, String> {
    let bytes = hex::decode(hex_str)
        .map_err(|error| format!("Failed to decode polynomial hex: {error}"))?;
    <D::PubPoly>::from_bytes(&bytes)
        .map_err(|error| format!("Failed to deserialize public polynomial: {error}"))
}

/// Resolves a ring's current public polynomial: from this node's own local
/// `RingShareBundle` when it's a ring member, or — when it isn't (a pure
/// relay, never a member, so it has no local bundle for this ring at all) —
/// by asking one of the ring's own members over the network (see
/// `helpers::ring_poly_protocol`).
///
/// The peer asked is picked uniformly at random from `peer_ids` on every
/// call (OS-entropy-backed, same rationale as
/// `pre::v0::coordinator::stored_delivery::select_pre_share_endpoint`): a
/// caller that retries after a failed attempt lands on a different peer
/// next time, rather than getting stuck repeatedly asking the same
/// unreachable or dishonest one.
///
/// A peer's answer is trusted only after checking that its polynomial's
/// constant term matches `ring_pk_bytes` — the chain-registered, already
/// public aggregate key, which (unlike the rest of the polynomial) stays
/// fixed across refresh/reshare, so this check needs no chain call of its
/// own. That can't prove the *entire* answer is correct (only its value at
/// 0), but it's enough for safety: everything this polynomial is later used
/// to verify — individual peer shares, and the final recovered
/// signature/reencryption — is ultimately checked against this same
/// ring_pk-anchored key. So a peer that passes this check but still lies
/// about the polynomial's higher-degree terms can at worst make genuinely
/// valid peer shares look invalid to *this* request, which fails closed
/// (e.g. `InsufficientShares`) rather than wrongly — it cannot forge a valid
/// result, and it cannot get an innocent peer punished for it, because any
/// fault report built on that mistaken verification is independently
/// re-checked by its actual co-signers against *their own* trusted local
/// polynomial before being accepted (see
/// `reporting::v0::registry::invalid_crypto::pre_sign::candidate_public_polynomials`).
/// Attributing *which* peer handed out such a plausible-but-wrong answer —
/// asking several and comparing, instead of just one — is tracked
/// separately, not done here.
pub async fn resolve_ring_poly_state<D>(
    local_storage: &impl LocalStorage,
    network: &Arc<dyn Network>,
    peer_connection_pool: &Arc<PeerConnectionPool>,
    protocol: &[u8],
    ring_pk_bytes: &[u8],
    peer_ids: &[String],
) -> Result<RingPolyState, String>
where
    D: Dkg,
{
    let ring_pk_hex = hex::encode(ring_pk_bytes);
    if let Ok(state) = RingPolyState::load_from_ring_pk_hex(local_storage, &ring_pk_hex) {
        return Ok(state);
    }

    let candidates: Vec<&String> = peer_ids
        .iter()
        .filter(|peer_id| !is_self_peer_id(network, peer_id))
        .collect();
    let peer: &String = candidates
        .choose(&mut OsRng.unwrap_err())
        .copied()
        .ok_or_else(|| {
            "not a ring member locally, and no ring peer available to ask for the public polynomial"
                .to_string()
        })?;

    let state =
        request_public_polynomial(network, peer_connection_pool, peer, protocol, &ring_pk_hex)
            .await
            .map_err(|error| format!("failed to resolve ring public polynomial: {error}"))?;

    let pub_poly = decode_pub_poly_hex::<D>(&state.public_polynomial)?;
    let claimed_root = pub_poly
        .eval(0)
        .to_bytes()
        .map_err(|error| format!("failed to encode peer-supplied polynomial's root: {error}"))?;
    if claimed_root != ring_pk_bytes {
        return Err(format!(
            "peer {peer} returned a public polynomial whose root doesn't match the ring's on-chain public key"
        ));
    }

    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::ring_poly_protocol::RingPolyProtocolHandler;
    use crate::helpers::test_helpers::test_db_path;
    use crypto::r#trait::DkgRole;
    use crypto::test_helper::DKGCoordinator;
    use crypto::DkgImpl;
    use local_storage::LocalStorageImpl;
    use network::{NetworkImpl, Router};
    use zeroize::Zeroizing;

    /// Runs a trivial 1-of-1 DKG — just enough to get a real, decodable
    /// public polynomial whose root (`eval(0)`) is a real, independently
    /// verifiable aggregate key, without a multi-node ceremony.
    fn one_node_ring() -> (Vec<u8>, String) {
        let mut coordinator = DKGCoordinator::new(
            |id: u32, threshold: usize, total_nodes: usize, session_id: u128, role: DkgRole| {
                <DkgImpl as Dkg>::new(id, threshold, total_nodes, session_id, role)
            },
            1,
            1,
        )
        .unwrap();
        let (ring_pk, _shares, pub_poly) = coordinator.run_dkg().unwrap();
        let ring_pk_bytes = ring_pk.to_bytes().unwrap();
        let poly_hex = hex::encode(pub_poly.to_bytes().unwrap());
        (ring_pk_bytes, poly_hex)
    }

    /// Spawns a listening node that answers `ring_pk_bytes`'s ring-poly
    /// queries from a bundle stored under `public_polynomial_hex` — which
    /// callers may deliberately set to a *different* ring's polynomial, to
    /// simulate a dishonest or confused peer.
    async fn spawn_peer_with_bundle(
        db_name: &str,
        ring_pk_bytes: &[u8],
        public_polynomial_hex: &str,
    ) -> (Arc<dyn Network>, Box<dyn Router>) {
        let network: Arc<dyn Network> = Arc::new(
            NetworkImpl::builder()
                .bind_addr_v4("127.0.0.1:0".parse().unwrap())
                .private_routes_only()
                .build()
                .await
                .unwrap(),
        );
        let local_storage =
            LocalStorageImpl::new("test-password".to_string(), test_db_path(db_name))
                .expect("failed to create local storage");
        let ring_pk = G1Affine::from_bytes(ring_pk_bytes).unwrap();
        RingShareBundle {
            share_bytes: Zeroizing::new(Vec::new()),
            public_polynomial: public_polynomial_hex.to_string(),
            last_pss: 0,
        }
        .save(&local_storage, &ring_pk)
        .unwrap();
        let mut builder = network.create_router_builder().unwrap();
        builder = builder.accept(
            network::V0.ring_poly_alpn.to_vec(),
            Arc::new(RingPolyProtocolHandler::new(local_storage)),
        );
        let router = builder.spawn().unwrap();
        (network, router)
    }

    async fn asker_network() -> Arc<dyn Network> {
        Arc::new(
            NetworkImpl::builder()
                .bind_addr_v4("127.0.0.1:0".parse().unwrap())
                .private_routes_only()
                .build()
                .await
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn resolve_ring_poly_state_asks_a_peer_when_not_a_local_member() {
        let (ring_pk_bytes, poly_hex) = one_node_ring();
        let (peer_network, router) =
            spawn_peer_with_bundle("resolve_ring_poly_peer_ok", &ring_pk_bytes, &poly_hex).await;
        let peer_id = format!(
            "{}@{}",
            hex::encode(peer_network.local_peer_id().as_bytes()),
            peer_network.bound_addresses()[0]
        );

        let asker_network = asker_network().await;
        let asker_storage = LocalStorageImpl::new(
            "test-password".to_string(),
            test_db_path("resolve_ring_poly_asker_ok"),
        )
        .expect("failed to create local storage");
        let pool = Arc::new(PeerConnectionPool::new());

        // Asker has no local bundle for this ring at all — exactly the "pure
        // relay, never a member" case this fallback exists for.
        let state = resolve_ring_poly_state::<DkgImpl>(
            &asker_storage,
            &asker_network,
            &pool,
            network::V0.ring_poly_alpn,
            &ring_pk_bytes,
            &[peer_id],
        )
        .await
        .expect("fallback to the network peer should succeed");

        assert_eq!(state.public_polynomial, poly_hex);

        router.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn resolve_ring_poly_state_rejects_a_peer_whose_polynomial_root_is_wrong() {
        let (ring_pk_bytes, _poly_hex) = one_node_ring();
        // A second, unrelated ring's polynomial: well-formed and decodable,
        // but its root doesn't match `ring_pk_bytes` above — simulating a
        // peer that answers with the wrong ring's (or a fabricated)
        // polynomial.
        let (_other_ring_pk_bytes, wrong_poly_hex) = one_node_ring();
        let (peer_network, router) = spawn_peer_with_bundle(
            "resolve_ring_poly_peer_mismatch",
            &ring_pk_bytes,
            &wrong_poly_hex,
        )
        .await;
        let peer_id = format!(
            "{}@{}",
            hex::encode(peer_network.local_peer_id().as_bytes()),
            peer_network.bound_addresses()[0]
        );

        let asker_network = asker_network().await;
        let asker_storage = LocalStorageImpl::new(
            "test-password".to_string(),
            test_db_path("resolve_ring_poly_asker_mismatch"),
        )
        .expect("failed to create local storage");
        let pool = Arc::new(PeerConnectionPool::new());

        let error = resolve_ring_poly_state::<DkgImpl>(
            &asker_storage,
            &asker_network,
            &pool,
            network::V0.ring_poly_alpn,
            &ring_pk_bytes,
            &[peer_id],
        )
        .await
        .expect_err("a peer-supplied polynomial with the wrong root must be rejected");
        assert!(error.contains("doesn't match"), "{error}");

        router.shutdown().await.unwrap();
    }
}

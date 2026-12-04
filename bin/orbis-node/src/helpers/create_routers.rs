use crate::app_state::AppState;
use crate::dkg::v0::network::{DkgControlHandler, DkgPrivateHandler};
use crate::helpers::protocol_handler::GenericProtocolHandler;
use crate::helpers::ring_poly_protocol::RingPolyProtocolHandler;
use crate::pre::v0::coordinator::PreCoordinator;
use crate::reporting::v0::health::HealthProtocolHandler;
use crate::sign::v0::coordinator::SignCoordinator;
use network::error::Result as NetworkResult;
use network::Router;
use std::sync::Arc;

/// Create a router with both DKG and PRE protocol handlers
#[cfg(test)]
pub fn create_router_with_handlers<D, T>(
    network: &Arc<dyn network::Network>,
    app_state: Arc<AppState<D>>,
) -> NetworkResult<Box<dyn Router>>
where
    D: crypto::r#trait::Dkg<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            PolynomialCommitment = crypto::PolynomialCommitmentImpl,
            PubPoly = crypto::PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
    T: crypto::r#trait::ThresholdDealer<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            DistKeyShare = crypto::r#trait::DistKeyShare<crypto::ScalarField>,
            Secret = crypto::r#trait::Secret,
            ReencryptReply = crypto::r#trait::ReencryptReply<
                crypto::ScalarField,
                crypto::GroupAffine,
            >,
            PubPoly = D::PubPoly,
        > + Send
        + Sync
        + 'static,
{
    let mut router_builder = network.create_router_builder()?;
    for version in network::SUPPORTED_PROTOCOL_VERSIONS {
        let routes = network::routes_for_version(*version)
            .expect("supported protocol version must have registered routes");
        let dkg_control_handler = Arc::new(DkgControlHandler::new(app_state.clone(), routes));
        let dkg_private_handler = Arc::new(DkgPrivateHandler::new(app_state.clone(), routes));
        let pre_handler = Arc::new(GenericProtocolHandler::new(Arc::new(
            PreCoordinator::<D, T>::with_routes(app_state.clone(), routes),
        )));
        let health_handler = Arc::new(HealthProtocolHandler);
        let ring_poly_handler = Arc::new(RingPolyProtocolHandler::new(
            app_state.local_storage.clone(),
        ));
        router_builder =
            router_builder.accept(routes.dkg_control_alpn.to_vec(), dkg_control_handler);
        router_builder =
            router_builder.accept(routes.dkg_private_alpn.to_vec(), dkg_private_handler);
        router_builder = router_builder.accept(routes.reencrypt_alpn.to_vec(), pre_handler);
        router_builder =
            router_builder.accept(routes.reporting_health_alpn.to_vec(), health_handler);
        router_builder = router_builder.accept(routes.ring_poly_alpn.to_vec(), ring_poly_handler);
    }
    router_builder.spawn()
}

/// Create a router with DKG, PRE, and Sign protocol handlers
pub fn create_router_with_all_handlers<D, T, S>(
    network: &Arc<dyn network::Network>,
    app_state: Arc<AppState<D>>,
) -> NetworkResult<Box<dyn Router>>
where
    D: crypto::r#trait::Dkg<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            PolynomialCommitment = crypto::PolynomialCommitmentImpl,
            PubPoly = crypto::PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
    T: crypto::r#trait::ThresholdDealer<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            DistKeyShare = crypto::r#trait::DistKeyShare<crypto::ScalarField>,
            Secret = crypto::r#trait::Secret,
            ReencryptReply = crypto::r#trait::ReencryptReply<
                crypto::ScalarField,
                crypto::GroupAffine,
            >,
            PubPoly = D::PubPoly,
        > + Send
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
    create_router_with_pet_handler::<D, T, S>(network, app_state, |state, routes| {
        Arc::new(GenericProtocolHandler::new(Arc::new(
            crate::pet::v0::coordinator::PetCoordinator::<D, crypto::PetImpl>::with_routes(
                state, routes,
            ),
        )))
    })
}

/// Assemble the same protocol routes with an injected PET handler at startup.
pub(crate) fn create_router_with_pet_handler<D, T, S>(
    network: &Arc<dyn network::Network>,
    app_state: Arc<AppState<D>>,
    pet_handler: impl Fn(
        Arc<AppState<D>>,
        &'static network::ProtocolRoutes,
    ) -> Arc<dyn network::ProtocolHandler>,
) -> NetworkResult<Box<dyn Router>>
where
    D: crypto::r#trait::Dkg<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            PolynomialCommitment = crypto::PolynomialCommitmentImpl,
            PubPoly = crypto::PubPolyImpl,
        > + Clone
        + Send
        + Sync
        + 'static,
    T: crypto::r#trait::ThresholdDealer<
            ShareValue = crypto::ScalarField,
            PublicKey = crypto::GroupAffine,
            DistKeyShare = crypto::r#trait::DistKeyShare<crypto::ScalarField>,
            Secret = crypto::r#trait::Secret,
            ReencryptReply = crypto::r#trait::ReencryptReply<
                crypto::ScalarField,
                crypto::GroupAffine,
            >,
            PubPoly = D::PubPoly,
        > + Send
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
    let mut router_builder = network.create_router_builder()?;
    for version in network::SUPPORTED_PROTOCOL_VERSIONS {
        let routes = network::routes_for_version(*version)
            .expect("supported protocol version must have registered routes");
        let dkg_control_handler = Arc::new(DkgControlHandler::new(app_state.clone(), routes));
        let dkg_private_handler = Arc::new(DkgPrivateHandler::new(app_state.clone(), routes));
        let pre_handler = Arc::new(GenericProtocolHandler::new(Arc::new(
            PreCoordinator::<D, T>::with_routes(app_state.clone(), routes),
        )));
        let sign_handler = Arc::new(GenericProtocolHandler::new(Arc::new(
            SignCoordinator::<D, S>::with_routes(app_state.clone(), routes),
        )));
        let pet_handler = pet_handler(app_state.clone(), routes);
        let health_handler = Arc::new(HealthProtocolHandler);
        let ring_poly_handler = Arc::new(RingPolyProtocolHandler::new(
            app_state.local_storage.clone(),
        ));
        router_builder =
            router_builder.accept(routes.dkg_control_alpn.to_vec(), dkg_control_handler);
        router_builder =
            router_builder.accept(routes.dkg_private_alpn.to_vec(), dkg_private_handler);
        router_builder = router_builder.accept(routes.reencrypt_alpn.to_vec(), pre_handler);
        router_builder = router_builder.accept(routes.sign_alpn.to_vec(), sign_handler);
        router_builder = router_builder.accept(routes.pet_check_alpn.to_vec(), pet_handler);
        router_builder =
            router_builder.accept(routes.reporting_health_alpn.to_vec(), health_handler);
        router_builder = router_builder.accept(routes.ring_poly_alpn.to_vec(), ring_poly_handler);
    }
    router_builder.spawn()
}

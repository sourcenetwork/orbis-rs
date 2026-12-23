mod backend;
mod bootstrap;
pub(crate) use bootstrap::complete_initialization_or_shutdown;
#[cfg(test)]
pub(crate) use bootstrap::{shutdown_bootstrap_after_init, start_bootstrap_info_server};

use crate::app_state::AppState;
use crate::constants;
use crate::dkg::v0::coordinator::reporting::spawn_pss_stall_reporter;
use crate::dkg::v0::coordinator::soft_stall::spawn_dkg_soft_stall_worker;
use crate::governance::v0::service::GovernanceServiceImpl;
use crate::helpers::authorized_peers::{spawn_authorized_peer_refresh, RingAuthorizedPeers};
use crate::helpers::create_routers::create_router_with_all_handlers;
use crate::helpers::launch::{
    db_path, derive_secret_key_bytes, get_network_key_secret, get_password, network_peer_address,
    registration_from_network, resolve_runtime_base_path, Args, CorsPolicy,
};
use crate::info::InfoServiceImpl;
use crate::store_secret::StoreSecretServiceImpl;
use crate::{dkg, metrics, pre, pss, sign};
use authz::r#trait::Authz;
use bulletin::{r#trait::Bulletin, startup::NodeIdentity};
use crypto::r#trait::{ThresholdDealer, ThresholdSigner};
use local_storage::{r#trait::LocalStorage, LocalStorageImpl};
use network::{Network, NetworkImpl, Router};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::watch;
use tonic_web::GrpcWebLayer;
// Concrete crypto implementations
use crypto::{DkgImpl, PreImpl, SignImpl};
use tracing::Instrument;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use proto::info_service::info_service_server::InfoServiceServer;

use proto::v0::dkg::dkg_service_server::DkgServiceServer;
use proto::v0::governance::governance_service_server::GovernanceServiceServer;
use proto::v0::pre::pre_service_server::PreServiceServer;
use proto::v0::sign::sign_service_server::SignServiceServer;
use proto::v0::store_secret::store_secret_service_server::StoreSecretServiceServer;

/// Configuration for running the node, allowing dependency injection for
/// testing.
pub(crate) struct NodeConfig {
    pub args: Args,
    pub cors_policy: CorsPolicy,
    pub identity: NodeIdentity,
    pub backend_names: (String, String),
    pub network: Arc<dyn Network>,
    pub local_storage: LocalStorageImpl,
    pub authz: Arc<dyn Authz>,
    pub bulletin: Arc<dyn Bulletin + Send + Sync>,
    /// Oracle backing the network layer's reserved inbound-connection capacity.
    /// `None` in test harnesses that build the network without a reservation.
    pub authorized_peers: Option<Arc<RingAuthorizedPeers>>,
}

/// Result of initializing the node (before starting the server).
pub(crate) struct InitializedNode {
    #[cfg(feature = "unsafe-testing")]
    pet_fault: Option<Arc<crate::unsafe_testing::pet_fault::PetFaultControl>>,
    pub identity: NodeIdentity,
    backend_names: (String, String),
    pub app_state: Arc<AppState<DkgImpl>>,
    pub router: Box<dyn Router>,
    pub grpc_addr: SocketAddr,
    pub local_address: String,
    pub(crate) metrics_addr: Option<SocketAddr>,
    /// Interval between PSS reshare ceremonies. Zero means disabled.
    pub(crate) reshare_interval: std::time::Duration,
    pub(crate) grpc_concurrency_limit_per_connection: usize,
    pub(crate) grpc_max_concurrent_streams: u32,
    pub(crate) cors_policy: CorsPolicy,
    pub(crate) authorized_peers: Option<Arc<RingAuthorizedPeers>>,
}

/// Full run function that initializes and runs the server
pub async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let (authz_name, bulletin_name) = backend::NAMES;
    let (authz_name, bulletin_name) = (authz_name.to_string(), bulletin_name.to_string());
    // Parse and semantically validate every selected service before prompting
    // for a storage password, persisting identities, or opening networking.
    let services_config = backend::load(&args)?;
    // Initialize tracing with optional Loki support
    init_tracing(&args)?;
    let cors_policy = CorsPolicy::from_args(&args)
        .map_err(|error| format!("Invalid CORS configuration: {error}"))?;
    cors_policy.log_selection();
    let runtime_base_path = resolve_runtime_base_path(args.runtime_base_path.as_deref());
    tracing::info!(
        path = %runtime_base_path.display(),
        "Using runtime base path"
    );

    let root_span = tracing::info_span!(
        "orbis_node",
        pre_impl = PreImpl::name(),
        sign_impl = SignImpl::name(),
        local_storage_impl = LocalStorageImpl::name(),
        authz_impl = authz_name,
        bulletin_impl = bulletin_name,
        network_impl = NetworkImpl::name(),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let shutdown_signal = async move {
        tokio::signal::ctrl_c().await?;
        tracing::info!("Received shutdown signal");
        let _ = shutdown_tx.send(true);

        match tokio::signal::ctrl_c().await {
            Ok(()) => {
                tracing::warn!("Received second shutdown signal; forcing exit");
                std::process::exit(130);
            }
            Err(error) => Err(error),
        }
    };

    let lifecycle = async move {
        // List implementations used for sanity
        tracing::info!("Crypto PRE implementation: {}", PreImpl::name());
        tracing::info!("Crypto Sign implementation: {}", SignImpl::name());
        tracing::info!("Local-storage implementation: {}", LocalStorageImpl::name());
        tracing::info!("Authz implementation: {}", authz_name);
        tracing::info!("Bulletin implementation: {}", bulletin_name);
        tracing::info!("Network implementation: {}", NetworkImpl::name());

        // Get password for encrypting ring key shares.
        // Loads from environment, if available,
        // otherwise uses default orbis location
        let password_file = std::env::var(constants::PASSWORD_FILE_ENV_VAR)
            .ok()
            .filter(|file| !file.is_empty())
            .map(PathBuf::from);
        let password = tokio::task::spawn_blocking(move || get_password(password_file))
            .await
            .map_err(|e| format!("Password retrieval task failed: {e}"))?
            .map_err(|e| format!("Failed to get password: {e}"))?;
        let local_storage = LocalStorageImpl::new(password, db_path(&runtime_base_path, "orbis"))
            .map_err(|e| format!("Failed to create local storage: {}", e))?;
        // Get node secret hex for netwokring
        let node_secret_hex = get_network_key_secret(None, local_storage.clone())
            .map_err(|e| format!("Failed to get node secret: {}", e))?;

        // Derive 32-byte key from input (supports hex or passphrase)
        let secret_key_bytes = derive_secret_key_bytes(&node_secret_hex)
            .map_err(|e| format!("Invalid node secret: {}", e))?;
        let secret_key = network::SecretKey::from_bytes(&secret_key_bytes);

        // Initialize network for node-to-node communication
        tracing::info!("Initializing network");
        // Empty up front; a background task in `run_server` rebuilds it from ring
        // state once the bulletin is available. An empty set just means no
        // connection slots are reserved yet.
        let authorized_peers = Arc::new(RingAuthorizedPeers::new());
        // Every P2P ingress dial is applied by `NetworkIngressArgs::apply`; only
        // the transport keep-alives and the (deliberately non-tunable) Sybil
        // reserve are set here.
        let mut network_builder = args.network_ingress.apply(
            network::NetworkImpl::builder()
                .secret_key(secret_key)
                .idle_timeout_ms(constants::NETWORK_IDLE_TIMEOUT_MS)
                .keep_alive_interval_ms(constants::NETWORK_KEEP_ALIVE_INTERVAL_MS)
                .authorized_reserve_percent(constants::NETWORK_AUTHORIZED_RESERVE_PERCENT)
                .max_message_size(constants::NETWORK_MAX_MESSAGE_SIZE)
                .authorized_peers(authorized_peers.clone()),
        );
        if let Some(addr) = args.network_bind_addr {
            network_builder = network_builder.bind_addr_v4(addr);
        }
        if args.network_private_routes_only {
            tracing::info!(
                "Public Iroh relay and default discovery disabled; \
                 using authoritative direct peer routes"
            );
            network_builder = network_builder.private_routes_only();
        }
        let network: Arc<dyn Network> = Arc::new(
            network_builder
                .build()
                .await
                .map_err(|e| format!("Failed to initialize network: {}", e))?,
        );
        let prepared = backend::prepare(services_config, &local_storage, &runtime_base_path)?;
        let identity = prepared.identity().clone();
        let bootstrap_info_server = bootstrap::start_bootstrap_info_server_with_identity(
            args.addr.parse()?,
            network.clone(),
            local_storage.clone(),
            cors_policy.clone(),
            identity.clone(),
        )?;
        tracing::info!(
            grpc_addr = %bootstrap_info_server.local_addr(),
            "Bootstrap info service started while connecting to backend"
        );

        let bootstrap_status = bootstrap_info_server.status();
        let init_result = async move {
            let registration = registration_from_network(network.as_ref(), &args)?;
            let services = prepared
                .connect_and_register(registration, &bootstrap_status)
                .await?;
            let bulletin::startup::ConnectedNodeServices {
                authz, bulletin, ..
            } = services;

            let config = NodeConfig {
                args,
                cors_policy,
                identity,
                backend_names: (authz_name.clone(), bulletin_name.clone()),
                network,
                local_storage,
                authz,
                bulletin,
                authorized_peers: Some(authorized_peers),
            };

            init_node(config).await
        };

        let Some(node) = complete_initialization_or_shutdown(
            bootstrap_info_server,
            init_result,
            shutdown_rx.clone(),
        )
        .await?
        else {
            return Ok(());
        };

        run_server(node, shutdown_rx).await
    }
    .instrument(root_span);

    tokio::pin!(shutdown_signal);
    tokio::pin!(lifecycle);
    tokio::select! {
        // Polling the signal future first installs the OS handler before the lifecycle reaches
        // the blocking interactive password prompt.
        biased;
        signal_result = &mut shutdown_signal => {
            signal_result.map_err(|error| format!("Failed to listen for shutdown signal: {error}"))?;
            Ok(())
        },
        result = &mut lifecycle => result,
    }
}

pub(super) async fn wait_for_shutdown(mut shutdown_rx: watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }

    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

/// Initialize the node without starting the gRPC server
/// This is useful for testing the initialization logic
pub async fn init_node(config: NodeConfig) -> Result<InitializedNode, Box<dyn std::error::Error>> {
    let grpc_addr: SocketAddr = config.args.addr.parse()?;
    let metrics_addr: Option<SocketAddr> = config
        .args
        .metrics_addr
        .as_ref()
        .map(|s| s.parse())
        .transpose()?;

    // Get the local peer ID and address
    let local_address = config
        .network
        .local_address()
        .map_err(|e| format!("Failed to get local address: {}", e))?;

    tracing::info!("Network initialized");
    let connection_string = network_peer_address(config.network.as_ref());
    tracing::info!(connection = %connection_string, "Iroh peer route");

    // Create shared application state (needed for router)
    // `${VAR:-}`-style Compose/shell substitution for an unset host var
    // still sets the container's env var — to an empty string, not an
    // absent one — so an empty value here means "not configured," the same
    // as the flag being omitted entirely, not a literal empty rp_id/origin.
    let non_empty = |value: Option<String>| value.filter(|s| !s.is_empty());
    // Built once at startup, not per request — it owns its own DNS resolver
    // config, which isn't free to rebuild on every email-evidence request.
    // `None` (the flag unset) rejects every such request on this node, the
    // safe default.
    //
    // DKIM key resolution for a live (non-pinned) request is DNSSEC-
    // validated by default — see `orbis_email::LiveDnssecCache`'s own
    // doc comment for why `check_verified_results` reading
    // `RecordSet::dnssec_status` (an earlier version of this comment's own
    // plan) turned out not to be implementable: that field doesn't exist
    // for TXT lookups at all, which is all DKIM key resolution ever uses.
    // `email_authenticator` itself is now always the zero-nameserver,
    // can't-touch-the-network authenticator described below, in both
    // modes — the DNSSEC-sensitive lookup happens entirely inside
    // `orbis_email::LiveDnssecCache`'s own resolver, never through
    // `mail-auth`'s.
    // `--email-evidence-enabled`/`--email-dns-insecure-live` deliberately
    // have no `env` attribute of their own (see either field's own doc
    // comment) — resolved here instead, tolerating an empty
    // `ORBIS_EMAIL_EVIDENCE_ENABLED`/`ORBIS_EMAIL_DNS_INSECURE_LIVE` the
    // same way `non_empty` already does for every other flag.
    let email_evidence_enabled = config.args.email_evidence_enabled
        || std::env::var_os("ORBIS_EMAIL_EVIDENCE_ENABLED").is_some_and(|value| value == "true");
    let email_dns_insecure_live = config.args.email_dns_insecure_live
        || std::env::var_os("ORBIS_EMAIL_DNS_INSECURE_LIVE").is_some_and(|value| value == "true");
    let email_dkim_keys_file_path = non_empty(config.args.email_dkim_keys_file.clone());
    let email_authenticator = email_evidence_enabled.then(|| {
        // A resolver with zero configured nameservers, so *every* lookup
        // it could ever attempt fails immediately rather than reaching
        // the network — not just the primary `<selector>._domainkey.<domain>`
        // lookup this crate's own `orbis_email::EmailDnsCache`/
        // `unpinned_signing_keys_present` pre-check covers, but also
        // `mail-auth`'s own secondary TXT lookups (ATPS third-party-
        // signing checks, DKIM failure-report addresses) confirmed in its
        // source to go through that exact same cache on a path the
        // pre-check doesn't enumerate — a hand-maintained list of "every
        // lookup mail-auth might ever issue" is one mail-auth upgrade
        // away from silently going stale, where "the resolver itself has
        // nowhere to send a query" can't. (Spiked directly against this
        // exact construction: it succeeds, and a lookup against it errors
        // in under a millisecond — never a hang, never a socket.) Safe
        // unconditionally now, not just in pinned-key mode: the live mode
        // below never asks this authenticator to resolve anything either
        // — its own DKIM key lookup runs entirely inside
        // `orbis_email::LiveDnssecCache`'s own validating resolver.
        Arc::new(
            mail_auth::MessageAuthenticator::new(
                mail_auth::hickory_resolver::config::ResolverConfig::from_name_servers(vec![]),
                mail_auth::hickory_resolver::config::ResolverOpts::default(),
            )
            .expect("failed to initialize offline DKIM authenticator"),
        )
    });
    // Chosen once at startup: an operator-curated file
    // (`orbis_email::PinnedDnsCache`'s own doc comment — the way to accept
    // senders that don't deploy DNSSEC, by vetting their key out of band),
    // or live per-message resolution, DNSSEC-validated by default
    // (`orbis_email::LiveDnssecCache::new`) unless `--email-dns-insecure-
    // live` opts into also accepting a domain with no DNSSEC at all
    // (`::new_insecure` — see that constructor's own doc comment for the
    // exact, threshold-dependent trade-off). Always `Some` alongside
    // `email_authenticator` above.
    let email_dns_cache = email_evidence_enabled.then(|| {
        Arc::new(match email_dkim_keys_file_path {
            Some(path) => orbis_email::EmailDnsCache::Pinned(
                orbis_email::PinnedDnsCache::load_from_file(std::path::Path::new(&path))
                    .expect("failed to load pinned DKIM keys file"),
            ),
            None => {
                let live = if email_dns_insecure_live {
                    orbis_email::LiveDnssecCache::new_insecure(
                        constants::MAX_DKIM_SIGNATURES_PER_MESSAGE,
                        constants::DKIM_DNSSEC_RESOLUTION_BUDGET,
                    )
                } else {
                    orbis_email::LiveDnssecCache::new(
                        constants::MAX_DKIM_SIGNATURES_PER_MESSAGE,
                        constants::DKIM_DNSSEC_RESOLUTION_BUDGET,
                    )
                };
                orbis_email::EmailDnsCache::Live(Box::new(
                    live.expect("failed to initialize live DKIM resolver"),
                ))
            }
        })
    });
    let app_state = AppState::<DkgImpl>::new(
        config.identity.node_key.clone(),
        config.network.clone(),
        config.local_storage,
        config.authz,
        config.bulletin,
        config.args.enable_experimental_zk,
        non_empty(config.args.webauthn_rp_id.clone()),
        non_empty(config.args.webauthn_origin.clone()),
        email_authenticator,
        email_dns_cache,
        resolve_runtime_base_path(config.args.runtime_base_path.as_deref()).join("governance"),
    );
    let app_state_arc = Arc::new(app_state);

    // Start the router in the background with DKG, PRE, and Sign protocol handlers
    #[cfg(feature = "unsafe-testing")]
    let pet_fault = std::env::var("ORBIS_ENABLE_INTEGRATION_TEST")
        .is_ok_and(|value| value == "true")
        .then(|| Arc::new(crate::unsafe_testing::pet_fault::PetFaultControl::default()));
    #[cfg(feature = "unsafe-testing")]
    let router = if let Some(control) = &pet_fault {
        use crate::helpers::create_routers::create_router_with_pet_handler;
        use crate::helpers::protocol_handler::GenericProtocolHandler;
        use crate::pet::v0::coordinator::PetCoordinator;
        use crate::unsafe_testing::pet_fault::PetFaultCoordinator;
        create_router_with_pet_handler::<DkgImpl, PreImpl, SignImpl>(
            &config.network,
            app_state_arc.clone(),
            |state, routes| {
                Arc::new(GenericProtocolHandler::new(Arc::new(
                    PetFaultCoordinator::new(
                        PetCoordinator::with_routes(state, routes),
                        control.clone(),
                    ),
                )))
            },
        )
    } else {
        create_router_with_all_handlers::<DkgImpl, PreImpl, SignImpl>(
            &config.network,
            app_state_arc.clone(),
        )
    };
    #[cfg(not(feature = "unsafe-testing"))]
    let router = create_router_with_all_handlers::<DkgImpl, PreImpl, SignImpl>(
        &config.network,
        app_state_arc.clone(),
    );
    let router = router.map_err(|e| format!("Failed to create router: {}", e))?;

    tracing::info!(
        "Router started with DKG, PRE, and Sign protocol handlers and ready to accept connections"
    );

    Ok(InitializedNode {
        #[cfg(feature = "unsafe-testing")]
        pet_fault,
        identity: config.identity,
        backend_names: config.backend_names,
        app_state: app_state_arc,
        router,
        grpc_addr,
        local_address,
        metrics_addr,
        reshare_interval: std::time::Duration::from_secs(config.args.reshare_interval_secs),
        grpc_concurrency_limit_per_connection: config.args.grpc_concurrency_limit_per_connection,
        grpc_max_concurrent_streams: config.args.grpc_max_concurrent_streams,
        cors_policy: config.cors_policy,
        authorized_peers: config.authorized_peers,
    })
}

/// Run the gRPC server with the initialized node
async fn run_server(
    node: InitializedNode,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Initialize metrics eagerly so registration panics surface here, not in a spawned task
    metrics::init();
    network::metrics::init();
    let (authz_name, bulletin_name) = &node.backend_names;
    metrics::record_build_info(
        &PreImpl::name(),
        &SignImpl::name(),
        &LocalStorageImpl::name(),
        authz_name,
        bulletin_name,
        &NetworkImpl::name(),
    );

    // Restart insurance: promote or discard any reshare that was staged locally but never
    // reached its live bulletin-confirmation resolution before a previous shutdown. Awaited
    // directly, before the PSS scheduler starts touching the same rings, so this always
    // completes as a one-shot startup step rather than racing a live PSS tick.
    if let Err(error) = pss::reconcile_pending_reshares(&node.app_state).await {
        tracing::error!(error = %error, "PSS: startup reshare reconciliation failed");
    }

    // Start PSS reshare scheduler (no-op if interval is zero)
    let pss_scheduler = pss::spawn_pss_scheduler(node.app_state.clone(), node.reshare_interval);

    // Start the PSS stall reporter: attributes dealers that go unreachable mid-refresh/reshare
    // as `node_offline` (gated by the co-signer reachability probe).
    let pss_stall_reporter = node
        .app_state
        .dkg_session_state
        .take_stall_report_receiver()
        .map(|rx| spawn_pss_stall_reporter(node.app_state.clone(), rx));

    // Start the DKG soft-stall worker: proactively aborts a Fresh DKG crypto phase that's
    // genuinely stuck on an unreachable peer, well before the 15-minute hard deadline, and
    // records a client-facing failure reason queryable via `GetDkgSessionStatus`.
    let dkg_soft_stall_worker = node
        .app_state
        .dkg_session_state
        .take_soft_stall_receiver()
        .map(|rx| spawn_dkg_soft_stall_worker(node.app_state.clone(), rx));

    // Keep the network layer's authorized-peer set (reserved inbound-connection
    // capacity for the committee) fresh from ring state.
    let authorized_peer_refresh = node.authorized_peers.clone().map(|oracle| {
        spawn_authorized_peer_refresh(
            oracle,
            node.app_state.node_key.clone(),
            node.app_state.local_storage.clone(),
            node.app_state.bulletin.clone(),
            constants::AUTHORIZED_PEER_REFRESH_INTERVAL,
        )
    });

    tracing::info!("Server is ready to accept connections");
    tracing::info!(grpc_addr = %node.grpc_addr, "Starting gRPC server");
    tracing::info!(p2p_addr = %node.local_address, "P2P address for node-to-node communication");

    // Start metrics server if configured
    if let Some(metrics_addr) = node.metrics_addr {
        tokio::spawn(async move {
            let _ = metrics::start_metrics_server(metrics_addr)
                .await
                .inspect_err(|error| {
                    tracing::error!(error = %error, "Metrics server failed");
                });
        });
    }

    // The info service is version-independent.
    let info_service = InfoServiceImpl::<DkgImpl>::new(node.app_state.clone(), node.identity);

    // Start gRPC server. One set of services is registered per supported protocol version.
    // When v1 is added: add a `1 => { ... }` arm below and the v1 endpoints appear automatically.
    let mut grpc_server = tonic::transport::Server::builder()
        .accept_http1(true)
        .concurrency_limit_per_connection(node.grpc_concurrency_limit_per_connection)
        .max_concurrent_streams(Some(node.grpc_max_concurrent_streams))
        .layer(node.cors_policy.layer())
        .layer(GrpcWebLayer::new())
        .add_service(
            InfoServiceServer::new(info_service)
                .max_decoding_message_size(constants::MAX_SMALL_GRPC_REQUEST_BYTES),
        );

    #[cfg(feature = "unsafe-testing")]
    {
        use crate::unsafe_testing::service::UnsafeTestingServiceImpl;
        use proto::unsafe_testing::unsafe_testing_service_server::UnsafeTestingServiceServer;

        if let Some(control) = node.pet_fault {
            tracing::warn!("Unsafe testing gRPC service is enabled");
            let unsafe_testing_service =
                UnsafeTestingServiceImpl::with_app_state(node.app_state.clone(), control);
            grpc_server = grpc_server.add_service(
                UnsafeTestingServiceServer::new(unsafe_testing_service)
                    .max_decoding_message_size(constants::MAX_SIGN_REQUEST_BYTES),
            );
        } else {
            tracing::info!(
                "Unsafe testing feature is compiled in, but its gRPC service is disabled"
            );
        }
    }

    for &version in network::SUPPORTED_PROTOCOL_VERSIONS {
        let protocol_routes = network::routes_for_version(version)
            .expect("supported protocol version must have registered routes");
        #[allow(clippy::single_match)]
        match version {
            0 => {
                let dkg_service = dkg::v0::service::DkgServiceImpl::<DkgImpl>::with_routes(
                    node.app_state.clone(),
                    protocol_routes,
                );
                let pre_service = pre::v0::service::PreServiceImpl::<DkgImpl, PreImpl>::with_routes(
                    node.app_state.clone(),
                    protocol_routes,
                );
                let store_secret_service = StoreSecretServiceImpl::<DkgImpl, SignImpl>::with_routes(
                    node.app_state.clone(),
                    protocol_routes,
                );
                let sign_service =
                    sign::v0::service::SignServiceImpl::<DkgImpl, SignImpl>::with_routes(
                        node.app_state.clone(),
                        protocol_routes,
                    );
                let governance_service = GovernanceServiceImpl::<DkgImpl, SignImpl>::with_routes(
                    node.app_state.clone(),
                    protocol_routes,
                );
                grpc_server = grpc_server
                    .add_service(
                        DkgServiceServer::new(dkg_service)
                            .max_decoding_message_size(constants::MAX_SMALL_GRPC_REQUEST_BYTES),
                    )
                    .add_service(
                        PreServiceServer::new(pre_service)
                            .max_decoding_message_size(constants::MAX_PRE_REQUEST_BYTES),
                    )
                    .add_service(
                        StoreSecretServiceServer::new(store_secret_service)
                            .max_decoding_message_size(constants::MAX_STORE_SECRET_REQUEST_BYTES),
                    )
                    .add_service(
                        SignServiceServer::new(sign_service)
                            .max_decoding_message_size(constants::MAX_SIGN_REQUEST_BYTES),
                    )
                    .add_service(
                        GovernanceServiceServer::new(governance_service)
                            .max_decoding_message_size(constants::MAX_SMALL_GRPC_REQUEST_BYTES),
                    );
            }
            _ => {}
        }
    }

    // Run gRPC server (router runs in background automatically)
    let result = grpc_server
        .serve_with_shutdown(node.grpc_addr, wait_for_shutdown(shutdown_rx))
        .await;

    if let Some(scheduler) = pss_scheduler {
        scheduler.shutdown().await;
    }
    if let Some(reporter) = pss_stall_reporter {
        reporter.shutdown().await;
    }
    if let Some(worker) = dkg_soft_stall_worker {
        worker.shutdown().await;
    }
    if let Some(handle) = authorized_peer_refresh {
        handle.abort();
    }

    // Clean shutdown of router
    tracing::info!("Shutting down router");
    let router_shutdown = node
        .router
        .shutdown()
        .await
        .map_err(|e| format!("Failed to shutdown router: {}", e));
    node.app_state.dkg_session_state.shutdown().await;
    node.app_state.reporting_state.shutdown().await;

    router_shutdown?;
    result?;

    Ok(())
}

/// Initialize the tracing subscriber with optional Loki log shipping
fn init_tracing(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    let log_level = tracing::Level::from(args.log_level);
    let fmt_layer = tracing_subscriber::fmt::layer();
    let filter = tracing_subscriber::filter::LevelFilter::from_level(log_level);

    if let Some(loki_url) = &args.loki_url {
        let url: url::Url = loki_url.parse()?;

        let (loki_layer, loki_task) = tracing_loki::builder()
            .label("app", "orbis-node")?
            .build_url(url)?;

        // Spawn the background task that ships logs to Loki
        tokio::spawn(loki_task);

        tracing_subscriber::registry()
            .with(filter)
            .with(fmt_layer)
            .with(loki_layer)
            .init();

        // Can't use tracing here since it's not initialized until after init()
        println!("Loki log shipping enabled");
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt_layer)
            .init();
    }

    Ok(())
}

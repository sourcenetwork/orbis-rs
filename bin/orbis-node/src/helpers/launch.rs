use crate::constants::{
    PASSWORD_ENV_VAR, PASSWORD_FILE_NAME, SECRET_KEY_ENV_VAR, SECRET_KEY_FILE_NAME,
};
use crate::error::PasswordError;
use crate::helpers::identity::canonicalize_peer_id;
use bulletin::r#trait::NodeInfo;
use clap::{Parser, ValueEnum};
#[cfg(any(feature = "harness", test))]
use common::blockchain::{ChainConfig, TxSigner};
use local_storage::{
    r#trait::{LocalStorage, LocalStorageKeys},
    LocalStorageImpl,
};
use network::Network;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::{env, fs};
use tonic::codegen::http::HeaderValue;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use url::{Position, Url};
use zeroize::Zeroizing;

/// Parse a `usize` CLI option that must be at least 1. The network ingress
/// budgets reject a zero limit at build time (`Semaphore::new(0)` would stall
/// every inbound work item); rejecting it here turns that into a clear parse
/// error instead of a startup failure.
fn parse_positive_usize(value: &str) -> Result<usize, String> {
    let parsed: usize = value
        .parse()
        .map_err(|_| format!("invalid value {value:?}: not a non-negative integer"))?;
    if parsed == 0 {
        return Err(format!("invalid value {value:?}: must be at least 1"));
    }
    Ok(parsed)
}

/// Parse `--network-stream-read-timeout-ms`. The per-read stream deadline has to
/// stay above every application-level response timeout (`PEER_RESPONSE_TIMEOUT`
/// and friends); at or below that range it would pre-empt a slow-but-healthy
/// exchange instead of only catching a genuinely stalled stream. Reject anything
/// below `MIN_NETWORK_STREAM_READ_TIMEOUT_MS` here so it surfaces as a clear
/// parse error rather than a late startup failure.
fn parse_stream_read_timeout_ms(value: &str) -> Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("invalid value {value:?}: not a non-negative integer"))?;
    let floor = crate::constants::MIN_NETWORK_STREAM_READ_TIMEOUT_MS;
    if parsed < floor {
        return Err(format!(
            "invalid value {value:?}: must be at least {floor} ms, above every application response timeout"
        ));
    }
    Ok(parsed)
}

/// Parse and normalize a serialized browser origin for `--cors-allow-origin`.
///
/// An origin contains only a scheme, host, and optional port. Paths, queries,
/// fragments, credentials, comma-separated lists, and the wildcard are kept
/// out of this option so that every value maps to one exact `Origin` header.
fn parse_cors_origin(value: &str) -> Result<String, String> {
    if value == "*" {
        return Err(
            "wildcard origin `*` is not allowed here; use --cors-permissive instead".to_string(),
        );
    }
    if value.contains(',') {
        return Err(
            "expected one origin; repeat --cors-allow-origin instead of using a comma-separated list"
                .to_string(),
        );
    }
    if value.trim() != value {
        return Err("origin must not contain leading or trailing whitespace".to_string());
    }

    let parsed = Url::parse(value).map_err(|error| format!("invalid origin {value:?}: {error}"))?;
    if parsed.host().is_none() {
        return Err(format!(
            "invalid origin {value:?}: expected a scheme and host"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "invalid origin {value:?}: embedded credentials are not allowed"
        ));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(format!("invalid origin {value:?}: paths are not allowed"));
    }
    if parsed.query().is_some() {
        return Err(format!(
            "invalid origin {value:?}: query strings are not allowed"
        ));
    }
    if parsed.fragment().is_some() {
        return Err(format!(
            "invalid origin {value:?}: fragments are not allowed"
        ));
    }

    // `Url` canonicalizes the scheme, host, IPv6 brackets, and default port.
    // Rebuild only the serialized origin, dropping an optional trailing slash.
    let authority = &parsed[Position::BeforeHost..Position::AfterPort];
    let normalized = format!("{}://{}", parsed.scheme(), authority);
    normalized
        .parse::<HeaderValue>()
        .map_err(|error| format!("invalid origin header {normalized:?}: {error}"))?;
    Ok(normalized)
}

/// Browser CORS policy selected locally by this node operator.
#[derive(Debug, Clone)]
pub enum CorsPolicy {
    /// Do not emit an `Access-Control-Allow-Origin` response header.
    Disabled,
    /// Allow only the listed, normalized origins.
    AllowOrigins(Vec<HeaderValue>),
    /// Preserve the historical fully permissive CORS behavior.
    Permissive,
}

impl CorsPolicy {
    /// Resolve and validate the raw CLI fields once before either gRPC server starts.
    pub(crate) fn from_args(args: &Args) -> Result<Self, String> {
        if args.cors_permissive && !args.cors_allow_origins.is_empty() {
            return Err("--cors-permissive cannot be used with --cors-allow-origin".to_string());
        }
        if args.cors_permissive {
            return Ok(Self::Permissive);
        }
        if args.cors_allow_origins.is_empty() {
            return Ok(Self::Disabled);
        }

        let mut origins = Vec::with_capacity(args.cors_allow_origins.len());
        for configured in &args.cors_allow_origins {
            let normalized = parse_cors_origin(configured)?;
            let origin = normalized
                .parse::<HeaderValue>()
                .map_err(|error| format!("invalid origin header {normalized:?}: {error}"))?;
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
        Ok(Self::AllowOrigins(origins))
    }

    /// Construct the middleware shared by bootstrap and full gRPC servers.
    pub(crate) fn layer(&self) -> CorsLayer {
        match self {
            Self::Disabled => CorsLayer::new(),
            Self::AllowOrigins(origins) => CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins.clone()))
                .allow_methods(Any)
                .allow_headers(Any)
                .expose_headers(Any),
            Self::Permissive => CorsLayer::permissive(),
        }
    }

    pub(crate) fn log_selection(&self) {
        match self {
            Self::Disabled => tracing::info!(
                "Browser CORS is disabled; use --cors-allow-origin or --cors-permissive to enable cross-origin gRPC-Web access"
            ),
            Self::AllowOrigins(origins) => {
                let origins = origins
                    .iter()
                    .filter_map(|origin| origin.to_str().ok())
                    .collect::<Vec<_>>();
                tracing::info!(?origins, "Browser CORS origin allowlist enabled");
            }
            Self::Permissive => tracing::warn!(
                "Permissive browser CORS enabled; every origin, method, and header is allowed"
            ),
        }
    }
}

#[derive(Parser, Debug, Clone)]
#[command(name = "orbis-node")]
#[command(about = "Orbis DkgService gRPC server")]
pub struct Args {
    /// Node services configuration (JSON file): an `authz` section and a
    /// `bulletin` section, each in the shape the build's compiled-in
    /// `AuthzFactoryImpl`/`BulletinFactoryImpl` expects. Omit to use every
    /// field's default (works for the vera/cosmos backends against a
    /// default-everything local chain; the native backends have no sensible
    /// default endpoint or trust root, so omitting this for a native build
    /// fails fast with a clear missing-field error).
    #[arg(long, value_name = "PATH")]
    pub services_config: Option<PathBuf>,
    /// Address to bind the server to
    #[arg(short, long, default_value = "[::1]:50051")]
    pub addr: String,
    /// Browser origin allowed to make cross-origin gRPC-Web requests.
    /// Repeat this flag for each trusted origin. This setting is not persisted.
    #[arg(
        long = "cors-allow-origin",
        value_name = "ORIGIN",
        value_parser = parse_cors_origin,
        conflicts_with = "cors_permissive"
    )]
    pub cors_allow_origins: Vec<String>,
    /// Allow cross-origin gRPC-Web requests from every browser origin.
    /// This restores the historical permissive behavior and is not persisted.
    #[arg(long, conflicts_with = "cors_allow_origins")]
    pub cors_permissive: bool,
    /// Log level for tracing
    #[arg(short, long, default_value = "info")]
    pub log_level: LogLevel,
    /// Address for Prometheus metrics HTTP server (e.g., "0.0.0.0:9090")
    #[arg(short = 'm', long)]
    pub metrics_addr: Option<String>,
    /// Loki server URL for log aggregation (e.g., "http://localhost:3100")
    #[arg(long)]
    pub loki_url: Option<String>,
    /// Base directory for runtime files such as databases and the public key
    #[arg(long)]
    pub runtime_base_path: Option<PathBuf>,
    /// Interval between when node will check if PSS ceremony is needed.
    /// Set to 0 to disable automatic resharing. Defaults to 86400 (24 hours).
    #[arg(long, default_value_t = crate::constants::DEFAULT_RESHARE_INTERVAL_SECS)]
    pub reshare_interval_secs: u64,
    /// Disable public Iroh relays, NAT hole-punch assistance, and discovery.
    /// Only safe when every peer has an authoritative AND directly
    /// UDP-reachable route with no NAT/firewall in the path (e.g. a generated
    /// Docker network). Do not enable in production unless you have verified
    /// every committee member is directly reachable without relay — Vera
    /// supplying an address does not guarantee that address is dialable.
    #[arg(long, default_value_t = false)]
    pub network_private_routes_only: bool,
    /// Bind the peer UDP socket to a specific local IPv4 address and port.
    #[arg(long)]
    pub network_bind_addr: Option<std::net::SocketAddrV4>,
    /// Hex-encoded public key of the external controller allowed to update node info.
    #[arg(long)]
    pub node_controller_key: String,
    /// Override the peer ID registered in node info. Defaults to this node's local iroh peer ID.
    #[arg(long)]
    pub node_peer_id: Option<String>,
    /// Policy ID this node initially allows. Ignored if node info already exists.
    #[arg(long = "node-whitelisted-policy-id")]
    pub node_whitelisted_policy_ids: Vec<String>,
    /// Ring ID this node initially allows. Ignored if node info already exists.
    #[arg(long = "node-whitelisted-ring-id")]
    pub node_whitelisted_ring_ids: Vec<String>,
    /// Maximum in-flight gRPC requests per client connection.
    #[arg(
        long,
        default_value_t = crate::constants::GRPC_CONCURRENCY_LIMIT_PER_CONNECTION
    )]
    pub grpc_concurrency_limit_per_connection: usize,
    /// Maximum concurrent HTTP/2 streams per gRPC client connection.
    #[arg(
        long,
        default_value_t = crate::constants::GRPC_MAX_CONCURRENT_STREAMS
    )]
    pub grpc_max_concurrent_streams: u32,
    /// Operator-tunable P2P (QUIC/Iroh) inbound ingress admission budgets. Each
    /// field is a `--network-*` flag with a matching `ORBIS_NETWORK_*` env var;
    /// see [`NetworkIngressArgs`].
    #[command(flatten)]
    pub network_ingress: NetworkIngressArgs,
    /// Relying-party ID this node expects in a passkey-authorized Sign
    /// request's WebAuthn assertion. Omit to reject every such request on
    /// this node — the safe default for a ring that doesn't use passkey
    /// signing. Must be paired with `--webauthn-origin`.
    #[arg(long, env = "ORBIS_WEBAUTHN_RP_ID")]
    pub webauthn_rp_id: Option<String>,
    /// Origin this node expects in a passkey-authorized Sign request's
    /// `clientDataJSON.origin`, paired with `--webauthn-rp-id`.
    #[arg(long, env = "ORBIS_WEBAUTHN_ORIGIN")]
    pub webauthn_origin: Option<String>,
    /// Accept DKIM-verified email evidence in place of a JWT (see
    /// `orbis-email`). Off by default — the safe default for a ring that
    /// doesn't use email authentication. Key resolution is DNSSEC-validated
    /// live DNS (`orbis_email::LiveDnssecCache`) unless
    /// `--email-dkim-keys-file` is also set; there is no unvalidated-live
    /// mode.
    ///
    /// Deliberately *not* `env = "ORBIS_EMAIL_EVIDENCE_ENABLED"` here:
    /// clap's own bool-from-env parsing requires the value to be exactly
    /// `true`/`false` and hard-errors on an empty string — but
    /// `${VAR:-}`-style Compose substitution for an unset host var sets the
    /// container's env var to present-but-empty, not absent, which is
    /// exactly what every other scenario's node containers get for this
    /// one (confirmed: `ORBIS_EMAIL_EVIDENCE_ENABLED=""` makes this binary
    /// refuse to start at all). `runtime::init_node` reads the env var
    /// itself instead, with the same empty-is-unset tolerance
    /// `non_empty` already gives every other flag here.
    #[arg(long)]
    pub email_evidence_enabled: bool,
    /// Resolve DKIM keys for email-authorized requests from this fixed,
    /// operator-curated file instead of live DNSSEC-validated DNS (see
    /// `orbis_email::PinnedDnsCache`'s own doc comment) — the way to accept
    /// senders whose domain doesn't deploy DNSSEC, by vetting their key out
    /// of band instead of relying on live DNS for it. Only takes effect
    /// when `--email-evidence-enabled` is also set; omit to resolve every
    /// key live instead.
    #[arg(long, env = "ORBIS_EMAIL_DKIM_KEYS_FILE")]
    pub email_dkim_keys_file: Option<String>,
    /// Turn off DNSSEC validation entirely for live DKIM key resolution
    /// (`orbis_email::LiveDnssecCache::new_insecure` instead of `::new` —
    /// see that constructor's own doc comment for why it goes that far,
    /// not just a relaxed per-record check). Ignored when
    /// `--email-dkim-keys-file` is set, since pinned mode never touches
    /// live DNS at all; only takes effect alongside
    /// `--email-evidence-enabled`.
    ///
    /// This is a real, not cosmetic, security reduction, and a broad
    /// one: with it set, *every* live DKIM key lookup — not just one for
    /// a domain that genuinely has no DNSSEC — now trusts whatever this
    /// node's own system resolver returns, unauthenticated, forgeable by
    /// anyone positioned on that resolution path. (An earlier version of
    /// this flag tried to only relax the no-DNSSEC-at-all case while
    /// still catching an actively-invalid DNSSEC answer; confirmed
    /// against a real domain that this doesn't work reliably — see
    /// `LiveDnssecCache::new_insecure`'s own doc comment — so this flag
    /// now honestly disables validation outright instead.) Every node in
    /// a ring independently re-verifies email evidence during its own
    /// FROST Round 1 (never trusting another node's word that it already
    /// passed), so exploiting this still needs a forged DNS answer to
    /// reach this ring's signing threshold's worth of nodes that *also*
    /// run with this flag — not just one. That protection is only as
    /// strong as how independent those nodes' actual DNS resolution
    /// paths are: nodes sharing one upstream resolver are one forged
    /// answer away from falling together, not failing independently.
    ///
    /// Deliberately not `env = "ORBIS_EMAIL_DNS_INSECURE_LIVE"` — see
    /// `email_evidence_enabled`'s own doc comment for why a bare bool
    /// flag here can't take one; resolved the same tolerant way in
    /// `runtime::init_node`.
    #[arg(long)]
    pub email_dns_insecure_live: bool,
    /// Accept ZK ticket evidence (`zk_ticket_assertion`) in Sign/PRE
    /// requests. Off by default — the zk-ticket-auth mechanism is new, and
    /// a node that hasn't opted in rejects every such request, the same
    /// way `--webauthn-rp-id`/`--email-evidence-enabled` unset reject
    /// their own evidence kind. Doesn't affect `set_zk_ticket_auth`/
    /// `retire_zk_ticket_auth` admin txs at all — those are chain-level
    /// operations this node never mediates, on or off.
    #[arg(long, default_value_t = false)]
    pub enable_experimental_zk: bool,
}

/// Operator-tunable P2P (QUIC/Iroh) inbound ingress admission budgets, grouped
/// under one `--help` heading and flattened into [`Args`].
///
/// Every field also reads an `ORBIS_NETWORK_*` environment variable (CLI arg
/// wins, then env, then the [`crate::constants`] default), and every `usize`
/// limit rejects `0` during argument parsing.
///
/// The `authorized_reserve_percent` Sybil-defense ratio is deliberately *not*
/// here: it is a protocol-wide security parameter, not a per-machine capacity
/// choice, and scaling these budgets up keeps that ratio — the actual defense —
/// intact.
#[derive(clap::Args, Debug, Clone)]
#[command(next_help_heading = "P2P ingress limits")]
pub struct NetworkIngressArgs {
    /// Max concurrently executing inbound *request* work items — direct QUIC
    /// streams and authenticated Gossip frames share this node-wide budget.
    /// Raise it on a node provisioned to take on more work.
    #[arg(
        long = "network-max-concurrent-ingress-work",
        env = "ORBIS_NETWORK_MAX_CONCURRENT_INGRESS_WORK",
        default_value_t = crate::constants::NETWORK_MAX_CONCURRENT_INGRESS_WORK,
        value_parser = parse_positive_usize
    )]
    pub max_concurrent_ingress_work: usize,
    /// Max concurrently executing *reply*-frame work items (replies read on
    /// client-opened streams). A separate budget from
    /// `--network-max-concurrent-ingress-work` so a request handler awaiting
    /// replies cannot starve them.
    #[arg(
        long = "network-max-concurrent-reply-ingress-work",
        env = "ORBIS_NETWORK_MAX_CONCURRENT_REPLY_INGRESS_WORK",
        default_value_t = crate::constants::NETWORK_MAX_CONCURRENT_REPLY_INGRESS_WORK,
        value_parser = parse_positive_usize
    )]
    pub max_concurrent_reply_ingress_work: usize,
    /// Max inbound P2P frames accepted from one immediate peer per second,
    /// across direct streams and Gossip frames.
    #[arg(
        long = "network-max-ingress-events-per-peer-per-second",
        env = "ORBIS_NETWORK_MAX_INGRESS_EVENTS_PER_PEER_PER_SECOND",
        default_value_t = crate::constants::NETWORK_MAX_INGRESS_EVENTS_PER_PEER_PER_SECOND,
        value_parser = parse_positive_usize
    )]
    pub max_ingress_events_per_peer_per_second: usize,
    /// Node-wide cap on accepted-but-not-yet-closed inbound QUIC connections. A
    /// connection counts for its whole lifetime, so this bounds identities that
    /// hold connections open without ever opening a stream. Raise it on a node
    /// provisioned for more peers.
    #[arg(
        long = "network-max-concurrent-connections",
        env = "ORBIS_NETWORK_MAX_CONCURRENT_CONNECTIONS",
        default_value_t = crate::constants::NETWORK_MAX_CONCURRENT_CONNECTIONS,
        value_parser = parse_positive_usize
    )]
    pub max_concurrent_connections: usize,
    /// Cap on concurrent inbound QUIC connections from one immediate peer,
    /// across every ALPN including Gossip. Bounds a single endpoint identity's
    /// share — raise it only with reason.
    #[arg(
        long = "network-max-connections-per-peer",
        env = "ORBIS_NETWORK_MAX_CONNECTIONS_PER_PEER",
        default_value_t = crate::constants::NETWORK_MAX_CONNECTIONS_PER_PEER,
        value_parser = parse_positive_usize
    )]
    pub max_connections_per_peer: usize,
    /// Node-wide cap on accepted-but-not-yet-closed inbound direct streams.
    /// Bounds memory and file descriptors under a flood; sized well above the
    /// work budget so healthy pipelining is never stream-capped. Raise it on a
    /// bigger node.
    #[arg(
        long = "network-max-concurrent-streams",
        env = "ORBIS_NETWORK_MAX_CONCURRENT_STREAMS",
        default_value_t = crate::constants::NETWORK_MAX_CONCURRENT_STREAMS,
        value_parser = parse_positive_usize
    )]
    pub max_concurrent_streams: usize,
    /// Cap on concurrent inbound direct streams from one immediate peer. Bounds
    /// a single endpoint identity's share while committee authorization is still
    /// pending.
    #[arg(
        long = "network-max-streams-per-peer",
        env = "ORBIS_NETWORK_MAX_STREAMS_PER_PEER",
        default_value_t = crate::constants::NETWORK_MAX_STREAMS_PER_PEER,
        value_parser = parse_positive_usize
    )]
    pub max_streams_per_peer: usize,
    /// Node-wide receive-byte budget for inbound-*request* frame bodies received
    /// and not yet processed. Reserved before the buffer is allocated. Must be
    /// at least the largest route `max_message_size` (checked at startup). Raise
    /// it on a bigger node.
    #[arg(
        long = "network-max-inbound-request-body-bytes",
        env = "ORBIS_NETWORK_MAX_INBOUND_REQUEST_BODY_BYTES",
        default_value_t = crate::constants::NETWORK_MAX_INBOUND_REQUEST_BODY_BYTES,
        value_parser = parse_positive_usize
    )]
    pub max_inbound_request_body_bytes: usize,
    /// Node-wide receive-byte budget for *reply* frame bodies (client-opened
    /// streams). A separate pool from the request budget so a stalled-request
    /// backlog cannot deny an MPC reply its buffer. Must be at least the largest
    /// route `max_message_size` (checked at startup).
    #[arg(
        long = "network-max-inbound-reply-body-bytes",
        env = "ORBIS_NETWORK_MAX_INBOUND_REPLY_BODY_BYTES",
        default_value_t = crate::constants::NETWORK_MAX_INBOUND_REPLY_BODY_BYTES,
        value_parser = parse_positive_usize
    )]
    pub max_inbound_reply_body_bytes: usize,
    /// Deadline for reading one complete length-prefixed frame from a P2P
    /// stream (milliseconds). Bounds how long a partial prefix or a slow body
    /// can pin a work permit. A value below `MIN_NETWORK_STREAM_READ_TIMEOUT_MS`
    /// (`2 x PEER_RESPONSE_TIMEOUT`) is rejected so it can only fire on a
    /// genuinely stalled stream.
    #[arg(
        long = "network-stream-read-timeout-ms",
        env = "ORBIS_NETWORK_STREAM_READ_TIMEOUT_MS",
        default_value_t = crate::constants::NETWORK_STREAM_READ_TIMEOUT_MS,
        value_parser = parse_stream_read_timeout_ms
    )]
    pub stream_read_timeout_ms: u64,
}

impl Default for NetworkIngressArgs {
    fn default() -> Self {
        Self {
            max_concurrent_ingress_work: crate::constants::NETWORK_MAX_CONCURRENT_INGRESS_WORK,
            max_concurrent_reply_ingress_work:
                crate::constants::NETWORK_MAX_CONCURRENT_REPLY_INGRESS_WORK,
            max_ingress_events_per_peer_per_second:
                crate::constants::NETWORK_MAX_INGRESS_EVENTS_PER_PEER_PER_SECOND,
            max_concurrent_connections: crate::constants::NETWORK_MAX_CONCURRENT_CONNECTIONS,
            max_connections_per_peer: crate::constants::NETWORK_MAX_CONNECTIONS_PER_PEER,
            max_concurrent_streams: crate::constants::NETWORK_MAX_CONCURRENT_STREAMS,
            max_streams_per_peer: crate::constants::NETWORK_MAX_STREAMS_PER_PEER,
            max_inbound_request_body_bytes:
                crate::constants::NETWORK_MAX_INBOUND_REQUEST_BODY_BYTES,
            max_inbound_reply_body_bytes: crate::constants::NETWORK_MAX_INBOUND_REPLY_BODY_BYTES,
            stream_read_timeout_ms: crate::constants::NETWORK_STREAM_READ_TIMEOUT_MS,
        }
    }
}

impl NetworkIngressArgs {
    /// Apply every P2P ingress dial to a network builder in one call, so
    /// `runtime.rs` never re-lists the setters and a new dial lands in exactly
    /// one place.
    pub fn apply(&self, builder: network::IrohNetworkBuilder) -> network::IrohNetworkBuilder {
        builder
            .stream_read_timeout_ms(self.stream_read_timeout_ms)
            .max_concurrent_ingress_work(self.max_concurrent_ingress_work)
            .max_concurrent_reply_ingress_work(self.max_concurrent_reply_ingress_work)
            .max_ingress_events_per_peer_per_second(self.max_ingress_events_per_peer_per_second)
            .max_concurrent_connections(self.max_concurrent_connections)
            .max_connections_per_peer(self.max_connections_per_peer)
            .max_concurrent_streams(self.max_concurrent_streams)
            .max_streams_per_peer(self.max_streams_per_peer)
            .max_inbound_request_body_bytes(self.max_inbound_request_body_bytes)
            .max_inbound_reply_body_bytes(self.max_inbound_reply_body_bytes)
    }
}

/// Ensure the node has a matching x/orbis NodeInfo record before serving traffic.
/// Compute this node's registration payload from local network identity and
/// CLI args. `bulletin` has no dependency on `network`, so this has to
/// happen at the node level, before handing the result to
/// `PreparedBulletin::connect_and_register` (which owns the actual
/// read/compare/create against the connected backend).
pub fn registration_from_network(
    network: &dyn Network,
    args: &Args,
) -> Result<bulletin::startup::NodeRegistration, Box<dyn std::error::Error>> {
    let controller_key = args.node_controller_key.trim();
    if controller_key.is_empty() {
        return Err("--node-controller-key is required to create or verify node info".into());
    }

    let derived_peer_id = hex::encode(network.local_peer_id().as_bytes());
    let peer_id = args
        .node_peer_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&derived_peer_id)
        .to_string();
    // `--node-peer-id` is operator-supplied and may use uppercase hex; canonicalize
    // before it is compared against on-chain state or posted as NodeInfo, so every
    // downstream route comparison and Iroh dial (which only accept lowercase) agree.
    let peer_id = canonicalize_peer_id(&peer_id)
        .map_err(|error| format!("invalid --node-peer-id/derived peer_id {peer_id}: {error}"))?;

    let info = build_node_info_from_args(peer_id, controller_key, args);
    Ok(bulletin::startup::NodeRegistration {
        controller_key: info.controller_key,
        peer_id: info.peer_id,
        whitelisted_policy_ids: info.whitelisted_policy_ids,
        whitelisted_ring_ids: info.whitelisted_ring_ids,
    })
}

#[cfg(test)]
pub(crate) fn existing_peer_identity_matches(
    existing_peer_id: &str,
    expected_peer_id: &str,
) -> Result<bool, crate::error::PeerIdValidationError> {
    common::peer_id::peer_identity_matches(existing_peer_id, expected_peer_id)
}

pub fn build_node_info_from_args(peer_id: String, controller_key: &str, args: &Args) -> NodeInfo {
    NodeInfo {
        peer_id,
        controller_key: controller_key.to_string(),
        whitelisted_policy_ids: args
            .node_whitelisted_policy_ids
            .iter()
            .map(|policy_id| policy_id.trim().to_string())
            .filter(|policy_id| !policy_id.is_empty())
            .collect(),
        whitelisted_ring_ids: args
            .node_whitelisted_ring_ids
            .iter()
            .map(|ring_id| ring_id.trim().to_string())
            .filter(|ring_id| !ring_id.is_empty())
            .collect(),
    }
}

// ============================================================================
// Network key Retrieval Functions
// ============================================================================

/// Minimum length for passphrase-based secrets (non-hex input)
const MIN_SECRET_LENGTH: usize = 16;

/// Derive a 32-byte secret key from any string input.
///
/// If the input is exactly 64 hex characters (32 bytes), it's decoded directly.
/// Otherwise, the input is hashed with SHA-256 to derive the key.
/// This allows users to use either raw hex keys or passphrases.
///
/// # Errors
/// Returns an error if non-hex input is shorter than 16 characters.
pub fn derive_secret_key_bytes(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();

    // Check if it's valid 64-char hex (32 bytes)
    if trimmed.len() == 64 {
        if let Ok(bytes) = hex::decode(trimmed) {
            if let Ok(arr) = bytes.try_into() {
                return Ok(arr);
            }
        }
    }

    // For non-hex input, enforce minimum length
    if trimmed.len() < MIN_SECRET_LENGTH {
        return Err(format!(
            "Secret must be at least {} characters (got {}). Use a longer passphrase or a 64-character hex string.",
            MIN_SECRET_LENGTH,
            trimmed.len()
        ));
    }

    // Hash the input with SHA-256
    let hash = Sha256::digest(trimmed.as_bytes());
    Ok(hash.into())
}

/// Prefer concrete binds, then discovered direct routes; never advertise wildcard sockets.
pub(crate) fn network_peer_address(network: &dyn Network) -> String {
    let peer = hex::encode(network.local_peer_id().as_bytes());
    network
        .bound_addresses()
        .into_iter()
        .chain(network.direct_addresses())
        .filter(|addr| !addr.ip().is_unspecified())
        .min_by_key(|addr| !addr.is_ipv4())
        .map_or_else(|| peer.clone(), |addr| format!("{peer}@{addr}"))
}

pub fn get_network_key_secret(
    custom_file_path: Option<PathBuf>,
    local_storage: LocalStorageImpl,
) -> Result<String, PasswordError> {
    // Check secret_node_key file first
    let file_path =
        custom_file_path.unwrap_or_else(|| get_file_path(SECRET_KEY_FILE_NAME.to_string()));
    if file_path.exists() {
        if let Ok(content) = fs::read_to_string(&file_path).inspect_err(|error| {
            tracing::warn!(
                path = %file_path.display(),
                error = %error,
                "Could not read password file"
            );
        }) {
            let secret = content.trim().to_string();
            if secret.is_empty() {
                tracing::warn!("secret file exists but is empty, checking environment variable");
            } else {
                tracing::info!(path = %file_path.display(), "secret network key loaded from file");
                return Ok(secret);
            }
        }
    }
    // SECURITY: env vars are readable by same-uid processes via /proc/<pid>/environ
    // and by privileged users via `ps auxe`. Prefer the key file or local storage.
    // See SECRET_KEY_ENV_VAR doc comment for safe alternatives.
    if let Ok(secret_node_key) = env::var(SECRET_KEY_ENV_VAR) {
        let secret_node_key = secret_node_key.trim().to_string();
        if !secret_node_key.is_empty() {
            tracing::info!(
                env_var = SECRET_KEY_ENV_VAR,
                "secret loaded from environment variable"
            );
            return Ok(secret_node_key);
        }
        tracing::warn!(
            env_var = SECRET_KEY_ENV_VAR,
            "Environment variable is set but empty, prompting for password"
        );
    }

    // Get secret from local storage
    if let Some(secret_node_key) = local_storage
        .get_encrypted(LocalStorageKeys::NodeSecretKey)
        .inspect_err(|error| {
            tracing::warn!(
                error = %error,
                "Could not get secret from local storage creating new one"
            );
        })
        .ok()
        .flatten()
    {
        tracing::info!("secret network key loaded from local storage");
        return String::from_utf8(secret_node_key.to_vec()).map_err(PasswordError::Utf8Error);
    }
    // None exist - generate new secret key
    let mut key_bytes = [0u8; 32];
    getrandom::getrandom(&mut key_bytes)
        .map_err(|e| PasswordError::RandomGenerationError(e.to_string()))?;
    let secret_hex = hex::encode(key_bytes);

    // Store in local storage for future use
    local_storage
        .set_encrypted(
            LocalStorageKeys::NodeSecretKey,
            Zeroizing::new(secret_hex.as_bytes().to_vec()),
        )
        .map_err(|e| PasswordError::StorageError(e.to_string()))?;

    Ok(secret_hex)
}

// ============================================================================
// Password Retrieval Functions
// ============================================================================

/// Get the default password file path
///
/// Returns the path to the password file in the user's home directory.
/// Falls back to current directory if home directory cannot be determined.
pub fn get_file_path(file_name: String) -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(file_name)
}

/// Retrieve the encryption password following precedence order:
/// 1. Password file (highest priority)
/// 2. Environment variable
/// 3. Interactive prompt (lowest priority)
///
/// This is used for encrypting ring key shares in local storage.
///
/// # Arguments
/// * `custom_file_path` - Optional custom path to password file. If None, uses default location.
///
/// # Returns
/// A string of password on success, or an error
pub fn get_password(custom_file_path: Option<PathBuf>) -> Result<String, PasswordError> {
    // 1. Check password file first
    let file_path =
        custom_file_path.unwrap_or_else(|| get_file_path(PASSWORD_FILE_NAME.to_string()));
    if file_path.exists() {
        if let Ok(content) = fs::read_to_string(&file_path).inspect_err(|error| {
            tracing::warn!(
                path = %file_path.display(),
                error = %error,
                "Could not read password file"
            );
        }) {
            let password = content.trim().to_string();
            if password.is_empty() {
                tracing::warn!("Password file exists but is empty, checking environment variable");
            } else {
                tracing::info!(path = %file_path.display(), "Password loaded from file");
                return Ok(password);
            }
        }
    }

    // 2. Check environment variable.
    // SECURITY: env vars are readable by same-uid processes via /proc/<pid>/environ
    // and by privileged users via `ps auxe`. Prefer the password file (0600).
    // See PASSWORD_ENV_VAR doc comment for safe alternatives.
    if let Ok(password) = env::var(PASSWORD_ENV_VAR) {
        let password = password.trim().to_string();
        if !password.is_empty() {
            tracing::info!(
                env_var = PASSWORD_ENV_VAR,
                "Password loaded from environment variable"
            );
            return Ok(password);
        }
        tracing::warn!(
            env_var = PASSWORD_ENV_VAR,
            "Environment variable is set but empty, prompting for password"
        );
    }

    // 3. Prompt for password interactively
    prompt_for_password()
}

/// Prompt the user for a password interactively
///
/// This function reads a password from stdin with echo disabled for security.
///
/// # Returns
/// A string of password on success
fn prompt_for_password() -> Result<String, PasswordError> {
    let password = rpassword::prompt_password("Enter encryption password for ring key share: ")
        .map_err(PasswordError::StdinError)?;

    let password = password.trim().to_string();

    if password.is_empty() {
        return Err(PasswordError::EmptyPassword);
    }

    tracing::info!("Password entered interactively");
    Ok(password)
}

// ============================================================================
// Log Level Configuration
// ============================================================================

/// Log level for tracing subscriber configuration
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl From<LogLevel> for tracing::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Trace => tracing::Level::TRACE,
            LogLevel::Debug => tracing::Level::DEBUG,
            LogLevel::Info => tracing::Level::INFO,
            LogLevel::Warn => tracing::Level::WARN,
            LogLevel::Error => tracing::Level::ERROR,
        }
    }
}

pub fn resolve_runtime_base_path(configured_path: Option<&Path>) -> PathBuf {
    configured_path.map(Path::to_path_buf).unwrap_or_else(|| {
        project_root::get_project_root().unwrap_or_else(|_| {
            let data_dir = PathBuf::from("/data");
            if data_dir.exists() {
                data_dir
            } else {
                env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            }
        })
    })
}

fn local_storage_backend_name() -> String {
    let storage_name = LocalStorageImpl::name();
    storage_name
        .rsplit('/')
        .next()
        .unwrap_or(&storage_name)
        .to_string()
}

pub fn db_path(runtime_base_path: &Path, name: &str) -> String {
    let db_dir = runtime_base_path.join("dbs");
    // Create the dbs directory if it doesn't exist
    let _ = std::fs::create_dir_all(&db_dir).inspect_err(|error| {
        tracing::warn!(
            path = %db_dir.display(),
            error = %error,
            "Could not create database directory"
        );
    });
    let backend = local_storage_backend_name();
    db_dir
        .join(format!("{}.{}", name, backend))
        .display()
        .to_string()
}

#[cfg(any(feature = "harness", test))]
pub fn create_and_store_node_key(
    local_storage: LocalStorageImpl,
    config: ChainConfig,
    runtime_base_path: &Path,
) -> Result<TxSigner, bulletin::startup::BulletinStartupError> {
    #[cfg(feature = "fixture-startup")]
    let initial_key = std::env::var("ORBIS_SIGNING_KEY").ok();
    #[cfg(not(feature = "fixture-startup"))]
    let initial_key: Option<String> = None;
    bulletin::startup::cosmos::prepare_signer(
        &local_storage,
        config,
        runtime_base_path,
        initial_key.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{error::ErrorKind, Parser};

    #[tokio::test]
    async fn peer_route_omits_wildcard_and_reports_concrete_bind() {
        for ip in [
            std::net::Ipv4Addr::UNSPECIFIED,
            std::net::Ipv4Addr::LOCALHOST,
        ] {
            let network = network::NetworkImpl::builder()
                .bind_addr_v4(std::net::SocketAddrV4::new(ip, 0))
                .private_routes_only()
                .build()
                .await
                .unwrap();
            let route = network_peer_address(&network);
            let peer = hex::encode(network.local_peer_id().as_bytes());
            let socket: std::net::SocketAddr = route
                .strip_prefix(&format!("{peer}@"))
                .expect("bound endpoint must advertise a concrete route")
                .parse()
                .unwrap();
            assert!(!socket.ip().is_unspecified());
            assert_ne!(socket.port(), 0);
            if !ip.is_unspecified() {
                assert_eq!(socket.ip(), ip);
            }
        }
    }

    fn minimal_args() -> Args {
        Args::try_parse_from(["orbis-node", "--node-controller-key", "controller-key"])
            .expect("parse minimal arguments")
    }

    #[test]
    fn cors_defaults_to_disabled() {
        let args = minimal_args();

        assert!(args.cors_allow_origins.is_empty());
        assert!(!args.cors_permissive);
        assert!(matches!(
            CorsPolicy::from_args(&args).expect("resolve CORS policy"),
            CorsPolicy::Disabled
        ));
    }

    #[test]
    fn parses_and_normalizes_repeated_cors_origins() {
        let args = Args::try_parse_from([
            "orbis-node",
            "--node-controller-key",
            "controller-key",
            "--cors-allow-origin",
            "HTTPS://Example.COM:443/",
            "--cors-allow-origin",
            "http://localhost:5173",
        ])
        .expect("parse CORS origins");

        assert_eq!(
            args.cors_allow_origins,
            vec![
                "https://example.com".to_string(),
                "http://localhost:5173".to_string()
            ]
        );
        let CorsPolicy::AllowOrigins(origins) =
            CorsPolicy::from_args(&args).expect("resolve CORS allowlist")
        else {
            panic!("expected allowlisted CORS policy");
        };
        assert_eq!(
            origins
                .iter()
                .map(|origin| origin.to_str().expect("ASCII origin"))
                .collect::<Vec<_>>(),
            vec!["https://example.com", "http://localhost:5173"]
        );
    }

    #[test]
    fn parses_permissive_cors() {
        let args = Args::try_parse_from([
            "orbis-node",
            "--node-controller-key",
            "controller-key",
            "--cors-permissive",
        ])
        .expect("parse permissive CORS");

        assert!(args.cors_permissive);
        assert!(matches!(
            CorsPolicy::from_args(&args).expect("resolve permissive CORS"),
            CorsPolicy::Permissive
        ));
    }

    #[test]
    fn cors_allowlist_and_permissive_flags_conflict() {
        let error = Args::try_parse_from([
            "orbis-node",
            "--node-controller-key",
            "controller-key",
            "--cors-allow-origin",
            "https://app.example.com",
            "--cors-permissive",
        ])
        .expect_err("CORS modes should conflict");

        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn cors_policy_deduplicates_programmatic_equivalent_origins() {
        let mut args = minimal_args();
        args.cors_allow_origins = vec![
            "HTTPS://Example.COM:443/".to_string(),
            "https://example.com".to_string(),
        ];

        let CorsPolicy::AllowOrigins(origins) =
            CorsPolicy::from_args(&args).expect("resolve CORS allowlist")
        else {
            panic!("expected allowlisted CORS policy");
        };
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0], "https://example.com");
    }

    #[test]
    fn cors_policy_rejects_programmatic_conflicting_modes() {
        let mut args = minimal_args();
        args.cors_permissive = true;
        args.cors_allow_origins = vec!["https://app.example.com".to_string()];

        let error = CorsPolicy::from_args(&args).expect_err("CORS modes should conflict");
        assert_eq!(
            error,
            "--cors-permissive cannot be used with --cors-allow-origin"
        );
    }

    #[test]
    fn rejects_invalid_cors_origins() {
        for origin in [
            "*",
            "https://app.example.com/path",
            "https://app.example.com?query=true",
            "https://app.example.com#fragment",
            "https://user@app.example.com",
            "https://app.example.com,https://other.example.com",
            "not-an-origin",
        ] {
            let error = Args::try_parse_from([
                "orbis-node",
                "--node-controller-key",
                "controller-key",
                "--cors-allow-origin",
                origin,
            ])
            .expect_err("invalid origin should be rejected");

            assert_eq!(error.kind(), ErrorKind::ValueValidation, "origin: {origin}");
        }
    }

    #[test]
    fn parses_runtime_base_path_argument() {
        let args = Args::try_parse_from([
            "orbis-node",
            "--node-controller-key",
            "controller-key",
            "--runtime-base-path",
            "custom/runtime",
        ])
        .expect("parse arguments");

        assert_eq!(
            args.runtime_base_path,
            Some(PathBuf::from("custom/runtime"))
        );
    }

    #[test]
    fn parses_services_config_argument() {
        let args = Args::try_parse_from([
            "orbis-node",
            "--node-controller-key",
            "controller-key",
            "--services-config",
            "config/services.json",
        ])
        .expect("parse arguments");

        assert_eq!(
            args.services_config,
            Some(PathBuf::from("config/services.json"))
        );
    }

    #[test]
    fn services_config_defaults_to_none() {
        let args = Args::try_parse_from(["orbis-node", "--node-controller-key", "controller-key"])
            .expect("parse arguments");

        assert_eq!(args.services_config, None);
    }

    #[test]
    fn configured_runtime_base_path_overrides_fallback_detection() {
        let configured_path = PathBuf::from("custom/runtime");

        assert_eq!(
            resolve_runtime_base_path(Some(&configured_path)),
            configured_path
        );
    }

    #[test]
    fn db_path_uses_runtime_base_path_and_creates_database_directory() {
        let temp_dir = tempfile::tempdir().expect("create temporary directory");
        let runtime_base_path = temp_dir.path().join("runtime");

        let path = db_path(&runtime_base_path, "orbis");

        assert_eq!(
            PathBuf::from(path),
            runtime_base_path.join("dbs").join("orbis.redb")
        );
        assert_eq!(local_storage_backend_name(), "redb");
        assert!(runtime_base_path.join("dbs").is_dir());
    }
}

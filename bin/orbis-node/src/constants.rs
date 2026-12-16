//! Constants used throughout the orbis-node codebase
//!
//! This module centralizes all configuration constants to make them easier to
//! maintain and understand. Constants are organized by category.

use std::time::Duration;

// ============================================================================
// Authentication Constants
// ============================================================================

/// Maximum allowed lifetime for a JWT bearer token (seconds).
///
/// Tokens with `exp - iat` greater than this value are rejected, preventing
/// long-lived credentials from being issued and then leaked. Set to 24 hours.
pub const MAX_TOKEN_LIFETIME_SECS: u64 = 24 * 60 * 60;

/// Allowed clock skew for JWT time claim validation (seconds).
///
/// Tokens are signed by clients and validated independently by each node, so
/// real deployments must tolerate small wall-clock differences across hosts or
/// containers. Keep the leeway small to avoid unnecessarily extending replay
/// windows after token expiry.
pub const JWT_CLOCK_SKEW_LEEWAY_SECS: u64 = 5 * 60;

/// Maximum tolerated drift (seconds) when attributing a relayer for forwarding an ACP-failing
/// Sign/PRE request (`unauthorized_request` report). The acceptor requires the relayer's
/// `signed_at` to be within this of `now` (the relay must be fresh so its signed `checked_at_height`
/// anchor is recent), and the report validation requires the relayer's `signed_at` to be within this
/// of the caller's JWT `iat` (the relayer must have forwarded promptly after the caller signed).
pub const RELAY_CHECK_MAX_DRIFT_SECS: u64 = 30;

/// Maximum allowed byte length for a bearer token string.
///
/// Large request payloads are bound via digest claims rather than embedded in full,
/// so legitimate JWTs are small (typically well under 1 KiB). This cap prevents
/// oversized tokens from reaching DID resolution and signature verification.
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Maximum protobuf-encoded byte length for small public gRPC requests.
///
/// Small/control endpoints should never need a body larger than a JWT-sized
/// envelope. Larger data-carrying endpoints define their own request caps.
pub const MAX_SMALL_GRPC_REQUEST_BYTES: usize = MAX_JWT_BYTES;

/// Maximum number of accepted JWT ids retained by [`crate::helpers::jti_replay::JtiReplayGuard`]
/// for single-use enforcement.
///
/// Each entry is a 32-char hex id plus an expiry `Instant` (~90 bytes). A token
/// is retained only until its own `exp` (bounded by [`MAX_TOKEN_LIFETIME_SECS`]),
/// then swept. At the 1-hour lifetime `JwtSigner` actually issues, sustained
/// request rates stay well under this bound; past it the oldest entries are
/// evicted (a replay that old is at the edge of its own validity anyway).
pub const MAX_JTI_ENTRIES: usize = 1_000_000;

/// Interval between sweeps of expired JWT ids from the replay guard.
pub const JTI_EXPIRATION_CHECK_INTERVAL: Duration = Duration::from_secs(60);

// ============================================================================
// ZK Ticket Constants
// ============================================================================
//
// `orbis_zk_ticket_core::TicketSpendCache` (see that crate's own doc
// comment for what it's for) takes these as constructor parameters rather
// than reading them itself, so every lever that affects its behavior stays
// visible and tunable from here, alongside every other node-level
// constant -- not buried inside the library crate.

/// Maximum number of ticket-spend reservations retained at once by
/// [`orbis_zk_ticket_core::TicketSpendCache`].
///
/// Mirrors [`MAX_JTI_ENTRIES`]'s reasoning: each entry is small, and a
/// reservation is retained only until the ticket's own `expires_at`
/// (clamped to [`MAX_TICKET_SPEND_LIFETIME_SECS`]), then swept. Past this
/// cap the oldest entry is evicted to make room.
pub const MAX_TICKET_SPEND_ENTRIES: usize = 1_000_000;

/// Interval between sweeps of expired ticket-spend reservations.
pub const TICKET_SPEND_EXPIRATION_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Upper bound on how long a single ticket-spend reservation is retained,
/// regardless of how far in the future the ticket's own `expires_at` claims
/// to be -- caps the cost of a maliciously distant deadline.
///
/// Independent of, and not a substitute for, the ticket's own deadline
/// validation elsewhere in the request pipeline.
pub const MAX_TICKET_SPEND_LIFETIME_SECS: u64 = 24 * 60 * 60;

// ============================================================================
// Email / DNSSEC Constants
// ============================================================================

/// Hard cap on how many distinct `DKIM-Signature` headers one
/// `orbis_email::LiveDnssecCache::prepare` call will attempt to resolve for
/// a single message. RFC 6376 doesn't bound how many a message can carry,
/// and a genuinely signed message in practice has only one or two (the
/// sender's own, occasionally a forwarding relay's); a message naming many
/// more than that is itself the signal to stop issuing live network lookups
/// for it, rather than a case worth spending them on.
pub const MAX_DKIM_SIGNATURES_PER_MESSAGE: usize = 8;

/// Hard cap on how long one `orbis_email::LiveDnssecCache::prepare` call may
/// spend resolving a message's own signer(s) in total, regardless of how
/// many there are — bounds how long a single request can hold up whatever
/// is awaiting this call even when [`MAX_DKIM_SIGNATURES_PER_MESSAGE`] is
/// never reached (a resolver that's merely slow, not absent, on each of a
/// handful of lookups still adds up).
pub const DKIM_DNSSEC_RESOLUTION_BUDGET: Duration = Duration::from_secs(10);

// ============================================================================
// StoreSecret Constants
// ============================================================================

/// Maximum protobuf-encoded byte length for a StoreSecret request.
///
/// This caps the whole request rather than each field individually, keeping the
/// relay bound simple while preventing oversized encrypted documents, proofs,
/// and metadata from reaching hashing, parsing, or bulletin posting work.
pub const MAX_STORE_SECRET_REQUEST_BYTES: usize = 256 * 1024;

// ============================================================================
// PRE Constants
// ============================================================================

/// Maximum protobuf-encoded byte length for a StartPre request.
///
/// StartPreRequest's optional `document` field carries the same shape of payload
/// (encrypted document, proof, policy fields) as StoreSecretRequest when the caller
/// supplies the document inline instead of posting it to the bulletin first, so this
/// matches `MAX_STORE_SECRET_REQUEST_BYTES`.
pub const MAX_PRE_REQUEST_BYTES: usize = MAX_STORE_SECRET_REQUEST_BYTES;

// ============================================================================
// Cryptographic Constants
// ============================================================================

/// Maximum number of coefficients allowed in a polynomial commitment
///
/// This sets an upper bound on the degree of polynomials used in DKG sessions.
/// A polynomial commitment consists of G1 points, one for each coefficient.
/// This limit prevents DoS attacks via extremely large commitments and ensures
/// reasonable memory usage. The value of 256 is a reasonable upper bound that
/// allows for very large threshold values while still being practical.
pub const MAX_COMMITMENT_COEFFICIENTS: usize = 256;

// ============================================================================
// DKG Session Management Constants
// ============================================================================

/// Maximum supported members in either side of a DKG committee.
///
/// This bounds ceremony state, pairwise networking, and the number of pages
/// required to repair a public phase. Reshare may have up to this many members
/// in each of its current and next committees.
pub const MAX_DKG_COMMITTEE_SIZE: usize = 50;

/// Maximum number of concurrent DKG sessions allowed per node
///
/// This limit prevents unbounded memory growth and resource exhaustion. Each
/// DKG session maintains state including polynomial commitments, shares, and
/// cryptographic material. The value of 100 allows for substantial concurrent
/// activity while maintaining reasonable resource usage.
pub const MAX_DKG_SESSIONS: usize = 100;

/// Maximum number of cached point-to-point QUIC connections across protocols.
///
/// Large rings can otherwise leave one connection per peer and protocol resident
/// indefinitely. The LRU pool reconnects transparently after eviction.
pub const MAX_CACHED_PEER_CONNECTIONS: usize = 256;

/// Maximum number of persisted rings this node will manage locally.
///
/// PSS scans the local `RingIndex` linearly on each scheduler tick, so this
/// bounds the steady-state work a node can accumulate through fresh DKG and
/// reshare receiver participation. Existing ring entries may still be updated.
pub const MAX_LOCAL_RINGS_PER_NODE: usize = 256;

/// Interval between session expiration checks
///
/// The session expiration worker runs periodically to clean up abandoned
/// sessions. This interval determines how often it checks for expired sessions.
/// Set to 1 minute for reasonable responsiveness without excessive overhead.
pub const SESSION_EXPIRATION_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Hard deadline for one DKG attempt. Missing-message repair continues until
/// this deadline, unless the attempt explicitly completes or aborts first.
///
/// Shortened under `cfg(test)` so stall-detection tests can reach this
/// deadline without a real 15-minute wait, while staying comfortably above
/// `DKG_PREPARATION_TIMEOUT` so the existing attempt/preparation deadline
/// ordering still holds. `DKG_FINALIZE_WAIT_TIMEOUT` below is a separate,
/// still-generous bound for tests polling a *successful* ceremony to finish —
/// it does not shrink under test, since that wait has nothing to do with the
/// stall path this constant governs.
#[cfg(not(test))]
pub const DKG_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
#[cfg(test)]
pub const DKG_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// Deadline for prepare/join/topology-probe coordination.
///
/// Deliberately NOT shortened under `cfg(test)`, unlike `DKG_ATTEMPT_TIMEOUT` above: reshare
/// tests that add a genuinely new committee member need real headroom for that node's Gossip
/// mesh to converge under actual (occasionally slow) network conditions, not just for a
/// deliberately-refused connection to fail fast. A prior attempt at a 20s test value broke
/// `test_reshare_one_old_dealer_offline_completes` — a live new-committee node missed the
/// topology-probe barrier by about a second under real network jitter. A barrier-failure test
/// that specifically wants to run fast should use its own bounded fault, not rely on this shared
/// production constant being shortened.
pub const DKG_PREPARATION_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// Interval between retransmissions of the exact preparation topology probe.
pub const DKG_TOPOLOGY_PROBE_INTERVAL: Duration = Duration::from_millis(500);

/// A Gossip topic is considered isolated only after it has remained without a
/// neighbor for this long. Individual neighbor changes are normal mesh churn.
pub const DKG_GOSSIP_ISOLATION_GRACE: Duration = Duration::from_secs(3);

/// Maximum retry backoff for preparation control messages and acknowledgements.
pub const DKG_PREPARATION_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(2);

/// A forwarded StartFresh request waits slightly longer than the leader's
/// preparation deadline so the leader's specific failure can reach the caller.
pub const DKG_FORWARDED_START_RESPONSE_GRACE: Duration = Duration::from_secs(30);

/// Lack of progress that triggers explicit public/private repair.
///
/// Shortened under `cfg(test)`, same rationale as `DKG_ATTEMPT_TIMEOUT` above: a live
/// fault-injection test that blocks a peer mid-ceremony needs repair to actually retry
/// against it within the test's real-time budget, not once per real 10 seconds.
#[cfg(not(test))]
pub const DKG_REPAIR_STALL_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(test)]
pub const DKG_REPAIR_STALL_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum backoff between repair attempts.
pub const DKG_MAX_REPAIR_BACKOFF: Duration = Duration::from_secs(30);

/// Maximum simultaneous private pair exchanges per node.
pub const DKG_PRIVATE_EXCHANGE_CONCURRENCY: usize = 4;

/// Maximum time a completed DKG session may remain in memory.
///
/// Normal Fresh/Refresh cleanup is immediate. Reshare cleanup may wait up to
/// `RESHARE_BULLETIN_CONFIRM_TIMEOUT` (360 seconds) for bulletin confirmation,
/// so ten minutes leaves margin for that task while bounding leaks if explicit
/// cleanup never runs. Also bounds how long a `reshare_signature_ready` marker
/// (which can carry an unpromoted staged bundle) is retained — must stay
/// comfortably above `RESHARE_BULLETIN_CONFIRM_TIMEOUT` so the generic TTL
/// sweep never races ahead of that task's own, more informative promote/
/// discard decision.
pub const DKG_COMPLETED_SESSION_TTL: Duration = Duration::from_secs(600);

/// Cadence of the Fresh-DKG soft-stall scan. Matches `DKG_REPAIR_STALL_INTERVAL`
/// so soft-stall detection is checked at least as often as repair itself runs.
///
/// Shortened under `cfg(test)` alongside `DKG_REPAIR_STALL_INTERVAL` and
/// `DKG_SOFT_STALL_NO_PROGRESS_THRESHOLD` so a live fault-injection soft-stall test
/// completes in real seconds rather than real minutes.
#[cfg(not(test))]
pub const DKG_SOFT_STALL_CHECK_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(test)]
pub const DKG_SOFT_STALL_CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// How long a peer must have been failing repair/private-exchange retries
/// before the leader treats a Fresh DKG crypto phase as genuinely stalled and
/// aborts early rather than waiting for `DKG_ATTEMPT_TIMEOUT`. Public-plane
/// repair backs off to `DKG_MAX_REPAIR_BACKOFF` (30s) after a failed attempt,
/// so this comfortably spans at least two failed repair cycles (10s initial +
/// 30s + margin) before concluding the peer, not transient Gossip loss, is
/// the problem.
///
/// Shortened under `cfg(test)`, same rationale as `DKG_ATTEMPT_TIMEOUT`/
/// `DKG_REPAIR_STALL_INTERVAL` above; still comfortably spans several shortened
/// repair cycles (`DKG_REPAIR_STALL_INTERVAL` under test) before firing, so the
/// "real stall vs. transient loss" distinction the production value protects
/// still holds at test scale.
#[cfg(not(test))]
pub const DKG_SOFT_STALL_NO_PROGRESS_THRESHOLD: Duration = Duration::from_secs(60);
#[cfg(test)]
pub const DKG_SOFT_STALL_NO_PROGRESS_THRESHOLD: Duration = Duration::from_secs(3);

/// Minimum consecutive failed repair/retry attempts against one peer before
/// it counts toward soft-stall, in addition to the elapsed-time gate above.
/// Prevents a single missed repair cycle (or a scan racing a phase's very
/// first attempt) from being treated as a stall.
pub const DKG_SOFT_STALL_MIN_REPAIR_ATTEMPTS: u32 = 2;

/// TTL for a queryable Fresh DKG failure record after the attempt is torn
/// down. Long enough for a client polling `GetDkgSessionStatus` on a normal
/// interval to reliably observe the failure once before it ages out; short
/// enough not to accumulate unboundedly across many retried ceremonies.
pub const DKG_FAILED_SESSION_RECORD_TTL: Duration = Duration::from_secs(10 * 60);

// ============================================================================
// Ring Finalization Constants
// ============================================================================

/// Maximum retries for both halves of `post_and_verify_fresh_ring_finalization`:
/// reposting a `FinalizeRing` transaction whose confirmation is missing on-chain,
/// and retrying a failed `ring_finalization_status` query. Shared between the two
/// because both represent the same underlying condition (Vera is not yet
/// reflecting this node's confirmation) and should give up after comparable effort.
pub const FINALIZATION_PERSISTENCE_RETRY_LIMIT: usize = 8;

/// Initial backoff before retrying a failed `FinalizeRing` post/status query.
/// Also the value `retry_delay` resets to once this node's own confirmation
/// reappears mid-loop, since that clears the condition the backoff was for.
pub const FINALIZATION_PERSISTENCE_RETRY_INITIAL: Duration = Duration::from_millis(250);

/// Upper bound for the exponential backoff between finalization retries.
pub const FINALIZATION_PERSISTENCE_RETRY_CAP: Duration = Duration::from_secs(2);

/// Poll interval used while this node's own confirmation is already visible
/// on-chain but the full confirmation set is still being observed. Distinct
/// from the retry backoff above: this is a steady cadence, not exponential,
/// since there's no failure to back off from.
pub const FINALIZATION_STATUS_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Hard deadline for the whole post-and-verify finalization loop. Bounds how
/// long a node will wait for every participant's `FinalizeRing` confirmation
/// to land on-chain before giving up on this ring.
pub const FINALIZATION_COMPLETION_TIMEOUT: Duration = Duration::from_secs(15 * 60);

// ============================================================================
// PRE (Proxy Re-Encryption) Constants
// ============================================================================

/// Maximum number of pending PRE responses
///
/// PRE responses are collected asynchronously from multiple nodes. This limit
/// prevents unbounded growth of response storage. The value of 1000 allows for
/// many concurrent PRE operations while maintaining reasonable memory usage.
pub const MAX_PRE_RESPONSES: usize = 1000;

// ============================================================================
// PET (Ownership-Tag Check) Constants
// ============================================================================

/// Maximum number of pending PET-check responses.
///
/// Mirrors `MAX_PRE_RESPONSES`: PET-check responses are collected
/// asynchronously from multiple nodes, and this limit prevents unbounded
/// growth of response storage. Shared by all three PET blind-equality-test
/// phases (commit/reveal/decrypt) — see `PET_COLLECTION_TIMEOUT`.
pub const MAX_PET_RESPONSES: usize = 1000;

/// Overall deadline for collecting responses in any one PET blind-equality-test
/// phase (commit, reveal, or decrypt), mirroring `SIGN_COLLECTION_TIMEOUT`. A
/// PET check runs at most once per PRE request, so a generous bound is fine.
pub const PET_COLLECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of pending PET blinding-secret states.
///
/// Mirrors `MAX_NONCE_STATES`: a responder holds its freshly generated `z_i`
/// and `commit_salt_i` between the commit and reveal phases. This limit
/// prevents unbounded memory growth from commit requests that never receive
/// a matching reveal.
pub const MAX_PET_BLIND_PENDING: usize = 1000;

/// Time-to-live for PET blinding-secret states before they are eligible for
/// cleanup.
///
/// Mirrors `SIGN_NONCE_TTL`'s reasoning: a genuine reveal should arrive within
/// one `PET_COLLECTION_TIMEOUT` of its commit. This covers that collection
/// deadline plus grace for the coordinator to build and send the reveal
/// request afterward.
pub const PET_BLIND_PENDING_TTL: Duration = Duration::from_secs(45);

/// Interval between PET blinding-secret-state expiration checks. Mirrors
/// `SIGN_EXPIRATION_CHECK_INTERVAL`.
pub const PET_BLIND_EXPIRATION_CHECK_INTERVAL: Duration = Duration::from_secs(30);

// ============================================================================
// Sign (Threshold BLS Signing) Constants
// ============================================================================

/// Maximum number of pending Sign responses
///
/// Sign responses are collected asynchronously from multiple nodes. This limit
/// prevents unbounded growth of response storage. The value of 1000 allows for
/// many concurrent signing operations while maintaining reasonable memory usage.
pub const MAX_SIGN_RESPONSES: usize = 1000;

/// Maximum number of pending FROST nonce states
///
/// Nonce states are held on responder nodes between FROST Round 1 (nonce generation)
/// and Round 2 (signing). This limit prevents unbounded memory growth.
pub const MAX_NONCE_STATES: usize = 1000;

/// Time-to-live for FROST nonce states before they are eligible for cleanup
///
/// Nonce states should be consumed within seconds (between Round 1 and Round 2).
/// If a nonce is not consumed within this duration, the signing process was likely
/// abandoned (e.g., initiator crashed after Round 1 or did not select this signer).
/// This covers the 30-second Round 1 collection deadline plus 15 seconds of grace.
pub const SIGN_NONCE_TTL: Duration = Duration::from_secs(45);

/// Time-to-live for sign response entries before they are eligible for cleanup
///
/// Sign response entries should complete within seconds. If an entry is not
/// cleaned up within this duration, the signing coordinator was likely abandoned.
/// Set to 2 minutes as defense-in-depth behind the normal outer-function cleanup.
pub const SIGN_RESPONSE_TTL: Duration = Duration::from_secs(120);

/// Interval between sign state expiration checks
///
/// The sign expiration worker runs periodically to clean up abandoned nonce states
/// and stale response entries. Set to 30 seconds since signing operations are
/// faster than DKG and stale entries should be detected promptly.
pub const SIGN_EXPIRATION_CHECK_INTERVAL: Duration = Duration::from_secs(30);

// ============================================================================
// Network Constants
// ============================================================================

/// Maximum idle time before a pooled QUIC connection is closed (milliseconds).
///
/// Without this, a dead connection (e.g. network partition, peer crash without
/// a clean CLOSE) keeps the pool slot occupied and causes `open_stream()` to
/// hang until Quinn exhausts its retransmission backoff. On timeout the
/// connection closes, `open_stream()` fails, and the pool reconnects.
/// QUIC idle timeout. DKG control and repair traffic can legitimately pause while
/// large commitments are computed, so keep the underlying connection longer than
/// an individual phase stall interval.
pub const NETWORK_IDLE_TIMEOUT_MS: u32 = 5 * 60 * 1_000;

/// QUIC keep-alive interval for active peer connections.
pub const NETWORK_KEEP_ALIVE_INTERVAL_MS: u64 = 10_000;

/// Maximum concurrently executing inbound-request P2P application work items.
///
/// Charged once per decoded request frame (a direct request message or an
/// authenticated Gossip frame) and released when the application finishes with
/// it. Direct request streams and Gossip frames share this node-wide budget.
/// Excess work is dropped before protocol deserialization.
pub const NETWORK_MAX_CONCURRENT_INGRESS_WORK: usize = 1024;

/// Maximum concurrently executing reply-frame P2P work items — replies read on
/// client-opened streams.
///
/// A separate budget from `NETWORK_MAX_CONCURRENT_INGRESS_WORK` so a request
/// handler that fans out sub-requests and awaits their replies cannot deadlock
/// by holding the only capacity those replies need.
pub const NETWORK_MAX_CONCURRENT_REPLY_INGRESS_WORK: usize = 1024;

/// Maximum inbound P2P frames accepted from one immediate peer per second.
///
/// Charged per decoded frame, so a single long-lived stream cannot pump
/// unlimited messages without spending this budget. Direct streams and Gossip
/// frames count against the same peer budget. DKG, PRE, and Sign traffic should
/// stay well below this in normal operation.
pub const NETWORK_MAX_INGRESS_EVENTS_PER_PEER_PER_SECOND: usize = 512;

/// Maximum accepted-but-not-yet-closed inbound P2P QUIC connections node-wide.
///
/// A connection counts for its whole lifetime, so this bounds remote identities
/// that keep connections open (refreshed by QUIC transport traffic) without ever
/// opening an application stream — a case the 5-minute idle timeout does not
/// catch. Committee-scale traffic uses a handful of connections per peer (one
/// per ALPN, pooled), so 2048 is generous headroom.
pub const NETWORK_MAX_CONCURRENT_CONNECTIONS: usize = 2048;

/// Maximum concurrent inbound P2P QUIC connections from one immediate peer (one
/// Iroh endpoint key), across every ALPN including Gossip.
pub const NETWORK_MAX_CONNECTIONS_PER_PEER: usize = 32;

/// Percent of every shared inbound budget — concurrent connections, concurrent
/// streams, request-frame work permits, request-frame body bytes — held back for
/// peers the authorized-peer oracle vouches for (current / pending committee
/// members).
///
/// Unauthorized identities — cheap self-issued endpoint keys not yet registered
/// as nodes — are capped at `budget - budget * percent / 100` in each pool.
/// Legitimate P2P traffic is committee-to-committee (clients use gRPC, not this
/// layer), so the "unauthorized" pool is really scratch space for unauthenticated
/// internet noise: 90% leaves it only ~205 connections / ~410 streams / ~19 MiB
/// request-body — enough for a peer mid-onboarding or a brief oracle-refresh lag,
/// nowhere near enough for a Sybil flood to touch the committee's capacity.
pub const NETWORK_AUTHORIZED_RESERVE_PERCENT: usize = 90;

/// How often the authorized-peer set is rebuilt from the local ring index and
/// the bulletin. A peer newly added by an in-flight reshare is briefly outside
/// the set (competes in the shared pool) until the next rebuild; that window is
/// self-correcting and the ceremony coordinator retries regardless.
pub const AUTHORIZED_PEER_REFRESH_INTERVAL: Duration = Duration::from_secs(90);

/// Maximum accepted-but-not-yet-closed inbound P2P direct streams node-wide.
///
/// A stream counts from `accept_bi()` until its handler task ends;
/// `NETWORK_STREAM_READ_TIMEOUT_MS` bounds how long a stalled or slow-loris
/// stream can hold a slot. Sized well above `NETWORK_MAX_CONCURRENT_INGRESS_WORK`
/// so healthy pipelining is never stream-capped — it exists to bound memory and
/// file descriptors under a flood.
pub const NETWORK_MAX_CONCURRENT_STREAMS: usize = 4096;

/// Maximum concurrent inbound P2P direct streams from one immediate peer (one
/// Iroh endpoint key).
///
/// Stops a single unauthenticated endpoint identity from occupying a large share
/// of the node-wide stream budget while committee authorization is still
/// pending. Legitimate DKG, PRE, and Sign peers open a handful of concurrent
/// streams at most.
pub const NETWORK_MAX_STREAMS_PER_PEER: usize = 32;

/// Node-wide byte budget for inbound-*request* P2P frame bodies received and not
/// yet processed.
///
/// Reserved after the length prefix is parsed but before the buffer is
/// allocated, so a flood of large frames cannot commit gigabytes of buffers
/// ahead of `NETWORK_MAX_CONCURRENT_INGRESS_WORK`. Must be at least the largest
/// route `max_message_size` (1 MiB). Together with
/// `NETWORK_MAX_INBOUND_REPLY_BODY_BYTES` this is the ~256 MiB total receive-
/// buffer ceiling, split so a stalled-request backlog cannot starve replies.
pub const NETWORK_MAX_INBOUND_REQUEST_BODY_BYTES: usize = 192 * 1024 * 1024;

/// Node-wide byte budget for reply P2P frame bodies (read on client-opened
/// streams). A separate pool from `NETWORK_MAX_INBOUND_REQUEST_BODY_BYTES` so an
/// MPC reply always has buffer even when inbound requests have filled theirs.
pub const NETWORK_MAX_INBOUND_REPLY_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Deadline for reading one complete length-prefixed frame from a P2P stream.
///
/// Bounds how long a partial length prefix or a slow/partial body can pin an
/// ingress work permit. Set above every application-level response timeout
/// (`PEER_RESPONSE_TIMEOUT` and friends) so it only ever fires on a genuinely
/// stalled stream, never pre-empting a slower legitimate exchange. Operator
/// default for `--network-stream-read-timeout-ms`.
pub const NETWORK_STREAM_READ_TIMEOUT_MS: u64 = 30_000;

/// Maximum size of a single encoded point-to-point protocol frame (`iroh`
/// `max_message_size`), enforced on both `send` and `recv`.
///
/// The PRE/Sign wire codec ([`crate::helpers::wire`], MessagePack) keeps
/// `Vec<u8>` fields 1:1, so a maximal request is the [`MAX_SIGN_MESSAGE_BYTES`]
/// signed message (1 MiB) plus the FROST commitment list, the auth context, and
/// a JWT — comfortably under this 2 MiB ceiling. Kept well below both receive-
/// byte pools above. (Before the MessagePack switch, JSON inflated a 1 MiB
/// message to 2-4 MiB and every such request failed at the peer boundary
/// despite being accepted by the gRPC API.)
pub const NETWORK_MAX_MESSAGE_SIZE: usize = 2 * 1024 * 1024;
/// Floor accepted for `--network-stream-read-timeout-ms`. The per-read deadline
/// must stay above every application-level response timeout
/// (`PEER_RESPONSE_TIMEOUT` and friends) or it pre-empts a slow-but-healthy
/// exchange instead of only catching a stalled stream; this is
/// `2 x PEER_RESPONSE_TIMEOUT`. A lower value is rejected at startup.
pub const MIN_NETWORK_STREAM_READ_TIMEOUT_MS: u64 = PEER_RESPONSE_TIMEOUT.as_secs() * 2 * 1_000;

/// Maximum in-flight gRPC requests per client connection.
pub const GRPC_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 128;

/// Maximum concurrent HTTP/2 streams per gRPC client connection.
pub const GRPC_MAX_CONCURRENT_STREAMS: u32 = 256;

// ============================================================================
// Password Configuration Constants
// ============================================================================

/// Default filename for the password file
///
/// The password file stores the encryption password used for encrypting
/// ring key shares in local storage. This file should have restricted
/// permissions (0600) and be located in a secure directory.
pub const PASSWORD_FILE_NAME: &str = ".orbis_password";

/// Environment variable name for the encryption password
///
/// The password file (see [`PASSWORD_FILE_NAME`]) takes precedence; this variable is only
/// consulted when no file is present.
///
/// # Security warning — process listing exposure
///
/// Environment variables are visible to any process running as the same user via
/// `/proc/<pid>/environ` (Linux) and to privileged users via `ps auxe` or
/// `strings /proc/<pid>/environ`. On some systems they are also logged by init
/// supervisors (systemd `EnvironmentFile` journals, Docker daemon logs, etc.).
///
/// **Prefer the password file** (`~/.orbis_password`, mode 0600) for production
/// deployments. Only use this variable in short-lived, ephemeral environments
/// (CI pipelines, one-shot containers) where the process listing exposure window
/// is acceptable and the host is trusted.
///
/// If you must use this variable, inject it via a secrets manager (e.g.
/// `secretsmanager`, Vault, Kubernetes `secretKeyRef`) rather than embedding it
/// in a shell script or Dockerfile ENV instruction.
pub const PASSWORD_ENV_VAR: &str = "ORBIS_PASSWORD";

/// Environment variable naming the path of the password file
pub const PASSWORD_FILE_ENV_VAR: &str = "ORBIS_PASSWORD_FILE";

// ============================================================================
// Secret Key (Peer Identity) Configuration Constants
// ============================================================================

/// Default filename for the secret key file
///
/// The secret key file stores the encrypted iroh secret key used for
/// deterministic peer identity. This file is encrypted using the same
/// password as ring key shares.
pub const SECRET_KEY_FILE_NAME: &str = ".orbis_secret_key";

/// Environment variable name for the secret key (hex-encoded)
///
/// If set, this variable provides the iroh peer-identity secret key as a 64-character
/// hex string. The value is persisted encrypted in local storage on first use so that
/// the variable does not need to be set on subsequent restarts.
///
/// # Security warning — process listing exposure
///
/// This variable carries **raw key material**. It is visible to any process running
/// as the same user via `/proc/<pid>/environ` (Linux) and to privileged users via
/// `ps auxe`. It may also appear in:
/// - systemd journal entries if `EnvironmentFile=` is used with journald capture
/// - Docker daemon logs and `docker inspect` output for containers started with `-e`
/// - Shell history if set inline (`ORBIS_SECRET_KEY=abc orbis-node ...`)
///
/// **Preferred alternatives in priority order:**
/// 1. Let the node generate and persist the key automatically (first-run default).
/// 2. Use the secret key file (`~/.orbis_secret_key`, mode 0600) — this is encrypted
///    at rest with the ring-share password and never appears in process listings.
/// 3. Inject via a secrets manager (Vault, AWS Secrets Manager, Kubernetes
///    `secretKeyRef`) that writes the value into the environment of the process
///    without exposing it on the command line or in logs.
///
/// After the key has been stored in local storage, unset this variable to reduce
/// the ongoing exposure window.
pub const SECRET_KEY_ENV_VAR: &str = "ORBIS_SECRET_KEY";

// ============================================================================
// Network Timeout Constants
// ============================================================================

/// Total connection, send and receive budget for one signing or PRE peer exchange.
/// Expiry reaches the collector as a timeout so offline reporting can run before
/// the background response drain ends.
pub const PEER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Overall timeout for collecting re-encryption shares from all peers.
///
/// Covers connect + send + recv for all nodes concurrently. Exceeding this
/// timeout returns InsufficientShares rather than hanging indefinitely when
/// fewer than threshold nodes are reachable.
pub const PRE_COLLECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Overall timeout for each signing round (nonce collection or sign collection).
///
/// Covers connect + send + recv for all nodes concurrently. Exceeding this
/// timeout returns InsufficientShares rather than hanging indefinitely when
/// fewer than threshold nodes are reachable.
pub const SIGN_COLLECTION_TIMEOUT: Duration = Duration::from_secs(30);

// ============================================================================
// PSS (Proactive Secret Sharing) Constants
// ============================================================================

/// Default interval between automatic PSS reshare ceremonies (1 hour).
/// Set reshare_interval_secs to 0 on node startup to disable.
pub const DEFAULT_RESHARE_INTERVAL_SECS: u64 = 60 * 60;

/// Grace window subtracted from pss_interval when checking if a refresh is due.
/// Accounts for tick jitter and late last_pss writes so refreshes fire close to
/// the intended interval rather than up to check_interval seconds late.
pub const PSS_GRACE_PERIOD_SECS: u64 = 10;

/// Minimum spacing between multi-ring protocol-version divergence checks run on
/// the PSS scheduler tick. Bounds the extra bulletin reads that check performs
/// regardless of how often the scheduler wakes up; it still only logs at
/// INFO/WARN when the observed set of `(ring, version)` pairs changes.
pub const PROTOCOL_DIVERGENCE_CHECK_INTERVAL_SECS: u64 = 15 * 60;

/// Maximum number of rings whose PSS check runs concurrently per scheduler
/// tick. A ring's check can become full ceremony coordination (up to
/// `DKG_PREPARATION_TIMEOUT` waiting on the committee's activation barrier),
/// so this bounds the fan-out for a node that happens to be a member of many
/// simultaneously-due rings, rather than either serializing behind them one
/// at a time or coordinating unboundedly many ceremonies at once.
pub const PSS_RING_CONCURRENCY_LIMIT: usize = 8;

/// Maximum number of attempts to collect threshold signatures at the end of a reshare.
pub const RESHARE_SIGNATURE_MAX_ATTEMPTS: usize = 6;

/// Delay between reshare threshold signature collection retries.
pub const RESHARE_SIGNATURE_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Maximum number of attempts for the post-refresh diagnostic threshold signature.
pub const REFRESH_HEALTH_CHECK_MAX_ATTEMPTS: usize = 6;

/// Delay between post-refresh diagnostic threshold signature retries.
pub const REFRESH_HEALTH_CHECK_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Attempts for a single `LocalStorage::delete` of a departed member's
/// secret key material (main or PET share) before giving up and logging.
/// Not a durable, crash-proof guarantee — the ring's index entry is already
/// gone by the time this runs, so there is no later retry across a restart
/// — just enough to ride out an ordinary transient storage error (e.g.
/// `redb` write-transaction lock contention) instead of permanently
/// orphaning sensitive material on the very first failed attempt.
pub const DEPARTED_KEY_DELETE_RETRY_ATTEMPTS: u32 = 3;

/// Delay between retries of a failed departed-key-material delete.
pub const DEPARTED_KEY_DELETE_RETRY_DELAY: Duration = Duration::from_millis(50);

/// How often a non-node-1 reshare member polls the bulletin waiting for the
/// node-1 bulletin update to land before releasing its PSS claim.
pub const RESHARE_BULLETIN_CONFIRM_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Maximum time to wait for bulletin confirmation before discarding this
/// node's staged reshare bundle (see `reshare/cleanup.rs`) and releasing the
/// PSS claim unconditionally.
///
/// A comfortable multiple — not just a slim margin — of node 1's worst-case
/// time-to-post: RESHARE_PET_COMPLETION_WAIT_TIMEOUT (150 s — for a
/// `requires_pet` ring, node 1 defers signing until `ResharePet` also
/// completes; see `bulletin_update.rs`) plus RESHARE_SIGNATURE_MAX_ATTEMPTS ×
/// SIGN_COLLECTION_TIMEOUT (6 × 30 s = 180 s, the finalize-signing retry
/// budget itself) = 330 s worst case. Unlike before this timeout gated only
/// cleanup-task bookkeeping, it now decides whether to promote a continuing
/// node's locally-computed share to disk at all, so a legitimately
/// slow-but-succeeding reshare must not lose that race. Must stay
/// comfortably under `DKG_COMPLETED_SESSION_TTL`, which the completed
/// session (and its `reshare_signature_ready` marker) is otherwise aged out
/// by independently.
pub const RESHARE_BULLETIN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(480);

/// Maximum time new-committee node 1 waits, after triggering `ResharePet`,
/// for it to complete locally before giving up on signing the deferred
/// main-ring bulletin update this tick (see `bulletin_update.rs`'s
/// `requires_pet` gate). Comfortably above `DKG_PREPARATION_TIMEOUT` (120 s
/// — the committee-activation barrier `ResharePet` itself is bounded by)
/// without being wastefully long; giving up here is not a failure in
/// itself, just a missed window — the next PSS tick retries the whole
/// reshare (main key and PET both) from scratch.
pub const RESHARE_PET_COMPLETION_WAIT_TIMEOUT: Duration = Duration::from_secs(150);

/// How often node 1 polls for `ResharePet`'s staged bundle while waiting
/// under `RESHARE_PET_COMPLETION_WAIT_TIMEOUT`.
pub const RESHARE_PET_COMPLETION_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// How long a retired ring polynomial stays available for invalid-crypto report
/// verification (`ring_state::RingPolyHistory`) after a PSS ceremony replaces it.
/// Must cover `reporting::v0::types::REPORT_TTL_SECS` (120s) — kept as an
/// independent constant with margin, rather than importing across the module
/// boundary, since this file is lower-level than `reporting/`; if
/// `REPORT_TTL_SECS` ever grows, this must grow with it.
pub const RING_POLY_HISTORY_RETENTION_SECS: u64 = 180;

// ============================================================================
// Nonce Serialization Constants (FROST)
// ============================================================================

/// Maximum number of commitments in a single deserialized batch.
/// Matches MAX_COMMITMENT_COEFFICIENTS since the number of signers
/// can never exceed the polynomial degree bound.
pub const MAX_COMMITMENTS: usize = MAX_COMMITMENT_COEFFICIENTS;

/// Maximum byte size for a single serialized nonce commitment.
/// Two compressed group elements should never exceed this.
pub const MAX_COMMITMENT_SIZE: usize = 1024;

/// Minimum bytes per commitment item: 4 (node_id) + 4 (length) + 1 (min payload).
pub const MIN_ITEM_SIZE: usize = 9;

/// Maximum byte length for the message field in a sign request.
/// Prevents oversized messages from bloating JWTs and network messages sent to all ring members.
pub const MAX_SIGN_MESSAGE_BYTES: usize = 1024 * 1024; // 1 MiB

/// Maximum protobuf-encoded byte length for a Sign gRPC request.
///
/// Preserves the 1 MiB signed-message contract while leaving room for the
/// derivation id, optional fields, and request framing overhead.
pub const MAX_SIGN_REQUEST_BYTES: usize = MAX_SIGN_MESSAGE_BYTES + MAX_JWT_BYTES;

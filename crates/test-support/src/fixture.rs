//! Backend-neutral E2E scenario vocabulary: a declarative [`ScenarioFixture`]
//! describing the state a test wants ("3 running nodes, one ring, one
//! document..."), resolved by a concrete [`TestEnvironment`] implementation
//! into real backend state (a running Cosmos or native-Vera cluster) without
//! the test ever naming a Docker service, a chain RPC call, or a backend
//! enum.
//!
//! This module is purely additive: it defines the shared types and traits,
//! not a selection mechanism or a concrete implementation for either
//! backend. See the harness-unification plan for the PRs that build on top
//! of it.
//!
//! Field shapes here are drawn directly from the `with_module_genesis`
//! patches already used across `bin/orbis-node/src/tests/*` (ring config,
//! `reporting_genesis_json`, `upgrade_info`, `node_infos`, `node_demerits`)
//! — this type family exists to stop describing that same state as raw JSON
//! once per test, not to invent new scenario shapes.

use crate::admin::{DocumentId, PolicyId, RingId, RingSpec, RingStateFacts, RingView};
use crate::network::NodeInfo;
use std::collections::HashMap;
use std::time::Duration;

/// A name a test gives something inside one [`ScenarioFixture`] — never a
/// Docker service name or on-chain id itself. Resolved to a real backend id
/// only after [`TestEnvironment::provision`] returns; see
/// [`ProvisionedFixture`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FixtureId(pub String);

impl FixtureId {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// A real Orbis node process is launched for this entry.
    Running,
    /// Registered as a node identity with no running process — e.g. an
    /// unreachable reshare target, or a pre-authorized node that never
    /// starts. Each implementation resolves this into whatever "node exists
    /// on-chain but nothing is listening" looks like for that backend.
    Offline,
    /// Registered but not an active ring member — eligible for backup
    /// promotion.
    Backup,
}

#[derive(Clone, Debug)]
pub struct NodeFixture {
    pub id: FixtureId,
    pub role: NodeRole,
}

/// A reference to one [`ScenarioFixture::nodes`] entry, used from
/// [`RingFixture::members`], [`ReportingFixture::backup_node_keys`], and
/// [`NodeDemeritFixture::node`]. `Running(n)` is the nth `Running`-role node
/// (0-indexed, in declaration order); `Offline`/`Backup` match a
/// [`NodeFixture::id`] by name. Never a real node key or Docker service name
/// — each implementation resolves this against its own running/registered
/// nodes.
#[derive(Clone, Debug)]
pub enum NodeRef {
    Running(usize),
    Offline(FixtureId),
    Backup(FixtureId),
}

#[derive(Clone, Debug)]
pub struct ReportingFixture {
    pub node_offline_demerits: u64,
    pub invalid_crypto_response_demerits: u64,
    pub unauthorized_request_demerits: u64,
    pub reset_interval: Duration,
    pub backup_node_keys: Vec<NodeRef>,
    pub kick_threshold: u64,
}

impl Default for ReportingFixture {
    /// Mirrors `reporting_genesis_json(1, &[], 3)`'s existing baseline
    /// (`bin/orbis-node/src/tests/constants.rs`).
    fn default() -> Self {
        Self {
            node_offline_demerits: 1,
            invalid_crypto_response_demerits: 1,
            unauthorized_request_demerits: 1,
            reset_interval: Duration::from_secs(86_400),
            backup_node_keys: Vec::new(),
            kick_threshold: 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct UpgradeFixture {
    pub current_version: u32,
    pub next_version: u32,
    /// Offset from provisioning time, not an absolute timestamp — stays
    /// backend/time-neutral; each materializer adds it to "now" itself.
    pub activation_offset: Duration,
}

#[derive(Clone, Debug)]
pub struct RingFixture {
    pub id: FixtureId,
    pub members: Vec<NodeRef>,
    pub threshold: u32,
    pub pss_interval: Duration,
    pub requires_pet: bool,
    pub policy: FixtureId,
    pub reporting: ReportingFixture,
    pub upgrade: Option<UpgradeFixture>,
}

#[derive(Clone, Debug)]
pub struct PolicyFixture {
    pub id: FixtureId,
    /// Raw ACP policy source — already backend-neutral (both chains
    /// evaluate the same policy language), so no further abstraction here.
    pub definition: String,
}

#[derive(Clone, Debug)]
pub struct RelationshipFixture {
    pub policy: FixtureId,
    pub resource: String,
    pub object: FixtureId,
    pub relation: String,
    /// A did:key string, computed by the test the same way it is today
    /// (`did_key::generate`/`vera_crypto::secp256k1::did_from_secp256k1_pubkey`)
    /// — identity DIDs are already backend-neutral, no fixture type needed.
    pub subject_did: String,
}

#[derive(Clone, Debug)]
pub struct DocumentFixture {
    pub id: FixtureId,
    pub ring: FixtureId,
    pub policy: FixtureId,
    pub resource: String,
    pub permission: String,
    /// Plaintext. Each materializer encrypts against whatever key the named
    /// ring will have (for a genesis-seeded fixture, a predetermined
    /// deterministic key; for a live-provisioned one, the ring's real key).
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct KeyDerivationFixture {
    pub id: FixtureId,
    pub ring: FixtureId,
    pub policy: FixtureId,
    pub derivation: String,
    pub resource: String,
    pub permission: String,
}

#[derive(Clone, Debug)]
pub struct NodeDemeritFixture {
    pub ring: FixtureId,
    pub node: NodeRef,
    pub points: u64,
    pub window_started_offset: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct ScenarioFixture {
    /// The scenario calls the deliberately non-production diagnostic gRPC
    /// surface. Backends that provide such a surface may select a diagnostic
    /// runtime; ordinary scenarios must leave this false so they qualify the
    /// production node image and feature set.
    pub requires_unsafe_testing: bool,
    pub nodes: Vec<NodeFixture>,
    pub rings: Vec<RingFixture>,
    pub policies: Vec<PolicyFixture>,
    pub relationships: Vec<RelationshipFixture>,
    pub documents: Vec<DocumentFixture>,
    pub key_derivations: Vec<KeyDerivationFixture>,
    pub node_demerits: Vec<NodeDemeritFixture>,
    /// Stand up a Defra container alongside the rest of the environment, for
    /// a ring created with `RingSpec::pre_share_endpoints` set. Read by both
    /// concrete environments (`CosmosTestEnvironment`/`VeraTestEnvironment`),
    /// each exposing its own `defra_url`/`defra_container_url` escape
    /// hatches (not part of any shared trait — see each one's own doc
    /// comment).
    pub defra: bool,
}

/// A provisioned ring's resolved backend id plus its resolved member node
/// keys (in the order [`RingFixture::members`] declared them).
pub struct RingHandle {
    pub id: RingId,
    pub members: Vec<String>,
}

pub struct PolicyHandle {
    pub id: PolicyId,
}

pub struct DocumentHandle {
    pub id: DocumentId,
}

/// Resolved handles after [`TestEnvironment::provision`] returns. Look up by
/// the [`FixtureId`] a test declared in its [`ScenarioFixture`]; get back the
/// real backend id/endpoint.
pub struct ProvisionedFixture {
    pub nodes: Vec<NodeInfo>,
    pub rings: HashMap<FixtureId, RingHandle>,
    pub policies: HashMap<FixtureId, PolicyHandle>,
    pub documents: HashMap<FixtureId, DocumentHandle>,
}

/// A fully provisioned, backend-selected test environment. Exactly one
/// concrete implementation is compiled in per build (selected the same way
/// production `Authz`/`Bulletin` backends are), so tests never construct or
/// match on a backend enum themselves.
#[async_trait::async_trait]
pub trait TestEnvironment: Sized {
    async fn provision(fixture: ScenarioFixture) -> Self;
    fn fixture(&self) -> &ProvisionedFixture;

    /// The chain/deployment identifier scenario code needs to authenticate
    /// backend-specific requests (e.g. a JWT's issuer-chain claim) — Cosmos's
    /// chain id string, native's deployment label. Genuinely backend-specific
    /// and cheap, so a plain sync getter rather than another driver trait.
    fn chain_id(&self) -> String;

    /// Whether `BulletinTestDriver::store_document`/`read_document` are real
    /// on this backend — Cosmos: yes (`bulletin::vera`'s generic post
    /// primitive); native: no equivalent direct-write path exists. Default
    /// `false` so native needs no override. A scenario must check this
    /// before calling `store_document` rather than relying on it panicking
    /// — "never fake success, report unsupported explicitly" without a
    /// generic `Capability<T>` wrapper type, now that there's exactly one
    /// concrete environment per build to ask directly.
    fn supports_direct_document_write(&self) -> bool {
        false
    }

    /// Whether a stopped node's store is required to keep the production
    /// Argon2id cost. The integration image that lowers that cost for
    /// startup time returns `false`, and the production-header scenario
    /// stays ignored there.
    fn checks_production_kdf_header() -> bool {
        false
    }
}

/// Argon2id parameters persisted in a node's local store.
///
/// These are not secret. They are stored in the clear so a later open
/// re-derives the key with the same cost that created the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistedKdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    /// `argon2::Version` in numeric form (`0x13` == 19).
    pub version: u32,
}

/// Node lifecycle control, backend-neutral. Replaces direct
/// `.cosmos()`/`.native()` escape hatches and Docker-service-name knowledge.
#[async_trait::async_trait]
pub trait NetworkTestDriver {
    fn nodes(&self) -> &[NodeInfo];
    async fn stop_node(&self, index: usize);
    async fn start_node(&self, index: usize) -> String;
    async fn restart_nodes(&self) -> Vec<String>;

    /// Read the KDF header from a stopped node's store. `None` means this
    /// backend's store is not available on the host. Call only after
    /// [`Self::stop_node`], while the process has released the database.
    fn persisted_kdf_params(&self, _index: usize) -> Option<PersistedKdfParams> {
        None
    }

    /// The "peer_id@host:port" string a report should target for
    /// `nodes()[node_index]`. Cosmos's own dialable address uses an
    /// iroh-internal port not reachable by container name from another
    /// container, so it must be rewritten to the Compose service's own
    /// name/port; native's `p2p_address` is already directly usable as-is.
    fn reporting_peer_address(&self, node_index: usize) -> String;

    /// Endpoint a ticket-redemption Sign/PRE call should connect to --
    /// `nodes()[0]`'s own gRPC endpoint by default (every scenario's
    /// behavior before Trust-routing existed), or a Trust gateway
    /// forwarding to one, when an environment stood one up. A gateway
    /// forwards the plain gRPC call unmodified; nothing about the ticket
    /// evidence itself changes, only where the connection goes.
    fn ticket_redemption_endpoint(&self) -> String {
        self.nodes()[0].grpc_endpoint.clone()
    }

    /// Extra bearer token a ticket-redemption call must attach (as a plain
    /// gRPC `authorization: Bearer <token>` header, e.g. via
    /// `OrbisClient::submit_sign_with_ticket_and_jwt`) to authenticate to
    /// [`Self::ticket_redemption_endpoint`] itself -- not part of the
    /// ticket evidence, which needs no such thing on either path. `None`
    /// by default (a direct node connection needs no extra auth).
    fn ticket_redemption_bearer(&self) -> Option<String> {
        None
    }
}

/// Defra-backed PRE scenario access — see `defra_pre_scenario.rs`'s own
/// module doc comment for why this exists outside the usual
/// `ScenarioFixture`-driven path: `ScenarioFixture::defra` only controls
/// whether a Defra container comes up at all, not how a test reaches it
/// afterward.
pub trait DefraTestDriver {
    /// Host-reachable Defra URL, when `ScenarioFixture::defra` was set.
    /// `None` otherwise.
    fn defra_url(&self) -> Option<&str>;

    /// The Compose-bridge-network address a ring's `pre_share_endpoints`
    /// must use so both sibling node containers and this process can
    /// reach it. `None` unless `ScenarioFixture::defra` was set.
    fn defra_container_url(&self) -> Option<String>;

    /// This environment's own Docker network, for joining a one-off
    /// sidecar container to it directly
    /// (`test_support::run_sidecar_container`).
    fn sidecar_network_name(&self) -> String;
}

/// ACP policy/relationship administration — the independently-selectable
/// authz half of [`crate::BackendAdmin`]'s surface (production permits
/// choosing an authz backend independently of a bulletin backend; so does
/// this).
#[async_trait::async_trait]
pub trait AuthorizationTestDriver {
    async fn create_policy(&self, definition: &str) -> PolicyId;

    /// Register an ACP object under `policy` so a later `grant` can target
    /// it. Both backends always did this as a required first step before
    /// granting a relationship on a new object — split out as its own
    /// method rather than folded into `grant`, since some callers (e.g. a
    /// ring's own governance object) register without ever granting.
    async fn register_object(&self, policy: &PolicyId, resource: &str, object_id: &str);

    /// The DID a `with_delegation`-gated native chain operation (e.g.
    /// `set_zk_ticket_auth`) attributes to its caller, regardless of which
    /// key actually signs the underlying transaction. Native splits "who
    /// submits the tx" (a BLS worker key) from "who the delegation names
    /// as actor" (an ECDSA-keyed controller) — so an object `register_object`
    /// registers (owned by the worker) isn't automatically manageable by
    /// that same controller-issued delegation; a caller that needs it to be
    /// must separately `grant` this DID an appropriate relation. Cosmos has
    /// no such split (one account signs everything), so its own DID here is
    /// already `register_object`'s owner and this never needs a grant.
    fn delegation_actor(&self) -> String;

    async fn grant(
        &self,
        policy: &PolicyId,
        resource: &str,
        object_id: &str,
        relation: &str,
        subject_did: &str,
    );

    async fn revoke(
        &self,
        policy: &PolicyId,
        resource: &str,
        object_id: &str,
        relation: &str,
        subject_did: &str,
    );
}

/// Ring/document administration — the independently-selectable bulletin
/// half of [`crate::BackendAdmin`]'s surface.
#[async_trait::async_trait]
pub trait BulletinTestDriver {
    async fn register_ring(&self, spec: RingSpec) -> RingId;

    async fn read_ring(&self, ring: &RingId) -> Option<RingView>;

    /// The ring's current state, pre-hashed into `state_sha256` — see
    /// [`RingStateFacts`]'s own doc comment for why the hash crosses this
    /// trait boundary instead of a raw `RingPayload`. For building evidence
    /// (e.g. a forged DKG-commitment statement) that must match a real
    /// responder's own independently-computed `ring_state_sha256`.
    async fn read_ring_state_facts(&self, ring: &RingId) -> RingStateFacts;

    /// Returns the full view (not just [`RingKeys`]) once `ring_pk` is set —
    /// callers that only need the main key still get it via `.ring_pk`, but
    /// `requires_pet`/`pet_pk`/`confirmations` no longer need a second read.
    async fn wait_for_finalized(&self, ring: &RingId, timeout: Duration) -> RingView;

    async fn store_document(
        &self,
        ring: &RingId,
        payload: &[u8],
        reader_dids: &[String],
    ) -> DocumentId;

    async fn read_document(&self, id: &DocumentId) -> Vec<u8>;

    /// Register an ACP-governed PRE document and return its id. Unlike
    /// `store_document` (arbitrary raw bytes, policy attached separately
    /// via `register_object`), native's own document model bakes
    /// `policy`/`resource`/`permission` directly into the object's
    /// content-addressed id — mirrors `register_key_derivation`'s shape
    /// for exactly that reason. `document`/`proof` are the same
    /// JSON-serialized `Secret`/`EncryptionProof` strings `cli_tool`'s own
    /// `prepare_secret` produces.
    async fn register_document(
        &self,
        ring: &RingId,
        document: &str,
        proof: &str,
        policy: &PolicyId,
        resource: &str,
        permission: &str,
    ) -> String;

    /// Compute the id a document would get from `register_document` with
    /// these exact fields, without actually registering it. Pure/sync on
    /// both backends — Cosmos's content-addressed id and native's
    /// `ThresholdObject::id()` are both deterministic functions of these
    /// fields alone, no chain round-trip needed. Used for the "inline
    /// document, never stored" sub-case, where a report must still carry
    /// the id the document *would* have.
    fn predict_document_id(
        &self,
        ring: &RingId,
        document: &str,
        proof: &str,
        policy: &PolicyId,
        resource: &str,
        permission: &str,
    ) -> String;

    /// Register a key-derivation object and return its id. Deriving the
    /// *public key* for it is pure curve math, identical on both backends —
    /// that stays in scenario code (which already depends on `crypto`),
    /// not here.
    async fn register_key_derivation(
        &self,
        ring: &RingId,
        derivation: &str,
        policy: &PolicyId,
        resource: &str,
        permission: &str,
    ) -> String;

    /// Installs or updates the `zk_ticket_auth` side-record for an existing
    /// object (see `docs/zk-ticket-authorization.md`). Authorized as either
    /// `object_id`'s registered ACP owner -- same identity
    /// `register_key_derivation`/`register_document`/`register_object`
    /// already write under -- or any actor the object's own policy_id
    /// grants the `update_zk_ticket_auth` permission on, via ACP's own
    /// relation graph; `object_id` must already be a registered ACP object
    /// either way (see `register_object`), not a bare chain record. Plain
    /// scalars rather than a typed payload struct (matching
    /// `register_key_derivation`'s own shape) so this trait signature never
    /// has to name either backend's own `ZkTicketAuthPayload` type, which
    /// differ in crate and in one field's integer width. Returns the new
    /// revision. `expected_revision` is a compare-and-swap precondition: 0
    /// to install for the first time. `require_ticket_and_acp` installs the opt-in
    /// mode where a redemption against `object_id` must also carry and
    /// independently verify a second, ACP-resolvable identity alongside
    /// the ticket — see `orbis_zk_ticket_core::ZkTicketAuth::require_ticket_and_acp`.
    #[allow(clippy::too_many_arguments)]
    async fn set_zk_ticket_auth(
        &self,
        object_id: &str,
        owner_secret_commitment_hex: &str,
        suite_id: &str,
        circuit_version: u32,
        verifying_key_hex: &str,
        expected_revision: u64,
        require_ticket_and_acp: bool,
    ) -> u64;

    /// Like [`set_zk_ticket_auth`](Self::set_zk_ticket_auth), but for a
    /// call expected to be rejected by its authority check (e.g. because
    /// `object_id` was never registered as an ACP object, or the caller is
    /// neither its owner nor a policy-delegated `update_zk_ticket_auth`
    /// grantee) -- returns the rejection reason instead of panicking on
    /// it, and still panics if the call unexpectedly succeeds. Exists so
    /// e2e scenarios can assert the negative case this trait's own
    /// ownership/delegation model depends on, not just exercise the happy
    /// path.
    #[allow(clippy::too_many_arguments)]
    async fn set_zk_ticket_auth_expect_rejected(
        &self,
        object_id: &str,
        owner_secret_commitment_hex: &str,
        suite_id: &str,
        circuit_version: u32,
        verifying_key_hex: &str,
        expected_revision: u64,
        require_ticket_and_acp: bool,
    ) -> String;

    /// Announce a committee/threshold change for `ring` and return once the
    /// chain has accepted the *request* — not once the reshare completes;
    /// waiting for completion is a scenario-level concern (same as DKG
    /// finalization), using `read_ring`/`wait_for_finalized`.
    async fn update_membership(&self, ring: &RingId, new_members: Vec<String>, new_threshold: u32);

    /// Make running node `node_index` eligible to join `ring` through
    /// [`Self::update_membership`]. Native authorizes every running fixture
    /// node while provisioning. Cosmos only authorizes the initial
    /// committee, so that adapter records the candidate's reachable address
    /// and whitelists it. The default is that preparation already happened.
    async fn authorize_reshare_candidate(&self, _ring: &RingId, _node_index: usize) {}

    /// Force a PSS/share-refresh ceremony to become due right now for
    /// `ring`, bypassing however long a real wait against its configured
    /// `pss_interval` would take — a test-only diagnostic hook, not a
    /// production operation. Default no-op: a backend whose ring already
    /// uses a short enough interval (Cosmos's genesis-seeded rings always
    /// do) never needs to override this.
    async fn force_refresh_due(&self, _ring: &RingId, _ring_pk: &str, _members: &[String]) {}

    /// Make a share refresh due the next time `members` start.
    ///
    /// Call this only while those processes are stopped, so a live scheduler
    /// cannot finish the refresh before the restart under test. A backend
    /// whose configured interval is already inside the scheduler's grace
    /// window needs nothing here. Native cannot persist an interval that
    /// short, so that adapter backdates the stopped bundles instead.
    async fn arm_refresh_for_next_start(
        &self,
        _ring: &RingId,
        _ring_pk: &str,
        _members: &[String],
    ) {
    }

    /// Cancel an announced-but-stuck reshare, reverting `ring` to its
    /// pre-reshare committee/threshold. Real on both backends (native's
    /// `RingUpdate::CancelReshare`, Cosmos's `CancelRingReshareByAcp`).
    async fn cancel_reshare(&self, ring: &RingId);

    /// Schedule a protocol-version upgrade on an already-finalized
    /// (DKG'd) ring. Real on both backends with identical constraints —
    /// Cosmos's `ScheduleRingUpgradeByAcp` and native's `RingUpdate::
    /// ScheduleUpgrade` both require the ring to already be active and
    /// both enforce the same 600-second minimum lead between "now" and
    /// `activation_time`, so there's no backend-specific timing model to
    /// hide here.
    async fn schedule_ring_upgrade(&self, ring: &RingId, next_version: u64, activation_time: u64);

    /// Current demerit points recorded against `node_key` on `ring`, or 0
    /// if none. Real on both backends. Deliberately ignores reset-interval
    /// decay (Cosmos's chain applies it server-side already; native's
    /// `NodeDemerits::effective_points` would need the ring's own
    /// `reset_interval` threaded through for no practical benefit — every
    /// fixture built so far uses a `reset_interval` far longer than any
    /// test run, so points never actually decay mid-test).
    async fn read_node_demerits(&self, ring: &RingId, node_key: &str) -> u64;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a real scenario run — just proves the DKG/PRE shape (3 running
    /// nodes, one ring with a policy/relationship, one document, one key
    /// derivation) composes as a plain struct literal before anything
    /// actually provisions it.
    #[test]
    fn standard_dkg_pre_shape_composes() {
        let ring = FixtureId::new("ring");
        let policy = FixtureId::new("policy");
        let document = FixtureId::new("document");
        let derivation = FixtureId::new("derivation");

        let fixture = ScenarioFixture {
            requires_unsafe_testing: false,
            nodes: (0..3)
                .map(|_| NodeFixture {
                    id: FixtureId::new("node"),
                    role: NodeRole::Running,
                })
                .collect(),
            rings: vec![RingFixture {
                id: ring.clone(),
                members: vec![
                    NodeRef::Running(0),
                    NodeRef::Running(1),
                    NodeRef::Running(2),
                ],
                threshold: 2,
                pss_interval: Duration::from_secs(86_400),
                requires_pet: false,
                policy: policy.clone(),
                reporting: ReportingFixture::default(),
                upgrade: None,
            }],
            policies: vec![PolicyFixture {
                id: policy.clone(),
                definition: "name: standard dkg/pre policy".to_string(),
            }],
            relationships: vec![RelationshipFixture {
                policy: policy.clone(),
                resource: "document".to_string(),
                object: document.clone(),
                relation: "reader".to_string(),
                subject_did: "did:key:z6Mk...reader".to_string(),
            }],
            documents: vec![DocumentFixture {
                id: document,
                ring: ring.clone(),
                policy: policy.clone(),
                resource: "document".to_string(),
                permission: "read".to_string(),
                payload: b"shared backend StoreSecret and PRE".to_vec(),
            }],
            key_derivations: vec![KeyDerivationFixture {
                id: derivation,
                ring,
                policy,
                derivation: "native-signing".to_string(),
                resource: "key".to_string(),
                permission: "sign".to_string(),
            }],
            node_demerits: Vec::new(),
            defra: false,
        };

        assert_eq!(fixture.nodes.len(), 3);
        assert_eq!(fixture.rings[0].members.len(), 3);
        assert!(fixture.node_demerits.is_empty());
    }
}

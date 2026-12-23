//! Native (Vera) chain admin operations this tool needs: create a policy,
//! register+authorize a ring, trigger DKG, grant/revoke ACP relationships,
//! and (`operator_policy`/`grant_relay_scope`) grant a relay on-chain
//! authority for a scope -- `up --with-trust` uses the latter to let a
//! human, authenticated through `trust-api-client`'s real Google sign-in,
//! route a relay-asserted native command through Trust's fixture relay.
//!
//! Ported from (not imported from — that code is `#[cfg(test)]`-private to
//! `orbis-node`) `bin/orbis-node/src/tests/e2e/vera_environment.rs`'s native
//! `BackendAdmin` implementation, trimmed to what an interactive dev tool
//! needs: no light-client header-sync rigor (`confirmed` here just waits for
//! a transaction receipt, the same primitive
//! `bin/orbis-node/src/tests/e2e/vera_confirmation.rs` uses), no
//! fixture/scenario machinery, one ring shape, one caller.
//!
//! The admin keys below are fixed, not derived from any genesis secret —
//! `vera_environment.rs` already proves this exact derivation works against
//! a devnet created the same way (`VeraNetworkAdapter::start`), so any
//! caller can reproduce it.

use alloy_primitives::B256;
use anyhow::{anyhow, Context, Result};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vera_client::{
    administration::{
        approve_administration, AdministrativeCommand, AdministrativeRequest, OperatorPolicy,
        SignedAdministrativeRequest,
    },
    create_scoped_bearer_token,
    nodes::{encode_node_request, sign_node_request, NodeCommand, NodeRequest, NodeTarget},
    rings::{
        encode_ring_command, ring_deployment_label, ReportingConfig, RingCommand, RingConfig,
        RingState,
    },
    threshold_objects::{
        encode_threshold_object, EncryptedDocument, KeyDerivation, ThresholdObject,
    },
    BlsSigner, DelegationScope, VeraClient,
};
use vera_domain::ConsensusPublicKey;
use vera_harness::cluster::KeySet;
use vera_modules::vera::relay::RelayGrant;

/// Matches `VeraNetworkAdapter::start`'s deployment id — fixed so the admin
/// keys below (seeded from it) are reproducible.
pub const DEPLOYMENT: u64 = 9000;

/// Fixed secp256k1 operator key, distinct from `controller` (the ACP actor)
/// — this one signs genesis-level `AdministrativeRequest`s
/// (`AdministrativeCommand::SetRelay` included), not ACP or ring commands.
/// Reproducible the same way `controller`/`worker` are: not derived from
/// any genesis secret, just a fixed byte this tool and
/// `operator_policy` below agree on.
const OPERATOR_PRIVATE_KEY_BYTE: u8 = 36;

/// A single-key, threshold-1 operator policy for this fixed key — pass to
/// `GenesisBuilder::operators` *before* starting the cluster so
/// `apply_administrative_request` has any authority configured at all
/// (`administration()` otherwise returns `None` and every `Administrative-
/// Command`, including `SetRelay`, is rejected with "operator authority is
/// not configured"). Needs no network access: the key is fixed, not
/// chain-derived.
pub fn operator_policy() -> Result<OperatorPolicy> {
    let operator = k256::ecdsa::SigningKey::from_slice(&[OPERATOR_PRIVATE_KEY_BYTE; 32])
        .map_err(|e| anyhow!("derive operator key: {e}"))?;
    let key_hex = hex::encode(operator.verifying_key().to_sec1_bytes());
    Ok(OperatorPolicy {
        threshold: 1,
        keys: vec![key_hex],
    })
}

pub struct AdminKeys {
    pub controller: k256::ecdsa::SigningKey,
    pub actor: String,
    pub worker: BlsSigner,
    pub trusted: ConsensusPublicKey,
    /// This deployment's genesis block hash, needed to sign a `NodeRequest`
    /// — fetched once, right after the cluster comes up.
    pub root: B256,
}

/// Derives the fixed admin identities a freshly-started `VeraNetworkAdapter`
/// devnet already recognizes — see this module's doc comment — and fetches
/// the deployment root `NodeRequest` signing needs.
pub async fn derive_admin_keys(client: &VeraClient) -> Result<AdminKeys> {
    let controller = k256::ecdsa::SigningKey::from_slice(&[34; 32])
        .map_err(|e| anyhow!("derive controller key: {e}"))?;
    let actor = vera_crypto::secp256k1::did_from_secp256k1_pubkey(
        controller.verifying_key().to_sec1_bytes().as_ref(),
    )
    .map_err(|e| anyhow!("derive actor did: {e}"))?;
    let worker =
        BlsSigner::new(7u64.into(), DEPLOYMENT).map_err(|e| anyhow!("derive worker key: {e}"))?;
    // `BlsSigner::new` always starts its local nonce at 0 — fine for a
    // brand-new devnet's first-ever transaction, but `grant`/`revoke`
    // target an already-running cluster where this same worker identity
    // has already submitted transactions during `up`. Sync from the
    // chain's own count, per `set_next_sequence`'s own doc comment.
    let current_nonce = client
        .get_native_nonce(worker.did())
        .await
        .map_err(|e| anyhow!("read worker nonce: {e}"))?;
    worker.set_next_sequence(current_nonce);
    let trusted = *KeySet::builder()
        .seed(DEPLOYMENT)
        .build()
        .map_err(|e| anyhow!("derive consensus trust: {e}"))?
        .epoch_info()
        .output
        .public()
        .public();
    let first = client
        .read_finalized_revision(1, &trusted)
        .await
        .map_err(|e| anyhow!("read first finalized revision: {e}"))?;
    let root: B256 = first
        .parent_hash
        .parse()
        .map_err(|e| anyhow!("parse deployment root: {e}"))?;
    Ok(AdminKeys {
        controller,
        actor,
        worker,
        trusted,
        root,
    })
}

/// The chain id a client's PRE reader-key proof-of-possession transcript
/// must bind to — *not* the bare `DEPLOYMENT` number. A client that passes
/// the wrong value here still passes every other check (ACP included) but
/// fails with a signature-verification error specifically, since the
/// transcript's `chain_id` field just won't match what the server
/// independently reconstructs. Sign has no equivalent concern — nothing in
/// its own request binds `chain_id` at all.
pub fn chain_id(keys: &AdminKeys) -> String {
    ring_deployment_label(keys.root.0, DEPLOYMENT)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs()
}

fn policy_bytes(policy_id: &str) -> Result<B256> {
    let bytes = hex::decode(policy_id).context("policy id is hex-encoded")?;
    Ok(B256::from_slice(&bytes))
}

/// Waits (up to 30s) for a submitted native transaction's receipt, the same
/// primitive `vera_confirmation::confirmed` uses — no light-client proof,
/// just the chain's own receipt lookup.
async fn confirmed(
    client: &VeraClient,
    id: B256,
    trusted: &ConsensusPublicKey,
    phase: &str,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(proof) = client
                .read_receipt(id, trusted)
                .await
                .map_err(|e| anyhow!("{phase}: read receipt: {e}"))?
            {
                let receipt = proof
                    .verify(id, trusted)
                    .map_err(|e| anyhow!("{phase}: verify receipt: {e}"))?;
                if !receipt.success() {
                    return Err(anyhow!(
                        "{phase}: native transaction {id} failed on-chain: refusal={:?}",
                        receipt.refusal
                    ));
                }
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("{phase}: native transaction {id} receipt timed out after 30s"))?
}

/// Signs `worker`'s native BLS transaction and submits+confirms it.
async fn submit(
    client: &VeraClient,
    worker: &BlsSigner,
    trusted: &ConsensusPublicKey,
    call: alloy_primitives::Bytes,
    phase: &str,
) -> Result<()> {
    let wire = worker
        .sign_native_tx(vera_client::VERA_ADDRESS, call)
        .map_err(|e| anyhow!("{phase}: sign native tx: {e}"))?;
    let id = client
        .send_native_tx(&wire)
        .await
        .map_err(|e| anyhow!("{phase}: send native tx: {e}"))?;
    eprintln!("submission phase={phase:?} id={id}");
    confirmed(client, id, trusted, phase).await
}

/// Creates a new ACP policy from `definition` and returns its id, predicted
/// from the definition, the worker and the nonce.
pub async fn create_policy(
    client: &VeraClient,
    worker: &BlsSigner,
    trusted: &ConsensusPublicKey,
    definition: &str,
) -> Result<String> {
    let nonce = vera_client::random_policy_nonce();
    let id = vera_client::predict_policy_id(
        definition,
        vera_client::PolicyMarshalingType::ShortYaml,
        &nonce,
        worker.did(),
    )
    .map_err(|e| anyhow!("predict policy id: {e}"))?;
    let created = client
        .native_create_policy(
            worker,
            definition,
            vera_client::PolicyMarshalingType::ShortYaml,
            nonce,
        )
        .await
        .map_err(|e| anyhow!("create policy: {e}"))?;
    confirmed(
        client,
        created.receipt.transaction_hash,
        trusted,
        "create policy",
    )
    .await?;
    if !client
        .get_policy_ids()
        .await
        .map_err(|e| anyhow!("list policy ids: {e}"))?
        .contains(&id)
    {
        return Err(anyhow!("created policy did not appear in catalogue"));
    }
    Ok(id)
}

/// One running node's identity, as reported by its own `InfoService` —
/// exactly `test_support::NodeInfo`, named locally to keep this module's
/// signatures self-describing.
pub use test_support::NodeInfo;

/// Registers `policy_id` as a `ring_policy` ACP object, grants `creator` to
/// the admin actor, authorizes every node in `nodes` for that policy, then
/// creates the ring. Returns the new ring's id.
///
/// `trusted_auth_relay_dids` is the ring's own on-chain allowlist for a
/// zero-assertion Sign/PRE relay-delegated actor JWT (`authn::resolve_actor_id`
/// in `crates/authn`); passing `Some(vec![TrustGateway::orbis_relay_did()])`
/// here, rather than after the fact, is required -- this field has no
/// `_by_acp` update message, so it can only ever be set at creation time.
#[allow(clippy::too_many_arguments)]
pub async fn register_and_create_ring(
    client: &VeraClient,
    keys: &AdminKeys,
    policy_id: &str,
    nodes: &[NodeInfo],
    threshold: u32,
    trusted_auth_relay_dids: Option<Vec<String>>,
) -> Result<String> {
    let policy = policy_bytes(policy_id)?;
    let registered = client
        .native_register_object(&keys.worker, policy, policy_id, "ring_policy")
        .await
        .map_err(|e| anyhow!("register ring_policy object: {e}"))?;
    confirmed(
        client,
        registered.transaction_hash,
        &keys.trusted,
        "register ring_policy object",
    )
    .await?;
    let granted = client
        .native_set_relationship(
            &keys.worker,
            policy,
            "ring_policy",
            policy_id,
            "creator",
            &keys.actor,
        )
        .await
        .map_err(|e| anyhow!("grant creator on ring_policy: {e}"))?;
    confirmed(
        client,
        granted.transaction_hash,
        &keys.trusted,
        "grant creator on ring_policy",
    )
    .await?;

    let now = unix_now();
    for node in nodes {
        for (label, command) in [
            ("set peer", NodeCommand::SetPeer(node.p2p_address.clone())),
            (
                "authorize for policy",
                NodeCommand::Allow(NodeTarget::Policy(policy_id.to_string())),
            ),
        ] {
            let phase = format!("{label} (node {})", node.node_key);
            let current = client
                .read_threshold_node(&node.node_key, 1, &keys.trusted)
                .await
                .map_err(|e| anyhow!("{phase}: read node record: {e}"))?
                .record
                .ok_or_else(|| anyhow!("{phase}: node has no record yet"))?;
            let signed = sign_node_request(
                NodeRequest {
                    deployment_root: keys.root.0,
                    deployment_id: DEPLOYMENT,
                    node_key: node.node_key.clone(),
                    sequence: current.sequence,
                    expires_at: now + 300,
                    command,
                },
                &keys.controller,
            )
            .map_err(|e| anyhow!("{phase}: sign node request: {e}"))?;
            submit(
                client,
                &keys.worker,
                &keys.trusted,
                encode_node_request(&signed)
                    .map_err(|e| anyhow!("{phase}: encode node request: {e}"))?,
                &phase,
            )
            .await?;
        }
    }

    let mut peer_node_keys: Vec<String> = nodes.iter().map(|node| node.node_key.clone()).collect();
    peer_node_keys.sort();
    let config = RingConfig {
        policy_id: policy_id.to_string(),
        peer_node_keys,
        threshold,
        pss_interval: 86_400,
        current_version: 0,
        requires_pet: false,
        nonce: [2; 32],
        trusted_auth_relay_dids,
        reporting: ReportingConfig::default(),
        pre_share_endpoints: Vec::new(),
    };
    let ring_id = config.id().map_err(|e| anyhow!("predict ring id: {e}"))?;
    let token = create_scoped_bearer_token(
        &keys.controller,
        keys.worker.did(),
        DEPLOYMENT,
        now,
        now + 300,
        DelegationScope::ManageRings,
    )
    .map_err(|e| anyhow!("create ring-management token: {e}"))?;
    submit(
        client,
        &keys.worker,
        &keys.trusted,
        encode_ring_command(&RingCommand::Create(config), &token)
            .map_err(|e| anyhow!("encode create-ring command: {e}"))?,
        "create ring",
    )
    .await?;

    Ok(ring_id)
}

/// Registers `object_id` under `resource` in `policy_id` — needed before
/// `grant_relationship` can set any relation on it:
/// `native_set_relationship` refuses a relation on an object that was never
/// registered, same as `register_and_create_ring`'s own `ring_policy`
/// object needed registering before granting `creator` on it worked.
pub async fn register_object(
    client: &VeraClient,
    keys: &AdminKeys,
    policy_id: &str,
    resource: &str,
    object_id: &str,
) -> Result<()> {
    let policy = policy_bytes(policy_id)?;
    let registered = client
        .native_register_object(&keys.worker, policy, object_id, resource)
        .await
        .map_err(|e| anyhow!("register object: {e}"))?;
    confirmed(
        client,
        registered.transaction_hash,
        &keys.trusted,
        "register object",
    )
    .await
}

/// Creates a named Sign key derivation on `ring_id` and returns its own
/// object id — the object Sign's permission checks actually key on, *not*
/// the ring id itself (ring-level ACP only governs `update_ring`, via the
/// `ring_policy`/`ring` resources `register_and_create_ring` already
/// handles). Must be `register_object`'d (under the `key` resource) before
/// `grant_relationship` can set a `signer` relation on it.
pub async fn register_key_derivation(
    client: &VeraClient,
    keys: &AdminKeys,
    ring_id: &str,
    derivation: &str,
    policy_id: &str,
    resource: &str,
    permission: &str,
) -> Result<String> {
    let object = ThresholdObject::KeyDerivation(KeyDerivation {
        ring_id: ring_id.to_string(),
        derivation: derivation.to_string(),
        policy_id: policy_id.to_string(),
        resource: resource.to_string(),
        permission: permission.to_string(),
    });
    let derivation_id = object
        .id()
        .map_err(|e| anyhow!("derive key-derivation id: {e}"))?;
    let now = unix_now();
    let token = create_scoped_bearer_token(
        &keys.controller,
        keys.worker.did(),
        DEPLOYMENT,
        now,
        now + 300,
        DelegationScope::StoreThresholdObject,
    )
    .map_err(|e| anyhow!("create key-derivation delegation token: {e}"))?;
    submit(
        client,
        &keys.worker,
        &keys.trusted,
        encode_threshold_object(&object, &token)
            .map_err(|e| anyhow!("encode key derivation: {e}"))?,
        "store key derivation",
    )
    .await?;
    Ok(derivation_id)
}

/// Stores an already-encrypted document directly on the native chain,
/// submitted by `keys.worker` — the same admin identity [`set_zk_ticket_auth`]
/// below later signs with, unlike the real production `StoreSecret` gRPC
/// flow, which always records the *serving node's own* chain identity as
/// creator regardless of which caller's JWT authenticated the request.
/// `set_zk_ticket_auth`'s own authority check no longer cares who created
/// the object either way (see its doc comment) — registering it with ACP
/// under `keys.actor` (via [`register_object`], called separately by this
/// app) is what actually matters. Mirrors [`register_key_derivation`]
/// exactly; only the object kind differs.
pub async fn register_document(
    client: &VeraClient,
    keys: &AdminKeys,
    document: EncryptedDocument,
) -> Result<String> {
    let object = ThresholdObject::Document(document);
    let object_id = object
        .id()
        .map_err(|e| anyhow!("derive document id: {e}"))?;
    let now = unix_now();
    let token = create_scoped_bearer_token(
        &keys.controller,
        keys.worker.did(),
        DEPLOYMENT,
        now,
        now + 300,
        DelegationScope::StoreThresholdObject,
    )
    .map_err(|e| anyhow!("create document delegation token: {e}"))?;
    submit(
        client,
        &keys.worker,
        &keys.trusted,
        encode_threshold_object(&object, &token).map_err(|e| anyhow!("encode document: {e}"))?,
        "store document",
    )
    .await?;
    Ok(object_id)
}

/// Registers (or rotates) ticket-based authorization for `object_id` — a
/// `KeyDerivation`'s or `Document`'s own id, already `register_object`'d.
/// Same submit-then-confirm shape as [`register_key_derivation`]; the
/// native module's own authority check requires the caller to be either
/// that object's registered ACP owner or an actor the object's policy
/// separately grants `update_zk_ticket_auth` on (see [`grant_relationship`]
/// and `COMBINED_POLICY_YAML`'s `zk_ticket_auth_updater` relation) — not a
/// bare creator-field comparison.
///
/// This call is never the owner path in practice: `register_object` (which
/// signs the raw native tx directly, with no delegation at all) registers
/// the owner as *whoever's BLS key submitted it* — `keys.worker.did()` —
/// but a delegation token's checked "actor" (`JwtClaims::actor()` in
/// vera.rs) is `iss` for a plain, non-relay token, which this call signs
/// with `keys.controller`, i.e. `keys.actor` (a *different*, secp256k1
/// identity from the BLS `keys.worker` that registered the object).
/// `keys.worker.did()` as the token's `sub` only binds the token to the
/// submitting worker for replay purposes; it is not what gets checked
/// against the owner record. So this call only ever succeeds through the
/// permission-grant fallback, never as the literal owner — the caller
/// *must* have already granted `keys.actor` (or whichever secp256k1 actor
/// signs this token) `update_zk_ticket_auth` via [`grant_relationship`],
/// even for the very first call on a fresh object. `expected_revision` is
/// a compare-and-swap precondition (0 to install fresh, else the revision
/// the caller believes is current) — same convention `crates/bulletin`'s
/// own `Bulletin::set_zk_ticket_auth` uses, confirmed by reading
/// `crates/bulletin/src/vera/backend.rs`'s own implementation directly.
pub async fn set_zk_ticket_auth(
    client: &VeraClient,
    keys: &AdminKeys,
    object_id: &str,
    expected_revision: u64,
    payload: vera_client::zk_ticket_auth::ZkTicketAuthPayload,
) -> Result<()> {
    let now = unix_now();
    let token = create_scoped_bearer_token(
        &keys.controller,
        keys.worker.did(),
        DEPLOYMENT,
        now,
        now + 300,
        DelegationScope::SetZkTicketAuth,
    )
    .map_err(|e| anyhow!("create zk ticket auth delegation token: {e}"))?;
    let request = vera_client::zk_ticket_auth::SetZkTicketAuthRequest {
        object_id: object_id.to_string(),
        expected_revision,
        payload,
    };
    submit(
        client,
        &keys.worker,
        &keys.trusted,
        vera_client::zk_ticket_auth::encode_set_zk_ticket_auth(&request, &token)
            .map_err(|e| anyhow!("encode zk ticket auth: {e}"))?,
        "set zk ticket auth",
    )
    .await
}

/// Grants (or revokes) `relation` on `resource`/`object_id` under
/// `policy_id` to/from `subject_did`.
pub async fn grant_relationship(
    client: &VeraClient,
    keys: &AdminKeys,
    policy_id: &str,
    resource: &str,
    object_id: &str,
    relation: &str,
    subject_did: &str,
) -> Result<()> {
    let policy = policy_bytes(policy_id)?;
    let outcome = client
        .native_set_relationship(
            &keys.worker,
            policy,
            resource,
            object_id,
            relation,
            subject_did,
        )
        .await
        .map_err(|e| anyhow!("set relationship: {e}"))?;
    confirmed(
        client,
        outcome.transaction_hash,
        &keys.trusted,
        "grant relationship",
    )
    .await
}

/// The grant/revoke asymmetry is real on native, not an oversight: setting a
/// relationship and deleting one are two different precompile calls
/// (`native_set_relationship`/`native_delete_relationship`), unlike a
/// "set the same relation to false" pattern.
pub async fn revoke_relationship(
    client: &VeraClient,
    keys: &AdminKeys,
    policy_id: &str,
    resource: &str,
    object_id: &str,
    relation: &str,
    subject_did: &str,
) -> Result<()> {
    let policy = policy_bytes(policy_id)?;
    let outcome = client
        .native_delete_relationship(
            &keys.worker,
            policy,
            resource,
            object_id,
            relation,
            subject_did,
        )
        .await
        .map_err(|e| anyhow!("delete relationship: {e}"))?;
    confirmed(
        client,
        outcome.transaction_hash,
        &keys.trusted,
        "revoke relationship",
    )
    .await
}

/// Grants `relay_did` authority, under this fixed devnet's operator policy
/// (see `operator_policy`), to assert the given scope on a relay-signed
/// native command -- e.g. Trust's own relay, so a human it authenticates
/// (over a real OpenPubkey sign-in; Trust's own on-chain check hard-
/// requires a `did:opk:...` actor for any relay-asserted command) can then
/// have it submit one. One scope per call, matching this tool's one-grant-
/// at-a-time needs; `RelayGrant.scopes` accepts up to four, so extend here
/// if a caller ever needs more than one live at once.
pub async fn grant_relay_scope(
    client: &VeraClient,
    keys: &AdminKeys,
    relay_did: &str,
    scope: DelegationScope,
) -> Result<()> {
    let operator = k256::ecdsa::SigningKey::from_slice(&[OPERATOR_PRIVATE_KEY_BYTE; 32])
        .map_err(|e| anyhow!("derive operator key: {e}"))?;
    let administration = client
        .administration()
        .await
        .map_err(|e| anyhow!("read administration state: {e}"))?
        .ok_or_else(|| anyhow!("operator authority is not configured on this devnet"))?;
    let now = unix_now();
    let request = AdministrativeRequest {
        genesis_id: keys.root.0,
        sequence: administration.sequence,
        expires_at: now + 300,
        command: AdministrativeCommand::SetRelay(RelayGrant {
            issuer: relay_did.to_string(),
            scopes: vec![scope],
            // A full day: long enough for one interactive `up` session
            // without the grant expiring mid-use; this is a throwaway
            // devnet torn down on Ctrl-C, not a durable credential.
            expires_at: now + 86_400,
        }),
    };
    let approval = approve_administration(&request, 0, &operator)
        .map_err(|e| anyhow!("approve relay grant: {e}"))?;
    let signed = SignedAdministrativeRequest {
        request,
        approvals: vec![approval],
    };
    client
        .native_apply_administration(&keys.worker, &signed)
        .await
        .map_err(|e| anyhow!("submit relay grant: {e}"))?;
    Ok(())
}

/// Polls until `ring_id`'s key is finalized (its `RingState` becomes
/// `Active`), returning the hex-encoded ring public key.
pub async fn wait_for_ring_pk(
    client: &VeraClient,
    ring_id: &str,
    trusted: &ConsensusPublicKey,
    timeout: Duration,
) -> Result<String> {
    tokio::time::timeout(timeout, async {
        loop {
            let read = client.read_threshold_ring(ring_id, 1, trusted).await;
            if let Ok(response) = read {
                if let Some(record) = response.record {
                    if let RingState::Active { keys } = &record.state {
                        return keys.public_key.clone();
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("ring {ring_id} did not finalize before the timeout"))
}

//! Docker e2e scenario: ring self-governance via threshold signatures.
//!
//! Native-only. `RingUpdate::EnableSelfGovernance` and the threshold-signed
//! update path it unlocks (`apply_ring_governance_update` on the chain,
//! `SignContext::RingStateUpdate`/`GovernanceService::StartRingUpdate` on
//! this node) exist only on the native `vera` chain, with no Cosmos
//! equivalent -- see `vera_environment.rs`'s own `enable_self_governance`/
//! `ring_settings`/`governance_base_path` for why those live there as plain
//! inherent methods rather than on the backend-neutral `BulletinTestDriver`.
//!
//! Runs a real DKG, hands the ring over to self-governance (ACP-authorized,
//! one-time), then exercises the threshold-signed `StartRingUpdate` path
//! end to end:
//!   - an already-expired proposal is rejected before any signing is
//!     attempted;
//!   - an under-approved proposal (1 of 3 operators installed a manifest,
//!     threshold is 2) can't collect a valid signature -- real signers
//!     abstain rather than forge one, so the ceremony simply fails, leaving
//!     ring state untouched;
//!   - a fully-approved proposal applies on-chain and is observable in the
//!     ring's own settings;
//!   - retrying that same, now-already-applied proposal fails cleanly on
//!     the chain's own stale-sequence check, rather than double-applying --
//!     exactly the property that lets `StartRingUpdate` keep no status or
//!     dedup bookkeeping of its own (see `governance::v0::service`'s own
//!     module doc comment).
//!
//! Run with:
//!   cargo test -p orbis-node --no-default-features --features vera,integration-test,bls12-381 \
//!     -- test_ring_self_governance_threshold_signed_update --nocapture

use super::{pre_scenario, TestEnvironmentImpl};
use crate::governance::v0::manifest::{
    GovernanceApprovalManifest, GOVERNANCE_MANIFEST_SCHEMA_VERSION,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use test_support::fixture::{
    FixtureId, NetworkTestDriver, NodeFixture, NodeRef, NodeRole, PolicyFixture, RingFixture,
    ScenarioFixture, TestEnvironment,
};
use tokio::time::Duration;
use vera_client::rings::RingUpdate;

const INITIAL_PSS_INTERVAL_SECS: u64 = 86_400;
const UPDATED_PSS_INTERVAL_SECS: u64 = 172_800;
// Not checked anywhere on the orbis-node side (`validate_ring_state_update_statement`
// only cross-checks `ring_id`/`expected_sequence`/`expires_at`/`update` against the
// statement -- see its own doc comment); the chain checks these two fields instead,
// against its own genesis, when the signed request is actually submitted. Any
// well-formed placeholder is fine for a manifest a test installs locally.
const PLACEHOLDER_DEPLOYMENT_ID: u64 = 9001;

const PLACEHOLDER_POLICY_YAML: &str = r#"
name: ring-governance-placeholder-policy
resources:
- name: ring_policy
  relations:
  - name: creator
    types:
    - actor
  permissions:
  - name: create_ring
    expr: creator
- name: ring
  relations:
  - name: operator
    types:
    - actor
  permissions:
  - name: update_ring
    expr: operator
"#;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

/// `crate::governance::v0::manifest::GovernanceApprovalManifest` (what a
/// node reads off disk) and `orbis_sdk::GovernanceApprovalManifest` (which
/// knows how to compute the real canonical proposal id) are separate types
/// with the same shape -- this round-trips through JSON to get from one to
/// the other, rather than duplicating the hash computation here. Using
/// anything other than the real canonical id would now be caught by
/// `cli_tool::trigger_ring_update`'s own cross-check against the manifest.
fn to_sdk_manifest(manifest: &GovernanceApprovalManifest) -> orbis_sdk::GovernanceApprovalManifest {
    serde_json::from_value(serde_json::to_value(manifest).expect("serialize manifest"))
        .expect("GovernanceApprovalManifest shapes match across crates")
}

/// Writes `manifest` for node `node_index` at the exact path
/// `governance::v0::manifest::load_local_approval` reads, and returns that
/// path -- also reusable as `cli_tool::trigger_ring_update`'s own content
/// source, since `ManifestContent`'s fields are a strict subset of
/// `GovernanceApprovalManifest`'s.
fn write_manifest(
    environment: &TestEnvironmentImpl,
    node_index: usize,
    manifest: &GovernanceApprovalManifest,
) -> PathBuf {
    let ring_dir = environment
        .governance_base_path(node_index)
        .join(&manifest.ring_id);
    std::fs::create_dir_all(&ring_dir).expect("create governance manifest directory");
    let proposal_id = proposal_id_from_manifest(manifest);
    let path = ring_dir.join(format!("{proposal_id}.json"));
    std::fs::write(
        &path,
        serde_json::to_vec(manifest).expect("serialize governance manifest"),
    )
    .expect("write governance manifest");
    path
}

/// The manifest's own canonical proposal id -- the same one
/// `vera-admin governance-propose` would print and
/// `cli_tool::trigger_ring_update` now requires `--proposal-id` to match.
fn proposal_id_from_manifest(manifest: &GovernanceApprovalManifest) -> String {
    to_sdk_manifest(manifest)
        .proposal_id()
        .expect("compute canonical governance proposal id")
}

#[tokio::test]
#[serial_test::serial]
async fn test_ring_self_governance_threshold_signed_update() {
    let policy = FixtureId::new("policy");
    let ring = FixtureId::new("ring");
    let fixture = ScenarioFixture {
        nodes: (0..3)
            .map(|_| NodeFixture {
                id: FixtureId::new("node"),
                role: NodeRole::Running,
            })
            .collect(),
        policies: vec![PolicyFixture {
            id: policy.clone(),
            definition: PLACEHOLDER_POLICY_YAML.to_string(),
        }],
        rings: vec![RingFixture {
            id: ring.clone(),
            members: vec![
                NodeRef::Running(0),
                NodeRef::Running(1),
                NodeRef::Running(2),
            ],
            threshold: 2,
            pss_interval: Duration::from_secs(INITIAL_PSS_INTERVAL_SECS),
            requires_pet: false,
            policy: FixtureId::new("ring-policy"),
            reporting: Default::default(),
            upgrade: None,
        }],
        ..Default::default()
    };

    let environment = TestEnvironmentImpl::provision(fixture).await;
    let ring_id = environment.fixture().rings[&ring].id.clone();
    let endpoints: Vec<String> = environment
        .nodes()
        .iter()
        .map(|node| node.grpc_endpoint.clone())
        .collect();

    println!("Starting DKG for ring {}...", ring_id.0);
    pre_scenario::run_dkg(&environment, &ring_id).await;
    println!("DKG finalized.");

    // ─── Handover: ACP, one-time ─────────────────────────────────────────────
    println!("Handing the ring over to self-governance...");
    environment.enable_self_governance(&ring_id).await;
    let (self_governed, pss_interval) = environment.ring_settings(&ring_id).await;
    assert!(self_governed, "handover must flip self_governed to true");
    assert_eq!(
        pss_interval, INITIAL_PSS_INTERVAL_SECS,
        "handover alone must not change pss_interval"
    );

    // The one administrative change every phase below proposes -- a
    // single-field tuple variant, so its JSON has exactly one key and no
    // field-order ambiguity when it round-trips through the manifest's
    // untyped `serde_json::Value` (see `governance_update_signing_bytes`'s
    // and `ring_governance_update_sign_bytes`'s doc comments for why that
    // round-trip must reproduce byte-identical JSON on both sides).
    let update = serde_json::to_value(RingUpdate::SetPssInterval(UPDATED_PSS_INTERVAL_SECS))
        .expect("serialize SetPssInterval update");

    // ─── Phase 1: an already-expired proposal is rejected up front ──────────
    println!("Phase 1: triggering an already-expired proposal...");
    let expired_manifest = GovernanceApprovalManifest {
        schema_version: GOVERNANCE_MANIFEST_SCHEMA_VERSION,
        deployment_id: PLACEHOLDER_DEPLOYMENT_ID,
        deployment_root: "00".repeat(32),
        ring_id: ring_id.0.clone(),
        expected_sequence: environment.ring_sequence(&ring_id).await,
        expires_at: unix_now().saturating_sub(1),
        update: update.clone(),
    };
    let expired_paths: Vec<PathBuf> = (0..3)
        .map(|index| write_manifest(&environment, index, &expired_manifest))
        .collect();
    let expired_path = expired_paths[0].clone();
    let expired_proposal_id = proposal_id_from_manifest(&expired_manifest);
    let expired_result = cli_tool::trigger_ring_update(
        endpoints[0].clone(),
        ring_id.0.clone(),
        expired_proposal_id,
        &expired_path,
    )
    .await;
    assert!(
        expired_result.is_err(),
        "an already-expired proposal must be rejected, got {expired_result:?}"
    );
    println!(
        "Expired proposal correctly rejected: {}",
        expired_result.unwrap_err()
    );

    // ─── Phase 2: under-approved (1 of 3; threshold is 2) can't collect ─────
    println!("Phase 2: triggering an under-approved proposal...");
    let under_manifest = GovernanceApprovalManifest {
        schema_version: GOVERNANCE_MANIFEST_SCHEMA_VERSION,
        deployment_id: PLACEHOLDER_DEPLOYMENT_ID,
        deployment_root: "00".repeat(32),
        ring_id: ring_id.0.clone(),
        expected_sequence: environment.ring_sequence(&ring_id).await,
        expires_at: unix_now() + 300,
        update: update.clone(),
    };
    // Only node 0 approves; nodes 1 and 2 never see this manifest, so they
    // abstain when asked to contribute a share.
    let under_path = write_manifest(&environment, 0, &under_manifest);
    let under_proposal_id = proposal_id_from_manifest(&under_manifest);
    let under_result = cli_tool::trigger_ring_update(
        endpoints[0].clone(),
        ring_id.0.clone(),
        under_proposal_id,
        &under_path,
    )
    .await;
    assert!(
        under_result.is_err(),
        "an under-approved proposal must not collect a valid threshold signature, got {under_result:?}"
    );
    println!(
        "Under-approved proposal correctly rejected: {}",
        under_result.unwrap_err()
    );
    let (self_governed, pss_interval) = environment.ring_settings(&ring_id).await;
    assert!(
        self_governed,
        "a failed ceremony must not affect self-governance"
    );
    assert_eq!(
        pss_interval, INITIAL_PSS_INTERVAL_SECS,
        "a failed ceremony must not change ring state"
    );

    // ─── Phase 3: fully-approved proposal applies on-chain ──────────────────
    println!("Phase 3: triggering a fully-approved proposal...");
    let approved_manifest = GovernanceApprovalManifest {
        schema_version: GOVERNANCE_MANIFEST_SCHEMA_VERSION,
        deployment_id: PLACEHOLDER_DEPLOYMENT_ID,
        deployment_root: "00".repeat(32),
        ring_id: ring_id.0.clone(),
        expected_sequence: environment.ring_sequence(&ring_id).await,
        expires_at: unix_now() + 300,
        update: update.clone(),
    };
    // Approved by exactly 2 of 3 (the threshold), not all 3 -- proves the
    // update succeeds with precisely enough approvals, not only with
    // unanimity. Node 0 is deliberately left without this manifest.
    let approved_paths: Vec<PathBuf> = [1usize, 2]
        .into_iter()
        .map(|index| write_manifest(&environment, index, &approved_manifest))
        .collect();
    let approved_path = approved_paths[0].clone();
    let approved_proposal_id = proposal_id_from_manifest(&approved_manifest);

    // Coordinated by node 1 -- not node 0, and not even necessarily the
    // same node that happens to hold the file this test reads the proposal
    // content from -- underscoring that coordinating is not approving.
    let tx_hash = cli_tool::trigger_ring_update(
        endpoints[1].clone(),
        ring_id.0.clone(),
        approved_proposal_id.clone(),
        &approved_path,
    )
    .await
    .expect("a fully-approved proposal must collect its threshold signature and submit");
    assert!(
        !tx_hash.is_empty(),
        "a successful submission must return a real tx hash"
    );
    println!("SetPssInterval applied on-chain: tx_hash={tx_hash}");

    let (self_governed, pss_interval) = environment.ring_settings(&ring_id).await;
    assert!(self_governed, "self-governance must remain enabled");
    assert_eq!(
        pss_interval, UPDATED_PSS_INTERVAL_SECS,
        "the threshold-signed update must actually change the ring's pss_interval"
    );

    // ─── Phase 4: retrying the same, now-applied proposal fails cleanly ─────
    println!("Phase 4: retrying the already-applied proposal (now a stale sequence)...");
    let retry_result = cli_tool::trigger_ring_update(
        endpoints[2].clone(),
        ring_id.0.clone(),
        approved_proposal_id,
        &approved_path,
    )
    .await;
    assert!(
        retry_result.is_err(),
        "retrying an already-applied proposal must fail on the stale sequence, not double-apply, got {retry_result:?}"
    );
    println!(
        "Stale retry correctly rejected: {}",
        retry_result.unwrap_err()
    );
    let (_, pss_interval) = environment.ring_settings(&ring_id).await;
    assert_eq!(
        pss_interval, UPDATED_PSS_INTERVAL_SECS,
        "a rejected stale retry must not change ring state again"
    );
}

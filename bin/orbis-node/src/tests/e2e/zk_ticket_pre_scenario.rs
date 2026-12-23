//! Docker/in-process e2e scenario: ZK-ticket-authorized PRE, the PRE half
//! of `zk_ticket_sign_scenario.rs`. Reuses that scenario's infrastructure
//! as-is (the committed `crates/zk-ticket/circuits/e2e-setup/` Groth16
//! setup, the shared `orbis-zk-ticket-poseidon` crate, the real
//! `circom`/`snarkjs` subprocess bridge) — only the operation/statement and
//! the document setup differ: PRE needs a real stored encrypted document
//! (via the shared `pre_scenario` helpers) plus a fresh ephemeral reader
//! keypair per redemption, independent of the ticket itself, per the spec's
//! explicit instruction.
//!
//! Like the Sign scenario, there is no ACP grant/deny cycle to exercise at
//! *redemption* time: a ticket-authenticated request skips ACP entirely
//! (deliberate design choice) — no `grant` call is needed for that, unlike
//! every JWT-authenticated PRE scenario in this file's siblings. A
//! `register_object` call is still needed once, before `set_zk_ticket_auth`
//! installs the object's ticket-auth config: that call's own authority
//! check requires the target to already be a registered ACP object (the
//! registered owner, or a policy-delegated `update_zk_ticket_auth` grant —
//! see `docs/zk-ticket-authorization.md`), even though nothing about
//! redemption itself ever touches ACP. The reader-key-possession check
//! (`rdr_pk_signature`) stays exactly as every other PRE path and is
//! exercised implicitly by every successful redemption below, including
//! the rejection cases, which all fail at the ticket/proof layer, never at
//! that independent check.
//!
//! Issuance below (`configure`/`issue_ticket`) runs through
//! `crates/zk-ticket/wasm`'s own real, production `configure`/
//! `issue_pre_ticket_request`/`finish_pre_ticket` functions — the exact
//! code a browser build would run, via `zk_ticket_wasm_cli` (see that
//! helper's own doc comment for why a subprocess, not a direct call) —
//! rather than a second, hand-written copy of the same Poseidon math.
//! There is no PRE `build_redemption` in that crate (PRE's redemption
//! stays backend-mediated, via `submit_pre_with_ticket` below) — only
//! issuance goes through it.

use super::standard_dkg_pre::POLICY_YAML;
use super::{pre_scenario, TestEnvironmentImpl};
use crypto::r#trait::EncryptionProof;
use orbis_zk_ticket_core::{PreTicketRestrictions, ZkTicket};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use test_support::fixture::{
    AuthorizationTestDriver, BulletinTestDriver, FixtureId, NetworkTestDriver, NodeFixture,
    NodeRef, NodeRole, PolicyFixture, RingFixture, ScenarioFixture, TestEnvironment,
};
use tokio::process::Command;
use tokio::time::Duration;

const PLAINTEXT: &[u8] = b"zk-ticket-authorized PRE";
/// Suite id registered in `ZkTicketAuth` -- matches
/// `orbis_zk_ticket_core::ZkSuiteId::Groth16Bls12381V1.as_str()`. Spelled
/// out as a literal (not imported), same reasoning as the Sign scenario's
/// own identical constant: this test fails loudly if that crate's own
/// encoding ever changes without this test being updated too.
const SUITE_ID: &str = "groth16-bls12-381-v1";
/// Matches `orbis_zk_groth16::CIRCUIT_VERSION_V1` -- same reasoning as
/// `SUITE_ID` above.
const CIRCUIT_VERSION: u32 = 1;

/// Same location the Sign scenario's own identically-named helper resolves
/// -- duplicated, not shared, matching that file's own precedent for these
/// small, non-parameterized helpers.
fn e2e_setup_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/zk-ticket/circuits/e2e-setup")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_secs()
}

/// Identical to the Sign scenario's own `zk_ticket_wasm_cli` -- duplicated,
/// not shared, same reasoning as every other small helper in this file:
/// see that function's own doc comment for why this goes through a
/// subprocess rather than a `path` dependency.
async fn zk_ticket_wasm_cli(args: &[&str]) -> String {
    let manifest =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/zk-ticket/wasm/Cargo.toml");
    let output = Command::new("cargo")
        .arg("run")
        .arg("--quiet")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--bin")
        .arg("zk-ticket-wasm-cli")
        .arg("--")
        .args(args)
        .output()
        .await
        .expect("run zk-ticket-wasm-cli -- is it buildable?");
    assert!(
        output.status.success(),
        "zk-ticket-wasm-cli {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("zk-ticket-wasm-cli output is UTF-8")
        .trim()
        .to_string()
}

/// Alice's offline owner setup -- the real `orbis_zk_ticket_wasm::configure`,
/// run through [`zk_ticket_wasm_cli`], identical to the Sign scenario's own.
async fn configure(account_scope: &str) -> (String, String) {
    let output = zk_ticket_wasm_cli(&["configure", account_scope]).await;
    let parsed: serde_json::Value =
        serde_json::from_str(&output).expect("configure output is JSON");
    (
        parsed["owner_secret_hex"].as_str().unwrap().to_string(),
        parsed["owner_secret_commitment_hex"]
            .as_str()
            .unwrap()
            .to_string(),
    )
}

/// The real `orbis_zk_ticket_wasm::issue_pre_ticket_request` ->
/// [`generate_real_proof`] -> `orbis_zk_ticket_wasm::finish_pre_ticket`,
/// run through [`zk_ticket_wasm_cli`], decoded into a native [`ZkTicket`]
/// via [`ZkTicket::from_wire_json`]. Only the op name and `object_id`
/// differ from the Sign scenario's own `issue_ticket` -- the circuit's
/// grant-binding relation has no notion of Sign vs. PRE at all, only the
/// grant hash it's computed over, so `issue_pre_ticket_request` in that
/// crate is itself a near-mechanical port of `issue_sign_ticket_request`
/// (see that crate's own doc comment on it).
async fn issue_ticket(
    owner_secret_hex: &str,
    network_id: String,
    ring_id: String,
    object_id: &str,
    config_revision: u64,
    restrictions: PreTicketRestrictions,
) -> ZkTicket {
    let params = serde_json::json!({
        "owner_secret_hex": owner_secret_hex,
        "network_id": network_id,
        "ring_id": ring_id,
        "object_id": object_id,
        "config_revision": config_revision,
        "redemption_deadline": unix_now() + 3600,
        "restrictions": restrictions,
    });
    let issued = zk_ticket_wasm_cli(&["issue_pre_ticket_request", &params.to_string()]).await;
    let issued: serde_json::Value =
        serde_json::from_str(&issued).expect("issue_pre_ticket_request output is JSON");
    let proof_json = generate_real_proof(&issued["witness_input"]).await;

    let pending_ticket_json = issued["pending_ticket"].to_string();
    let ticket_json =
        zk_ticket_wasm_cli(&["finish_pre_ticket", &pending_ticket_json, &proof_json]).await;
    let ticket_value: serde_json::Value =
        serde_json::from_str(&ticket_json).expect("finish_pre_ticket output is JSON");
    ZkTicket::from_wire_json(&ticket_value).expect("finish_pre_ticket output must decode")
}

/// Identical toolchain bridge to the Sign scenario's own
/// `generate_real_proof` -- duplicated, not shared, same reasoning as the
/// other small helpers above.
async fn generate_real_proof(witness_input: &serde_json::Value) -> String {
    let setup = e2e_setup_dir();

    let dir = tempfile::tempdir().expect("tempdir for witness/proof generation");
    let witness_input_path = dir.path().join("witness_input.json");
    let witness_path = dir.path().join("witness.wtns");
    let proof_path = dir.path().join("proof.json");
    let public_path = dir.path().join("public.json");

    std::fs::write(&witness_input_path, witness_input.to_string())
        .expect("write witness_input.json");

    let witness_gen = Command::new("node")
        .arg(setup.join("generate_witness.js"))
        .arg(setup.join("grant_binding.wasm"))
        .arg(&witness_input_path)
        .arg(&witness_path)
        .output()
        .await
        .expect("run node generate_witness.js -- is Node.js installed and on PATH?");
    assert!(
        witness_gen.status.success(),
        "witness generation failed: {}",
        String::from_utf8_lossy(&witness_gen.stderr)
    );

    let prove = Command::new("npx")
        .arg("--yes")
        .arg("snarkjs")
        .arg("groth16")
        .arg("prove")
        .arg(setup.join("circuit_final.zkey"))
        .arg(&witness_path)
        .arg(&proof_path)
        .arg(&public_path)
        .output()
        .await
        .expect("run npx snarkjs groth16 prove -- is Node.js/npm installed and on PATH?");
    assert!(
        prove.status.success(),
        "proof generation failed: {}",
        String::from_utf8_lossy(&prove.stderr)
    );

    std::fs::read_to_string(&proof_path).expect("read generated proof.json")
}

/// Registers a prepared, encrypted document directly as this environment's
/// own test identity, via `register_document` -- the same identity each
/// call site below separately `register_object`s as the ACP owner of, so
/// that `set_zk_ticket_auth`'s own authority check passes (see
/// `register_document`'s own doc comment). Deliberately not the real
/// `StoreSecret` gRPC/JWT path (`pre_scenario::store_with_retry`) -- see
/// this function's call sites for why.
async fn register_prepared_document(
    environment: &TestEnvironmentImpl,
    ring: &test_support::admin::RingId,
    prepared: &cli_tool::PreparedSecret,
    policy: &test_support::admin::PolicyId,
) -> String {
    let document =
        String::from_utf8(prepared.encrypted_document.clone()).expect("encrypted JSON is UTF-8");
    let proof: String = EncryptionProof {
        challenge: prepared.challenge.clone(),
        response: prepared.response.clone(),
    }
    .try_into()
    .expect("serialize direct encryption proof");
    environment
        .register_document(
            ring,
            &document,
            &proof,
            policy,
            pre_scenario::RESOURCE,
            pre_scenario::PERMISSION,
        )
        .await
}

#[tokio::test]
#[serial_test::serial]
async fn test_zk_ticket_authorized_pre() {
    let ring_policy = FixtureId::new("zk-ticket-pre-ring-policy");
    let document_policy = FixtureId::new("zk-ticket-pre-document-policy");
    let ring = FixtureId::new("zk-ticket-pre-ring");
    let fixture = ScenarioFixture {
        requires_unsafe_testing: true,
        nodes: (0..3)
            .map(|_| NodeFixture {
                id: FixtureId::new("node"),
                role: NodeRole::Running,
            })
            .collect(),
        policies: vec![
            PolicyFixture {
                id: ring_policy.clone(),
                definition: POLICY_YAML.to_string(),
            },
            PolicyFixture {
                id: document_policy.clone(),
                definition: POLICY_YAML.to_string(),
            },
        ],
        rings: vec![RingFixture {
            id: ring.clone(),
            members: vec![
                NodeRef::Running(0),
                NodeRef::Running(1),
                NodeRef::Running(2),
            ],
            threshold: 2,
            pss_interval: Duration::from_secs(5),
            requires_pet: false,
            policy: ring_policy,
            reporting: Default::default(),
            upgrade: None,
        }],
        ..Default::default()
    };

    let environment = TestEnvironmentImpl::provision(fixture).await;
    let ring_id = environment.fixture().rings[&ring].id.clone();
    let policy_id = environment.fixture().policies[&document_policy].id.clone();

    let (keys, _local_state) = pre_scenario::run_dkg(&environment, &ring_id).await;

    // A real encrypted document, registered the same way
    // `register_key_derivation` registers a key derivation: directly, as
    // this environment's own test identity -- the identity `register_object`
    // (below, right before `set_zk_ticket_auth`) separately registers as
    // this object's ACP owner. Deliberately *not*
    // `pre_scenario::store_with_retry` (the real `StoreSecret` gRPC/JWT
    // path every JWT-authenticated PRE scenario in this file's siblings
    // uses) -- that path's JWT signer becomes the document's on-chain
    // creator, an identity this test has no way to make match the fixed
    // identity `set_zk_ticket_auth` signs as. No ACP grant for a *reader*
    // is needed at all either way: ticket-authenticated requests skip ACP
    // entirely at redemption time, so there is no reader relationship to
    // grant in the first place -- only the registration above, which
    // `set_zk_ticket_auth`'s own authority check needs regardless of
    // require_ticket_and_acp.
    let prepared =
        pre_scenario::prepare(PLAINTEXT, &keys.main, &policy_id.0, None, None, None, None);
    let object_id = register_prepared_document(&environment, &ring_id, &prepared, &policy_id).await;
    assert!(
        !object_id.is_empty(),
        "register_document must return an object id"
    );

    // A second document, for the wrong-target rejection case below.
    let other_prepared = pre_scenario::prepare(
        b"a different document the ticket was never issued for",
        &keys.main,
        &policy_id.0,
        None,
        None,
        None,
        None,
    );
    let other_object_id =
        register_prepared_document(&environment, &ring_id, &other_prepared, &policy_id).await;

    // Owner setup -- this run's real network/ring context, read only now
    // that the environment actually exists, matching the Sign scenario's
    // own reasoning (see its module doc comment for why this can't be a
    // fixed, pre-baked fixture).
    let network_id = environment.chain_id();
    let (owner_secret_hex, owner_secret_commitment_hex) = configure(&object_id).await;
    let verifying_key_hex =
        hex::encode(std::fs::read(e2e_setup_dir().join("verification_key.json")).unwrap());

    // `set_zk_ticket_auth`'s own authority check requires `object_id` to
    // already be a registered ACP object (it checks the registered owner,
    // or a policy-delegated `update_zk_ticket_auth` grant -- see
    // `docs/zk-ticket-authorization.md`). Confirmed here, before
    // `register_object` below ever runs: the exact same install attempted
    // against an unregistered object must be rejected.
    let rejection = environment
        .set_zk_ticket_auth_expect_rejected(
            &object_id,
            &owner_secret_commitment_hex,
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            0,
            false,
        )
        .await;
    println!("install against an unregistered object correctly rejected: {rejection}");

    // `register_object` alone isn't enough: on native, the object's
    // registered *owner* is whoever's key submitted that tx (the
    // environment's own internal relay identity), not necessarily the
    // identity `set_zk_ticket_auth`'s own delegation attributes the call
    // to (`delegation_actor()`) -- see that method's doc comment. Granting
    // it `manager` (-> `update_zk_ticket_auth` in `POLICY_YAML`) closes
    // that gap. No ticket-evidence PRE request ever needs this grant
    // itself -- it only lets this *admin* call succeed.
    environment
        .register_object(&policy_id, pre_scenario::RESOURCE, &object_id)
        .await;
    environment
        .grant(
            &policy_id,
            pre_scenario::RESOURCE,
            &object_id,
            "manager",
            &environment.delegation_actor(),
        )
        .await;
    let revision = environment
        .set_zk_ticket_auth(
            &object_id,
            &owner_secret_commitment_hex,
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            0,
            false,
        )
        .await;
    assert_eq!(revision, 1, "first install must land at revision 1");

    let restrictions = PreTicketRestrictions::default();
    let ticket = issue_ticket(
        &owner_secret_hex,
        network_id.clone(),
        ring_id.0.clone(),
        &object_id,
        revision,
        restrictions.clone(),
    )
    .await;

    // Routed through a Trust gateway, not a direct node connection, when
    // `ORBIS_ZK_TICKET_AUTH_VIA_TRUST` is set -- see
    // `super::trust_gateway`'s module doc comment and `TicketPreClient`
    // below. `test_zk_ticket_require_ticket_and_acp_pre` deliberately keeps a direct
    // connection always: its own `submit_pre_with_ticket_and_jwt` calls
    // carry an actor's *own* identity JWT, a second, unrelated auth
    // mechanism that doesn't compose with a gateway's own bearer auth.
    let client = TicketPreClient::connect(
        environment.ticket_redemption_endpoint(),
        environment.ticket_redemption_bearer(),
    )
    .await
    .expect("connect to node for zk-ticket PRE");

    // Happy path: a real proof, generated after this run's environment
    // existed, redeemed for real against a real running node, recovering
    // the real stored plaintext.
    let decrypted = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
        )
        .await
        .expect("zk-ticket-authorized PRE must succeed");
    assert_eq!(
        decrypted, PLAINTEXT,
        "zk-ticket-authorized PRE must recover the original plaintext"
    );

    // Rejection: competing redemption. The same ticket, redeemed
    // again honestly against the same target with the same restrictions
    // -- so unlike every other rejection case in this file, the proof and
    // statement layer accept it just fine. `submit_pre_with_ticket`
    // always generates its own fresh ephemeral reader keypair internally
    // (no way for a caller to request the exact same one), so this
    // second attempt's `rdr_pk` almost certainly differs from the happy
    // path's -- recognized by the `TicketSpendCache` as a second,
    // competing use of an already-spent ticket and rejected before this
    // node computes a share. (The idempotent-retry side of this check --
    // the *same* `rdr_pk` resuming successfully -- isn't separately
    // exercised here: the SDK's one-shot ephemeral-keypair generation
    // makes that case unreachable through the honest API, and it's
    // already covered directly by `TicketSpendCache`'s own unit tests and
    // by the equivalent e2e coverage in `zk_ticket_sign_scenario.rs`,
    // where the caller *can* control the redemption-defining field.)
    let competing_redemption = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
        )
        .await;
    assert!(
        competing_redemption.is_err(),
        "a second redemption of the same ticket must be rejected as a competing spend: \
         {competing_redemption:?}"
    );

    // Rejection: wrong-target replay. The exact same ticket/proof, redeemed
    // against a *different* stored document. The proof's own `grantHash`
    // binds `object_id` via `account_scope` -- a different target makes the
    // node reconstruct a different statement, so the proof the ticket
    // carries no longer matches what it's checked against. (This also
    // happens to have no `zk_ticket_auth` configured for `other_object_id` at
    // all, so it is rejected before the proof is even reached -- still a
    // correct rejection, just via the registration-lookup branch rather
    // than the proof-verification one specifically.)
    let wrong_target = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            other_object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
        )
        .await;
    assert!(
        wrong_target.is_err(),
        "a ticket issued for one document must not redeem against a different one"
    );

    // Rejection: reader-key restriction mismatch
    // (`PreTicketRestrictions.allowed_reader_pubkey`, per the spec's
    // validation section). Checked here, before the config rotation below,
    // so this failure is unambiguously a restrictions mismatch and not
    // also a revision mismatch. This grant's proof was computed with
    // `restrictions` pinning no particular reader key; redeeming with a
    // *different* claimed restriction than issuance-time still fails
    // closed purely at the proof/statement layer -- `restrictions` is part
    // of what the grant hash commits to, so claiming anything else than
    // what the proof was generated against can never verify. This only
    // tests that the statement layer itself cannot be tricked into
    // accepting a different restriction value than the one the proof
    // actually certifies -- the separate case below tests the live
    // `rdr_pk` pin check itself, for a restriction the proof *does* certify.
    let a_reader_pubkey = {
        let (_sk, pk) = crypto::helpers::generate_keypair().expect("generate a reader keypair");
        crypto::CryptoSerialize::to_bytes(&pk).expect("serialize reader public key")
    };
    let mismatched_restrictions = PreTicketRestrictions {
        allowed_reader_pubkey: Some(a_reader_pubkey),
    };
    let restrictions_mismatch = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            mismatched_restrictions,
        )
        .await;
    assert!(
        restrictions_mismatch.is_err(),
        "redeeming with different restrictions than the proof was issued against must fail \
         closed: {restrictions_mismatch:?}"
    );

    // Rejection: live reader-key pin mismatch. A ticket issued with
    // `allowed_reader_pubkey` pinned to one specific reader key, redeemed
    // with that *exact* restriction -- so unlike the case just above, the
    // proof/statement layer accepts it -- but `submit_pre_with_ticket`
    // always generates its own fresh, unrelated ephemeral reader keypair
    // internally, so the live request's `rdr_pk` is never the pinned one.
    // This exercises `check_reader_pubkey_restriction`'s own enforcement
    // specifically, not the proof layer: without that check, this exact
    // request would succeed, since nothing would compare the pin against
    // what was actually redeemed with.
    let pinned_pubkey = {
        let (_sk, pk) = crypto::helpers::generate_keypair().expect("generate a reader keypair");
        crypto::CryptoSerialize::to_bytes(&pk).expect("serialize reader public key")
    };
    let pinned_restrictions = PreTicketRestrictions {
        allowed_reader_pubkey: Some(pinned_pubkey),
    };
    let pinned_ticket = issue_ticket(
        &owner_secret_hex,
        network_id.clone(),
        ring_id.0.clone(),
        &object_id,
        revision,
        pinned_restrictions.clone(),
    )
    .await;
    let pinned_mismatch = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &pinned_ticket,
            pinned_restrictions,
        )
        .await;
    assert!(
        pinned_mismatch.is_err(),
        "a ticket pinned to one reader key must not redeem with a different live rdr_pk: \
         {pinned_mismatch:?}"
    );

    // Rejection: config/commitment substitution. The owner rotates
    // `object_id`'s registered `ZkTicketAuth` to a brand-new secret/
    // commitment (revision 1 -> 2) -- simulating, e.g., a compromised
    // owner secret being rotated out. The original ticket, still carrying
    // `config_revision: 1`, must stop working even though nothing about
    // the ticket itself, the stored document, or the proof changed.
    let (_new_owner_secret_hex, new_owner_secret_commitment_hex) = configure(&object_id).await;
    let rotated_revision = environment
        .set_zk_ticket_auth(
            &object_id,
            &new_owner_secret_commitment_hex,
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            1,
            false,
        )
        .await;
    assert_eq!(rotated_revision, 2, "rotation must bump the revision");
    let after_rotation = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
        )
        .await;
    assert!(
        after_rotation.is_err(),
        "a ticket issued against a since-rotated config revision must be rejected"
    );

    // Restore the original commitment (revision 2 -> 3). The *original*
    // ticket (`config_revision: 1`) stays permanently invalid after this --
    // `config_revision` is checked as a monotonic compare-and-swap against
    // the registered revision counter, not against the resulting
    // commitment value, so reinstalling the same commitment later does not
    // "undo" the rotation from an already-issued ticket's point of view
    // (a deliberate security property: this is exactly what stops a
    // rollback-replay of a ticket issued before a compromised secret was
    // rotated out). What this step confirms instead is that the object
    // itself, and the ability to issue fresh tickets against it, survives
    // two rotations intact -- a *fresh* ticket against the restored config
    // is issued and redeemed below.
    let restored_revision = environment
        .set_zk_ticket_auth(
            &object_id,
            &owner_secret_commitment_hex,
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            2,
            false,
        )
        .await;
    assert_eq!(restored_revision, 3, "restore must bump the revision again");

    let fresh_ticket = issue_ticket(
        &owner_secret_hex,
        network_id.clone(),
        ring_id.0.clone(),
        &object_id,
        restored_revision,
        restrictions.clone(),
    )
    .await;
    let fresh_decrypted = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &fresh_ticket,
            restrictions,
        )
        .await
        .expect("a fresh ticket against the restored config revision must redeem successfully");
    assert_eq!(
        fresh_decrypted, PLAINTEXT,
        "zk-ticket-authorized PRE must still recover the original plaintext with a fresh ticket"
    );
}

/// PRE's counterpart to `zk_ticket_sign_scenario.rs::test_zk_ticket_require_ticket_and_acp_signing`
/// -- `require_ticket_and_acp=true`: a redemption must carry both the ticket and a
/// second, real identity (Bob's own JWT) ACP already separately
/// recognizes as a `reader`. Unlike every other PRE JWT in this file's
/// siblings, this one has to commit to the exact ephemeral `rdr_pk` this
/// redemption will use (`PreClaims` binds the two together) -- so, unlike
/// `submit_pre_with_ticket`'s one-shot internal keypair generation, this
/// test generates the reader keypair itself first and hands it to
/// `submit_pre_with_ticket_and_jwt` via its `reader_keypair` parameter,
/// mirroring exactly what `zk-ticket-jwt`'s own `prepare_pre_reader_key`/
/// `redeem_pre` two-step flow does for a browser caller that can't mint a
/// JWT inside the SDK call itself either.
#[tokio::test]
#[serial_test::serial]
async fn test_zk_ticket_require_ticket_and_acp_pre() {
    const RELATION: &str = "reader";

    let ring_policy = FixtureId::new("zk-ticket-require-ticket-and-acp-pre-ring-policy");
    let document_policy = FixtureId::new("zk-ticket-require-ticket-and-acp-pre-document-policy");
    let ring = FixtureId::new("zk-ticket-require-ticket-and-acp-pre-ring");
    let fixture = ScenarioFixture {
        requires_unsafe_testing: true,
        nodes: (0..3)
            .map(|_| NodeFixture {
                id: FixtureId::new("node"),
                role: NodeRole::Running,
            })
            .collect(),
        policies: vec![
            PolicyFixture {
                id: ring_policy.clone(),
                definition: POLICY_YAML.to_string(),
            },
            PolicyFixture {
                id: document_policy.clone(),
                definition: POLICY_YAML.to_string(),
            },
        ],
        rings: vec![RingFixture {
            id: ring.clone(),
            members: vec![
                NodeRef::Running(0),
                NodeRef::Running(1),
                NodeRef::Running(2),
            ],
            threshold: 2,
            pss_interval: Duration::from_secs(5),
            requires_pet: false,
            policy: ring_policy,
            reporting: Default::default(),
            upgrade: None,
        }],
        ..Default::default()
    };

    let environment = TestEnvironmentImpl::provision(fixture).await;
    let ring_id = environment.fixture().rings[&ring].id.clone();
    let policy_id = environment.fixture().policies[&document_policy].id.clone();

    let (keys, _local_state) = pre_scenario::run_dkg(&environment, &ring_id).await;

    let prepared = pre_scenario::prepare(
        b"zk-ticket require_ticket_and_acp authorized PRE",
        &keys.main,
        &policy_id.0,
        None,
        None,
        None,
        None,
    );
    let object_id = register_prepared_document(&environment, &ring_id, &prepared, &policy_id).await;
    assert!(
        !object_id.is_empty(),
        "register_document must return an object id"
    );

    let network_id = environment.chain_id();
    let (owner_secret_hex, owner_secret_commitment_hex) = configure(&object_id).await;
    let verifying_key_hex =
        hex::encode(std::fs::read(e2e_setup_dir().join("verification_key.json")).unwrap());

    // Confirmed before registration: the same install attempted against an
    // unregistered object is rejected. See the first test above for the
    // same check.
    let rejection = environment
        .set_zk_ticket_auth_expect_rejected(
            &object_id,
            &owner_secret_commitment_hex,
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            0,
            true,
        )
        .await;
    println!("install against an unregistered object correctly rejected: {rejection}");

    // Registered before `set_zk_ticket_auth` for the same reason as the
    // first test above: that call's own authority check needs `object_id`
    // to already be a registered ACP object. Here it also does double duty
    // as the registration Bob's `reader` grant below needs
    // (`grant_relationship`/`native_set_relationship` refuse a relation on
    // an object that was never registered) -- one call, not two. The
    // `manager` grant right after is the same authority-check
    // prerequisite the first test's own comment explains (see
    // `delegation_actor()`'s doc comment) -- unrelated to Bob's `reader`
    // grant below, which is this *test's* own subject, not this call's.
    environment
        .register_object(&policy_id, pre_scenario::RESOURCE, &object_id)
        .await;
    environment
        .grant(
            &policy_id,
            pre_scenario::RESOURCE,
            &object_id,
            "manager",
            &environment.delegation_actor(),
        )
        .await;
    let revision = environment
        .set_zk_ticket_auth(
            &object_id,
            &owner_secret_commitment_hex,
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            0,
            true,
        )
        .await;
    assert_eq!(revision, 1, "first install must land at revision 1");

    // Bob's own, real, already-ACP-granted identity -- completely separate
    // from the ticket's own anonymous key pair below. Granted the normal
    // `reader` relation the exact same way a non-ticket PRE caller would
    // be. Derived from a fixed seed (not `JwtSigner::new()`'s random one)
    // so the ordinary-PRE check below can rebuild the identical identity
    // as an `orbis_sdk::InMemoryEd25519Signer` -- same seed, same
    // `did:key`, same underlying Ed25519 key either wrapper signs with.
    let bob_seed: [u8; 32] = Sha256::digest(b"zk-ticket-require-ticket-and-acp-pre-bob").into();
    let bob = authn::JwtSigner::from_seed(bob_seed);
    environment
        .grant(
            &policy_id,
            pre_scenario::RESOURCE,
            &object_id,
            RELATION,
            &bob.did_uri,
        )
        .await;

    // An ungranted second identity, for the negative "ticket + JWT for the
    // wrong actor" case below.
    let ungranted = authn::JwtSigner::new();

    let restrictions = PreTicketRestrictions::default();
    let ticket = issue_ticket(
        &owner_secret_hex,
        network_id.clone(),
        ring_id.0.clone(),
        &object_id,
        revision,
        restrictions.clone(),
    )
    .await;

    let client = orbis_sdk::OrbisClient::connect(environment.nodes()[0].grpc_endpoint.clone())
        .await
        .expect("connect to node for require_ticket_and_acp zk-ticket PRE");

    // Fourth case, orthogonal to the three ticket-centric ones below:
    // `require_ticket_and_acp=true` must make a ticket *mandatory* for this object,
    // not merely an extra check layered onto redemptions that already
    // carry one. Bob's ordinary, ticket-free PRE request
    // (`zk_ticket_assertion: None`) must be rejected even though his own
    // `reader` grant is perfectly valid -- an ACP-authorized identity
    // alone must not be able to bypass this object's ticket requirement
    // just by never presenting a ticket.
    let bob_signer = orbis_sdk::InMemoryEd25519Signer::from_seed(bob_seed);
    let ordinary_without_ticket = client
        .submit_pre_with_jwt(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            &bob_signer,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await;
    assert!(
        ordinary_without_ticket.is_err(),
        "a require_ticket_and_acp=true target must reject an ordinary, ticket-free request even from an \
         ACP-granted identity: {ordinary_without_ticket:?}"
    );

    // Negative: the ticket alone, exactly as `test_zk_ticket_authorized_pre`
    // proves succeeds for a `require_ticket_and_acp=false` target, must now fail --
    // this target demands a second identity too.
    let ticket_alone = client
        .submit_pre_with_ticket(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
        )
        .await;
    assert!(
        ticket_alone.is_err(),
        "a require_ticket_and_acp=true target must reject a ticket with no secondary identity: \
         {ticket_alone:?}"
    );

    // Negative: ticket + a real JWT, but for an actor ACP never granted.
    // Needs its own fresh reader keypair, same reasoning as the happy
    // path below -- `PreClaims` binds the JWT to the exact `rdr_pk` used.
    let (ungranted_reader_sk, ungranted_reader_pk) = crypto::helpers::generate_keypair()
        .expect("generate reader keypair for ungranted-actor case");
    let ungranted_reader_pk_bytes = crypto::CryptoSerialize::to_bytes(&ungranted_reader_pk)
        .expect("serialize ungranted reader public key");
    let (ungranted_jwt, _metadata) = ungranted
        .create_pre_jwt(ungranted_reader_pk_bytes, &object_id, None, None)
        .expect("create PRE JWT for ungranted actor");
    let ticket_with_ungranted_jwt = client
        .submit_pre_with_ticket_and_jwt(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
            &ungranted_jwt,
            Some((ungranted_reader_sk, ungranted_reader_pk)),
        )
        .await;
    assert!(
        ticket_with_ungranted_jwt.is_err(),
        "a require_ticket_and_acp=true target must reject a ticket paired with an ungranted secondary \
         identity: {ticket_with_ungranted_jwt:?}"
    );

    // Happy path: the ticket *and* Bob's own, already-granted JWT
    // together. Exercised against a 3-node ring with threshold 2, so this
    // necessarily also exercises the two non-coordinator peers'
    // independent re-verification (`coordinator::handlers::handle_reencrypt_request`'s
    // `require_ticket_and_acp` branch), not only the node the client's own request
    // first reached.
    let (bob_reader_sk, bob_reader_pk) =
        crypto::helpers::generate_keypair().expect("generate reader keypair for Bob");
    let bob_reader_pk_bytes = crypto::CryptoSerialize::to_bytes(&bob_reader_pk)
        .expect("serialize Bob's reader public key");
    let (bob_jwt, _metadata) = bob
        .create_pre_jwt(bob_reader_pk_bytes, &object_id, None, None)
        .expect("create Bob's PRE JWT");
    let decrypted = client
        .submit_pre_with_ticket_and_jwt(
            network_id.clone(),
            keys.main.clone(),
            object_id.clone(),
            None,
            None,
            None,
            None,
            &ticket,
            restrictions.clone(),
            &bob_jwt,
            Some((bob_reader_sk, bob_reader_pk)),
        )
        .await
        .expect(
            "ticket + Bob's granted JWT together must succeed under require_ticket_and_acp=true",
        );
    assert_eq!(
        decrypted, b"zk-ticket require_ticket_and_acp authorized PRE",
        "require_ticket_and_acp=true PRE must recover the original plaintext"
    );
}

/// Wraps `orbis_sdk::OrbisClient` so `test_zk_ticket_authorized_pre`'s own
/// call sites keep calling `submit_pre_with_ticket` unchanged, whether or
/// not this run routes ticket redemption through a Trust gateway: with a
/// bearer token configured (see
/// `VeraTestEnvironment::ticket_redemption_bearer`), it dispatches to the
/// SDK's own `_and_jwt` variant instead (with a fresh ephemeral reader
/// keypair, exactly as the plain variant generates internally), which
/// attaches the token as a plain gRPC `authorization` header -- no
/// different from any other bearer-authenticated call the SDK already
/// supports.
struct TicketPreClient {
    client: orbis_sdk::OrbisClient,
    bearer: Option<String>,
}

impl TicketPreClient {
    async fn connect(endpoint: String, bearer: Option<String>) -> orbis_sdk::Result<Self> {
        Ok(Self {
            client: orbis_sdk::OrbisClient::connect(endpoint).await?,
            bearer,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn submit_pre_with_ticket(
        &self,
        chain_id: String,
        ring_pk: String,
        object_id: String,
        derivation: Option<Vec<u8>>,
        salt: Option<String>,
        valid_window_start: Option<u64>,
        valid_window_end: Option<u64>,
        ticket: &ZkTicket,
        restrictions: PreTicketRestrictions,
    ) -> orbis_sdk::Result<Vec<u8>> {
        match &self.bearer {
            Some(token) => {
                self.client
                    .submit_pre_with_ticket_and_jwt(
                        chain_id,
                        ring_pk,
                        object_id,
                        derivation,
                        salt,
                        valid_window_start,
                        valid_window_end,
                        ticket,
                        restrictions,
                        token,
                        None,
                    )
                    .await
            }
            None => {
                self.client
                    .submit_pre_with_ticket(
                        chain_id,
                        ring_pk,
                        object_id,
                        derivation,
                        salt,
                        valid_window_start,
                        valid_window_end,
                        ticket,
                        restrictions,
                    )
                    .await
            }
        }
    }
}

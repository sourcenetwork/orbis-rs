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
//! Like the Sign scenario, there is no ACP grant/deny cycle to exercise
//! here: ticket-authenticated requests skip ACP entirely (deliberate
//! design choice) — no `register_object`/`grant` call is needed at all, unlike every
//! JWT-authenticated PRE scenario in this file's siblings. The
//! reader-key-possession check (`rdr_pk_signature`) stays exactly as every
//! other PRE path and is exercised implicitly by every successful
//! redemption below, including the rejection cases, which all fail at the
//! ticket/proof layer, never at that independent check.

use super::standard_dkg_pre::POLICY_YAML;
use super::{pre_scenario, TestEnvironmentImpl};
use crypto::r#trait::EncryptionProof;
use ff::PrimeField;
use jubjub::Fq;
use num_bigint::BigUint;
use orbis_integration_core::CanonicalOperation;
use orbis_zk_ticket_core::{
    GrantAuthorizationStatement, PreTicketRestrictions, ZkTicket, ZkTicketOperation,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use test_support::fixture::{
    BulletinTestDriver, FixtureId, NetworkTestDriver, NodeFixture, NodeRef, NodeRole,
    PolicyFixture, RingFixture, ScenarioFixture, TestEnvironment,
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

fn fq_to_decimal(v: Fq) -> String {
    let repr = v.to_repr();
    BigUint::from_bytes_le(repr.as_ref()).to_string()
}

fn fq_to_be_bytes(v: Fq) -> Vec<u8> {
    let repr = v.to_repr();
    let mut bytes: Vec<u8> = repr.as_ref().to_vec();
    bytes.reverse();
    bytes
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_secs()
}

/// Alice's offline owner setup -- identical to the Sign scenario's own
/// `configure`, duplicated for the same reason as the helpers above.
fn configure(account_scope: &[u8]) -> (Fq, Fq) {
    use rand::TryRngCore;
    let mut seed = [0u8; 48];
    rand::rngs::OsRng
        .try_fill_bytes(&mut seed)
        .expect("OS entropy source");
    let k = orbis_zk_ticket_poseidon::scalar_from_be_bytes_mod_order(&seed);
    let scope = orbis_zk_ticket_poseidon::scalar_from_be_bytes_mod_order(account_scope);
    let commitment = orbis_zk_ticket_poseidon::poseidon_t4([
        Fq::from(orbis_zk_ticket_poseidon::DOMAIN),
        scope,
        k,
    ]);
    (k, commitment)
}

/// Builds the exact statement a node will independently reconstruct for a
/// PRE grant against `object_id`, computes its `grantHash`/`authTag`,
/// shells out to the real `circom`/`snarkjs` toolchain for a fresh witness
/// and proof, and returns a ready-to-submit [`ZkTicket`]. Only the
/// `ZkTicketOperation::Pre` variant differs from the Sign scenario's own
/// `issue_ticket` -- the proof-generation plumbing itself is identical,
/// since the circuit's grant-binding relation has no notion of Sign vs.
/// PRE at all, only the grant hash it's computed over.
async fn issue_ticket(
    k: Fq,
    network_id: String,
    ring_id: String,
    object_id: &str,
    config_revision: u64,
    restrictions: PreTicketRestrictions,
) -> ZkTicket {
    use rand::TryRngCore;
    let ticket_signing_key = {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut seed)
            .expect("OS entropy source");
        ed25519_dalek::SigningKey::from_bytes(&seed)
    };
    let ticket_pubkey = ticket_signing_key.verifying_key().to_bytes();
    let ticket_id = {
        let mut id = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut id)
            .expect("OS entropy source");
        id
    };
    let nonce = {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .expect("OS entropy source");
        nonce
    };
    let redemption_deadline = unix_now() + 3600;

    let statement = GrantAuthorizationStatement {
        ticket_id: ticket_id.to_vec(),
        ticket_pubkey: ticket_pubkey.to_vec(),
        network_id,
        ring_id,
        account_scope: object_id.as_bytes().to_vec(),
        config_revision,
        operation: ZkTicketOperation::Pre {
            object_id: object_id.to_string(),
            restrictions: restrictions.clone(),
        },
        redemption_deadline,
        nonce,
    };
    statement.validate().expect("statement must be valid");

    let scope = orbis_zk_ticket_poseidon::scalar_from_be_bytes_mod_order(&statement.account_scope);
    let grant_hash = orbis_zk_ticket_poseidon::scalar_from_be_bytes_mod_order(&Sha256::digest(
        statement.canonical_bytes(),
    ));
    let commitment = orbis_zk_ticket_poseidon::poseidon_t4([
        Fq::from(orbis_zk_ticket_poseidon::DOMAIN),
        scope,
        k,
    ]);
    let auth_tag = orbis_zk_ticket_poseidon::poseidon_t3([k, grant_hash]);

    let proof = generate_real_proof(k, scope, grant_hash, commitment, auth_tag).await;

    ZkTicket {
        ticket_id: ticket_id.to_vec(),
        ticket_signing_key: ticket_signing_key.to_bytes(),
        network_id: statement.network_id,
        ring_id: statement.ring_id,
        config_revision,
        redemption_deadline,
        nonce,
        proof,
        redemption_tag: fq_to_be_bytes(auth_tag),
    }
}

/// Identical toolchain bridge to the Sign scenario's own
/// `generate_real_proof` -- duplicated, not shared, same reasoning as the
/// other small helpers above.
async fn generate_real_proof(
    k: Fq,
    scope: Fq,
    grant_hash: Fq,
    commitment: Fq,
    auth_tag: Fq,
) -> Vec<u8> {
    let setup = e2e_setup_dir();

    let dir = tempfile::tempdir().expect("tempdir for witness/proof generation");
    let witness_input_path = dir.path().join("witness_input.json");
    let witness_path = dir.path().join("witness.wtns");
    let proof_path = dir.path().join("proof.json");
    let public_path = dir.path().join("public.json");

    std::fs::write(
        &witness_input_path,
        serde_json::json!({
            "k": fq_to_decimal(k),
            "scope": fq_to_decimal(scope),
            "grantHash": fq_to_decimal(grant_hash),
            "commitment": fq_to_decimal(commitment),
            "authTag": fq_to_decimal(auth_tag),
        })
        .to_string(),
    )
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

    std::fs::read(&proof_path).expect("read generated proof.json")
}

/// Registers a prepared, encrypted document directly as this environment's
/// own test identity, via `register_document` -- the same authority
/// `register_key_derivation` writes under, and the one `set_zk_ticket_auth`
/// checks the resulting object's owner against (see `register_document`'s
/// own doc comment). Deliberately not the real `StoreSecret` gRPC/JWT path
/// (`pre_scenario::store_with_retry`) -- see this function's call sites for
/// why.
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
    // this environment's own test identity, under the exact authority
    // `set_zk_ticket_auth` below checks against (see `register_document`'s
    // own doc comment: "same authority `register_key_derivation`/
    // `register_document` already write under"). Deliberately *not*
    // `pre_scenario::store_with_retry` (the real `StoreSecret` gRPC/JWT
    // path every JWT-authenticated PRE scenario in this file's siblings
    // uses) -- that path's JWT signer becomes the document's on-chain
    // creator, an identity this test has no way to make match the fixed
    // identity `set_zk_ticket_auth` signs as. No ACP registration/grant
    // for a *reader* is needed at all either way: ticket-authenticated
    // requests skip ACP entirely, so there is no reader relationship to
    // grant in the first place.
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
    let (k, commitment) = configure(object_id.as_bytes());
    let verifying_key_hex =
        hex::encode(std::fs::read(e2e_setup_dir().join("verification_key.json")).unwrap());
    let revision = environment
        .set_zk_ticket_auth(
            &object_id,
            &hex::encode(fq_to_be_bytes(commitment)),
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            0,
        )
        .await;
    assert_eq!(revision, 1, "first install must land at revision 1");

    let restrictions = PreTicketRestrictions::default();
    let ticket = issue_ticket(
        k,
        network_id.clone(),
        ring_id.0.clone(),
        &object_id,
        revision,
        restrictions.clone(),
    )
    .await;

    let client = orbis_sdk::OrbisClient::connect(environment.nodes()[0].grpc_endpoint.clone())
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
        k,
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
    let (_new_k, new_commitment) = configure(object_id.as_bytes());
    let rotated_revision = environment
        .set_zk_ticket_auth(
            &object_id,
            &hex::encode(fq_to_be_bytes(new_commitment)),
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            1,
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
            &hex::encode(fq_to_be_bytes(commitment)),
            SUITE_ID,
            CIRCUIT_VERSION,
            &verifying_key_hex,
            2,
        )
        .await;
    assert_eq!(restored_revision, 3, "restore must bump the revision again");

    let fresh_ticket = issue_ticket(
        k,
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

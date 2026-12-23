//! Browser/WASM tooling for ZK ticket authorization — see
//! `docs/zk-ticket-authorization.md`. Exposes the three interfaces that
//! document's "Trait and package boundaries" section names: [`configure`],
//! `issue_sign_ticket_request`/`finish_sign_ticket` (together,
//! `issue_ticket`), and [`build_redemption`].
//!
//! **Proof generation is not this crate's job.** Per the spec's own
//! responsibility table, snarkjs generates Alice's proof, in plain
//! JavaScript, from a witness input this crate computes
//! (`issue_sign_ticket_request`'s `witness_input`). That's why `issue_ticket`
//! is two calls here, not one: `issue_sign_ticket_request` computes
//! everything *except* the proof and hands back the exact witness JSON a
//! caller passes to `snarkjs.groth16.fullProve`; `finish_sign_ticket` then
//! folds the resulting proof back in. Nothing here ever imports an
//! Arkworks/Groth16 type — same boundary `orbis-zk-ticket-core` itself
//! holds (see that crate's own module doc comment).
//!
//! PRE's side of this (`issue_pre_ticket_request`) is deliberately not
//! built yet: PRE's own ticket flow has a two-phase shape (an unrelated
//! ephemeral reader keypair) that this crate's Sign-only functions below
//! don't need to handle, mirroring `orbis-sdk`'s own Sign/PRE split.
//!
//! Every exported function takes/returns plain JSON strings rather than
//! `#[wasm_bindgen]`-annotated structs — simpler marshaling, and the exact
//! same shapes a native Rust caller could use without going through JS at
//! all. A native CLI command built on exactly that was investigated and
//! dropped: a ticket's proof is permanently bound to the real
//! `network_id`/`ring_id` a node resolves itself, which every test harness
//! in this repo assigns dynamically per run, so it can never be redeemed
//! against an arbitrary node this way. The real end-to-end proof is
//! `bin/orbis-node/src/tests/e2e/zk_ticket_sign_scenario.rs`'s Docker e2e
//! test instead, which reuses this crate's math via
//! `orbis-zk-ticket-poseidon` below, not this crate itself.

use orbis_zk_ticket_poseidon as poseidon;

use authn::endpoints::sign::SignEndpoint;
use ff::PrimeField;
use jubjub::Fq;
use num_bigint::BigUint;
use orbis_zk_ticket_core::{
    GrantAuthorizationStatement, PreTicketRestrictions, SignTicketRestrictions, ZkTicket,
    ZkTicketOperation,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

fn err(msg: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

fn fq_to_be_bytes(v: Fq) -> Vec<u8> {
    let repr = v.to_repr();
    let mut bytes: Vec<u8> = repr.as_ref().to_vec();
    bytes.reverse();
    bytes
}

fn fq_to_decimal(v: Fq) -> String {
    let repr = v.to_repr();
    BigUint::from_bytes_le(repr.as_ref()).to_string()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, JsValue> {
    hex::decode(s).map_err(|e| err(format!("invalid hex: {e}")))
}

/// `getrandom::SysRng` (what `rand`'s own `sys_rng` feature re-exports) is
/// fallible — OS entropy genuinely can fail — so it doesn't itself satisfy
/// `ed25519_dalek::SigningKey::generate`'s `CryptoRng` bound. Wrapping it
/// in `rand_core::UnwrapErr` (panic on failure, the same "this is already
/// an unrecoverable situation" choice `rand 0.8`'s old infallible `OsRng`
/// made internally) is what every call site in this module uses.
fn system_rng() -> rand::rand_core::UnwrapErr<rand::rngs::SysRng> {
    rand::rand_core::UnwrapErr(rand::rngs::SysRng)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    system_rng().fill_bytes(&mut bytes);
    bytes
}

/// Alice's one-time setup for a target she owns: generates a fresh,
/// high-entropy owner secret `K` (sampled as a wide reduction — 48 random
/// bytes, far more than the ~255-bit field modulus needs for negligible
/// bias — then folded into a field element, since this strawman's `K` is a
/// bare field element, not bytes hashed down to one; see
/// `crates/zk-ticket/circuits/README.md`'s "Private witness" note) and
/// computes the commitment `C = Poseidon(DOMAIN, scope, K)` she registers
/// via `set_zk_ticket_auth`. `account_scope` must be the exact string a
/// future grant's target will use (the target's own
/// `object_id`/`derivation_id`) — a mismatch here makes every future
/// redemption against that target fail closed.
///
/// Returns `{"owner_secret_hex", "owner_secret_commitment_hex"}`. `K` is
/// Alice's alone: this function never sends it anywhere, and the caller
/// must store it as carefully as any other high-value secret — anyone who
/// obtains it can forge grants against every target sharing this scope.
#[wasm_bindgen]
pub fn configure(account_scope: &str) -> Result<String, JsValue> {
    let k = poseidon::scalar_from_be_bytes_mod_order(&random_bytes::<48>());
    let scope = poseidon::scalar_from_be_bytes_mod_order(account_scope.as_bytes());
    let commitment = poseidon::poseidon_t4([Fq::from(poseidon::DOMAIN), scope, k]);
    Ok(serde_json::json!({
        "owner_secret_hex": hex::encode(fq_to_be_bytes(k)),
        "owner_secret_commitment_hex": hex::encode(fq_to_be_bytes(commitment)),
    })
    .to_string())
}

#[derive(Deserialize)]
struct IssueSignTicketParams {
    owner_secret_hex: String,
    network_id: String,
    ring_id: String,
    derivation_id: String,
    config_revision: u64,
    redemption_deadline: u64,
    #[serde(default)]
    restrictions: SignTicketRestrictions,
}

/// Alice's grant-issuance step, part one: builds the complete
/// [`GrantAuthorizationStatement`] for one Sign grant, generates the fresh
/// ticket key pair `(t, T)` she'll hand to Bob, and computes every public
/// input the circuit needs — everything *except* the proof itself, which
/// the caller must separately obtain from snarkjs
/// (`snarkjs.groth16.fullProve(witness_input, ...)`, using the returned
/// `witness_input` verbatim as its first argument) and then pass to
/// [`finish_sign_ticket`].
///
/// Returns `{"witness_input": {...}, "pending_ticket": {...}}`.
/// `pending_ticket` is a complete ticket minus its proof — pass it,
/// unmodified, to [`finish_sign_ticket`] along with snarkjs' resulting
/// `proof.json`.
#[wasm_bindgen]
pub fn issue_sign_ticket_request(params_json: &str) -> Result<String, JsValue> {
    let params: IssueSignTicketParams =
        serde_json::from_str(params_json).map_err(|e| err(format!("invalid params: {e}")))?;
    let derivation_id = params.derivation_id.clone();
    issue_ticket_request(
        &params.owner_secret_hex,
        params.network_id,
        params.ring_id,
        &derivation_id,
        params.config_revision,
        params.redemption_deadline,
        ZkTicketOperation::Sign {
            derivation_id: params.derivation_id,
            restrictions: params.restrictions.clone(),
        },
        params.restrictions,
    )
}

#[derive(Deserialize)]
struct IssuePreTicketParams {
    owner_secret_hex: String,
    network_id: String,
    ring_id: String,
    object_id: String,
    config_revision: u64,
    redemption_deadline: u64,
    #[serde(default)]
    restrictions: PreTicketRestrictions,
}

/// PRE's counterpart to [`issue_sign_ticket_request`] — identical in every
/// respect except which [`ZkTicketOperation`] variant and restrictions
/// type it builds: the circuit's grant-binding relation has no notion of
/// Sign vs. PRE at all, only the grant hash it's computed over (confirmed
/// against `bin/orbis-node/src/tests/e2e/zk_ticket_pre_scenario.rs`'s own
/// native `issue_ticket` test helper, which independently computes the
/// identical statement/commitment/auth-tag this way — this function is
/// that same, already-proven logic, exposed for real rather than
/// duplicated test-local). PRE's own two-phase redemption shape (an
/// ephemeral reader keypair, unrelated to the ticket itself) stays
/// backend-mediated — see this crate's own module doc comment and
/// `orbis_sdk::OrbisClient::submit_pre_with_ticket` — so there is no
/// PRE-shaped [`build_redemption`] here.
///
/// Returns `{"witness_input": {...}, "pending_ticket": {...}}`, same shape
/// as [`issue_sign_ticket_request`]'s own.
#[wasm_bindgen]
pub fn issue_pre_ticket_request(params_json: &str) -> Result<String, JsValue> {
    let params: IssuePreTicketParams =
        serde_json::from_str(params_json).map_err(|e| err(format!("invalid params: {e}")))?;
    let object_id = params.object_id.clone();
    issue_ticket_request(
        &params.owner_secret_hex,
        params.network_id,
        params.ring_id,
        &object_id,
        params.config_revision,
        params.redemption_deadline,
        ZkTicketOperation::Pre {
            object_id: params.object_id,
            restrictions: params.restrictions.clone(),
        },
        params.restrictions,
    )
}

/// Shared by [`issue_sign_ticket_request`]/[`issue_pre_ticket_request`] --
/// everything about issuing a grant that doesn't depend on which operation
/// it's for: the statement, the witness, and the pending ticket. `scope`
/// is always the target's own id (`derivation_id` for Sign, `object_id`
/// for PRE) — see `docs/zk-ticket-authorization.md` and this crate's own
/// `configure` doc comment for why.
fn issue_ticket_request<R: Serialize>(
    owner_secret_hex: &str,
    network_id: String,
    ring_id: String,
    scope: &str,
    config_revision: u64,
    redemption_deadline: u64,
    operation: ZkTicketOperation,
    restrictions: R,
) -> Result<String, JsValue> {
    let k_bytes = hex_decode(owner_secret_hex)?;
    let k = poseidon::scalar_from_be_bytes_mod_order(&k_bytes);

    let ticket_signing_key = ed25519_dalek::SigningKey::generate(&mut system_rng());
    let ticket_pubkey = ticket_signing_key.verifying_key().to_bytes();
    let ticket_id = random_bytes::<16>();
    let nonce = random_bytes::<16>();

    let statement = GrantAuthorizationStatement {
        ticket_id: ticket_id.to_vec(),
        ticket_pubkey: ticket_pubkey.to_vec(),
        network_id: network_id.clone(),
        ring_id: ring_id.clone(),
        account_scope: scope.as_bytes().to_vec(),
        config_revision,
        operation,
        redemption_deadline,
        nonce,
    };
    statement
        .validate()
        .map_err(|e| err(format!("invalid grant: {e}")))?;

    let scope = poseidon::scalar_from_be_bytes_mod_order(&statement.account_scope);
    let grant_hash = poseidon::scalar_from_be_bytes_mod_order(&Sha256::digest(
        orbis_integration_core::CanonicalOperation::canonical_bytes(&statement),
    ));
    let commitment = poseidon::poseidon_t4([Fq::from(poseidon::DOMAIN), scope, k]);
    let auth_tag = poseidon::poseidon_t3([k, grant_hash]);

    let witness_input = serde_json::json!({
        "k": fq_to_decimal(k),
        "scope": fq_to_decimal(scope),
        "grantHash": fq_to_decimal(grant_hash),
        "commitment": fq_to_decimal(commitment),
        "authTag": fq_to_decimal(auth_tag),
    });
    let pending_ticket = PendingTicketJson {
        ticket_id_hex: hex::encode(ticket_id),
        ticket_signing_key_hex: hex::encode(ticket_signing_key.to_bytes()),
        network_id,
        ring_id,
        config_revision,
        redemption_deadline,
        nonce_hex: hex::encode(nonce),
        redemption_tag_hex: hex::encode(fq_to_be_bytes(auth_tag)),
        restrictions,
    };
    Ok(serde_json::json!({
        "witness_input": witness_input,
        "pending_ticket": pending_ticket,
    })
    .to_string())
}

#[derive(Serialize, Deserialize)]
struct PendingTicketJson<R> {
    ticket_id_hex: String,
    ticket_signing_key_hex: String,
    network_id: String,
    ring_id: String,
    config_revision: u64,
    redemption_deadline: u64,
    nonce_hex: String,
    redemption_tag_hex: String,
    restrictions: R,
}

/// `ticket`'s own keys flatten directly into this struct's JSON object --
/// it's always exactly [`ZkTicket::to_wire_json`]'s own shape -- sitting
/// beside `restrictions`, which [`ZkTicket`] itself has no field for at
/// all (restrictions are a parameter to [`ZkTicket::redeem`], applied at
/// redemption time, not stored in the ticket -- see that method's own doc
/// comment).
#[derive(Serialize, Deserialize)]
struct IssuedTicketJson<R> {
    #[serde(flatten)]
    ticket: serde_json::Value,
    restrictions: R,
}

/// Alice's grant-issuance step, part two: folds the proof snarkjs produced
/// from [`issue_sign_ticket_request`]'s `witness_input` back into that
/// call's `pending_ticket`, producing the complete ticket she hands Bob out
/// of band — everything [`build_redemption`] needs.
///
/// `proof_json` is passed through byte-for-byte (parsed only enough to
/// re-embed it, never interpreted) — it must be exactly the `proof` object
/// `snarkjs.groth16.fullProve` returned, since that same JSON is what every
/// Orbis node later parses as `ZkProof`.
#[wasm_bindgen]
pub fn finish_sign_ticket(pending_ticket_json: &str, proof_json: &str) -> Result<String, JsValue> {
    finish_ticket::<SignTicketRestrictions>(pending_ticket_json, proof_json)
}

/// PRE's counterpart to [`finish_sign_ticket`] — identical, parameterized
/// only by [`PreTicketRestrictions`] instead of [`SignTicketRestrictions`].
#[wasm_bindgen]
pub fn finish_pre_ticket(pending_ticket_json: &str, proof_json: &str) -> Result<String, JsValue> {
    finish_ticket::<PreTicketRestrictions>(pending_ticket_json, proof_json)
}

fn finish_ticket<R: Serialize + for<'de> Deserialize<'de>>(
    pending_ticket_json: &str,
    proof_json: &str,
) -> Result<String, JsValue> {
    let pending: PendingTicketJson<R> = serde_json::from_str(pending_ticket_json)
        .map_err(|e| err(format!("invalid pending_ticket: {e}")))?;
    let proof: serde_json::Value =
        serde_json::from_str(proof_json).map_err(|e| err(format!("invalid proof_json: {e}")))?;
    let zk_ticket = ticket_from_pending(&pending, proof)?;
    let ticket = IssuedTicketJson {
        ticket: zk_ticket.to_wire_json(),
        restrictions: pending.restrictions,
    };
    serde_json::to_string(&ticket).map_err(|e| err(format!("failed to encode ticket: {e}")))
}

/// Builds a [`ZkTicket`] from one of this crate's own `issue_*_ticket_request`
/// functions' `pending_ticket` output plus the proof snarkjs produced for
/// it -- shares [`ZkTicket::from_wire_json`]'s own field decoding by
/// reusing its JSON shape, rather than hand-decoding the same hex fields a
/// second way (see that method's own doc comment for why this crate keeps
/// no copy of this logic at all anymore).
fn ticket_from_pending<R>(
    pending: &PendingTicketJson<R>,
    proof: serde_json::Value,
) -> Result<ZkTicket, JsValue> {
    let wire = serde_json::json!({
        "ticket_id_hex": pending.ticket_id_hex,
        "ticket_signing_key_hex": pending.ticket_signing_key_hex,
        "network_id": pending.network_id,
        "ring_id": pending.ring_id,
        "config_revision": pending.config_revision,
        "redemption_deadline": pending.redemption_deadline,
        "nonce_hex": pending.nonce_hex,
        "proof": proof,
        "redemption_tag_hex": pending.redemption_tag_hex,
    });
    ZkTicket::from_wire_json(&wire).map_err(|e| err(e.to_string()))
}

fn ticket_from_json<R>(ticket: &IssuedTicketJson<R>) -> Result<ZkTicket, JsValue> {
    ZkTicket::from_wire_json(&ticket.ticket).map_err(|e| err(e.to_string()))
}

/// Bob's redemption step: signs this exact request with `t` (the live
/// `message`'s digest included — see
/// `GrantAuthorizationStatement::signing_payload`'s own doc comment for why)
/// and returns the complete, wire-ready ticket assertion to attach to a
/// `StartSignRequest`. Thin wrapper over [`ZkTicket::redeem`] — the same
/// function `orbis-sdk`'s native `submit_sign_with_ticket` (0.10) calls, so
/// browser and native callers sign identically.
#[wasm_bindgen]
pub fn build_redemption(
    ticket_json: &str,
    message_hex: &str,
    derivation_id: &str,
) -> Result<String, JsValue> {
    let ticket: IssuedTicketJson<SignTicketRestrictions> =
        serde_json::from_str(ticket_json).map_err(|e| err(format!("invalid ticket_json: {e}")))?;
    let restrictions = ticket.restrictions.clone();
    let zk_ticket = ticket_from_json(&ticket)?;
    let message = hex_decode(message_hex)?;

    let fields = authn::endpoints::sign::SignFields {
        derivation_id: derivation_id.to_string(),
        message_sha256: Sha256::digest(&message).to_vec(),
    };
    let evidence = zk_ticket.redeem::<SignEndpoint>(&fields, restrictions.clone());

    Ok(serde_json::json!({
        "ticket_id_hex": hex::encode(&evidence.ticket_id),
        "ticket_pubkey_hex": hex::encode(&evidence.ticket_pubkey),
        "config_revision": evidence.config_revision,
        "redemption_deadline": evidence.redemption_deadline,
        "nonce_hex": hex::encode(&evidence.nonce),
        "proof": ticket.ticket.get("proof").cloned().unwrap_or(serde_json::Value::Null),
        "redemption_tag_hex": hex::encode(&evidence.redemption_tag),
        "ticket_signature_hex": hex::encode(&evidence.ticket_signature),
        "restrictions": restrictions,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbis_zk_ticket_core::{
        ZkProof, ZkSuiteId, ZkTicketAuth, ZkTicketEvidence, ZkVerifierConfig,
    };

    /// Always succeeds without checking anything — stands in for a real
    /// `ZkGrantVerifier` (snarkjs/Groth16, exercised by `orbis-zk-groth16`'s
    /// own tests) since this crate never drives the real proving/verifying
    /// toolchain itself. What this test actually exercises is everything
    /// *around* the proof: that `configure`'s commitment, `issue_sign_ticket_request`'s
    /// statement construction, and `build_redemption`'s signature all agree
    /// byte-for-byte with what `verify_ticket_auth` independently
    /// reconstructs — the one thing a stub verifier can't paper over, since
    /// `verify_ticket_signature` runs *before* `verifier.verify` is ever
    /// called.
    struct AlwaysOk;
    impl orbis_zk_ticket_core::ZkGrantVerifier for AlwaysOk {
        fn suite_id(&self) -> ZkSuiteId {
            ZkSuiteId::Groth16Bls12381V1
        }
        fn validate_config(&self, _config: &ZkVerifierConfig) -> orbis_zk_ticket_core::Result<()> {
            Ok(())
        }
        fn verify(
            &self,
            _config: &ZkVerifierConfig,
            _owner_secret_commitment: &[u8],
            _statement: &GrantAuthorizationStatement,
            _redemption_tag: &[u8],
            _proof: &ZkProof,
        ) -> orbis_zk_ticket_core::Result<()> {
            Ok(())
        }
    }

    /// Exercises `configure` -> `issue_sign_ticket_request` ->
    /// `finish_sign_ticket` -> `build_redemption` end to end, then feeds the
    /// result into `orbis_zk_ticket_core::verify_ticket_auth` (the exact
    /// function every Orbis node calls) to confirm every byte this crate
    /// produces is something a real node would accept.
    #[test]
    fn full_issuance_and_redemption_round_trips_through_verify_ticket_auth() {
        let configured: serde_json::Value =
            serde_json::from_str(&configure("deriv-1").unwrap()).unwrap();
        let owner_secret_hex = configured["owner_secret_hex"].as_str().unwrap().to_string();
        let owner_secret_commitment_hex = configured["owner_secret_commitment_hex"]
            .as_str()
            .unwrap()
            .to_string();

        let params = serde_json::json!({
            "owner_secret_hex": owner_secret_hex,
            "network_id": "9000",
            "ring_id": "ring-1",
            "derivation_id": "deriv-1",
            "config_revision": 1,
            "redemption_deadline": 1_900_000_000u64,
            "restrictions": {
                "allowed_audience": "defra.example",
                "allowed_claims": [],
                "max_jwt_lifetime_secs": 3600,
                "absolute_jwt_deadline": null,
            },
        });
        let issued: serde_json::Value =
            serde_json::from_str(&issue_sign_ticket_request(&params.to_string()).unwrap()).unwrap();
        let pending_ticket_json = issued["pending_ticket"].to_string();

        // Stand in for snarkjs -- this crate never computes a real proof.
        let stub_proof = serde_json::json!({"stub": "proof"}).to_string();
        let ticket_json = finish_sign_ticket(&pending_ticket_json, &stub_proof).unwrap();

        let message = b"hello bob";
        let redemption_json =
            build_redemption(&ticket_json, &hex::encode(message), "deriv-1").unwrap();
        let redemption: serde_json::Value = serde_json::from_str(&redemption_json).unwrap();

        let evidence = ZkTicketEvidence {
            ticket_id: hex::decode(redemption["ticket_id_hex"].as_str().unwrap()).unwrap(),
            ticket_pubkey: hex::decode(redemption["ticket_pubkey_hex"].as_str().unwrap()).unwrap(),
            config_revision: redemption["config_revision"].as_u64().unwrap(),
            redemption_deadline: redemption["redemption_deadline"].as_u64().unwrap(),
            nonce: hex::decode(redemption["nonce_hex"].as_str().unwrap()).unwrap(),
            proof: serde_json::to_vec(&redemption["proof"]).unwrap(),
            redemption_tag: hex::decode(redemption["redemption_tag_hex"].as_str().unwrap())
                .unwrap(),
            ticket_signature: hex::decode(redemption["ticket_signature_hex"].as_str().unwrap())
                .unwrap(),
        };
        let restrictions: SignTicketRestrictions =
            serde_json::from_value(redemption["restrictions"].clone()).unwrap();

        let registered = ZkTicketAuth {
            revision: 1,
            owner_secret_commitment: hex::decode(&owner_secret_commitment_hex).unwrap(),
            require_ticket_and_acp: false,
            verifier: ZkVerifierConfig {
                suite_id: ZkSuiteId::Groth16Bls12381V1,
                circuit_version: 1,
                verifying_key: vec![0u8; 1],
                proving_artifacts_digest: None,
            },
        };
        let ctx = orbis_zk_ticket_core::TicketVerificationContext {
            network_id: "9000",
            ring_id: "ring-1",
            account_scope: b"deriv-1",
            registered: &registered,
        };
        let fields = authn::endpoints::sign::SignFields {
            derivation_id: "deriv-1".to_string(),
            message_sha256: Sha256::digest(message).to_vec(),
        };
        let result = orbis_zk_ticket_core::verify_ticket_auth::<SignEndpoint>(
            &fields,
            restrictions,
            &evidence,
            &ctx,
            &AlwaysOk,
            1_000_000_000,
        );
        assert!(result.is_ok(), "verify_ticket_auth rejected: {result:?}");
    }

    /// PRE's counterpart to the Sign round trip above: exercises `configure`
    /// -> `issue_pre_ticket_request` -> `finish_pre_ticket`, then redeems
    /// the result via [`ZkTicket::redeem`] directly (there is no PRE
    /// `build_redemption` here -- see this crate's own module doc comment
    /// for why PRE's redemption stays backend-mediated) and feeds it into
    /// `verify_ticket_auth`, the same real function every node calls.
    #[test]
    fn full_pre_issuance_round_trips_through_verify_ticket_auth() {
        let configured: serde_json::Value =
            serde_json::from_str(&configure("doc-1").unwrap()).unwrap();
        let owner_secret_hex = configured["owner_secret_hex"].as_str().unwrap().to_string();
        let owner_secret_commitment_hex = configured["owner_secret_commitment_hex"]
            .as_str()
            .unwrap()
            .to_string();

        let params = serde_json::json!({
            "owner_secret_hex": owner_secret_hex,
            "network_id": "9000",
            "ring_id": "ring-1",
            "object_id": "doc-1",
            "config_revision": 1,
            "redemption_deadline": 1_900_000_000u64,
            "restrictions": { "allowed_reader_pubkey": null },
        });
        let issued: serde_json::Value =
            serde_json::from_str(&issue_pre_ticket_request(&params.to_string()).unwrap()).unwrap();
        let pending_ticket_json = issued["pending_ticket"].to_string();

        // Stand in for snarkjs -- this crate never computes a real proof.
        let stub_proof = serde_json::json!({"stub": "proof"}).to_string();
        let ticket_json = finish_pre_ticket(&pending_ticket_json, &stub_proof).unwrap();
        let issued_ticket: IssuedTicketJson<PreTicketRestrictions> =
            serde_json::from_str(&ticket_json).unwrap();
        let zk_ticket = ticket_from_json(&issued_ticket).unwrap();

        let rdr_pk = vec![3u8; 32];
        let fields = authn::endpoints::pre::PreFields {
            object_id: "doc-1".to_string(),
            rdr_pk: rdr_pk.clone(),
            derivation: None,
            salt: None,
        };
        let evidence = zk_ticket.redeem::<authn::endpoints::pre::PreEndpoint>(
            &fields,
            issued_ticket.restrictions.clone(),
        );

        let registered = ZkTicketAuth {
            revision: 1,
            owner_secret_commitment: hex::decode(&owner_secret_commitment_hex).unwrap(),
            require_ticket_and_acp: false,
            verifier: ZkVerifierConfig {
                suite_id: ZkSuiteId::Groth16Bls12381V1,
                circuit_version: 1,
                verifying_key: vec![0u8; 1],
                proving_artifacts_digest: None,
            },
        };
        let ctx = orbis_zk_ticket_core::TicketVerificationContext {
            network_id: "9000",
            ring_id: "ring-1",
            account_scope: b"doc-1",
            registered: &registered,
        };
        let result = orbis_zk_ticket_core::verify_ticket_auth::<authn::endpoints::pre::PreEndpoint>(
            &fields,
            issued_ticket.restrictions,
            &evidence,
            &ctx,
            &AlwaysOk,
            1_000_000_000,
        );
        assert!(result.is_ok(), "verify_ticket_auth rejected: {result:?}");
    }
}

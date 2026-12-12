//! Groth16-over-BLS12-381 implementation of [`ZkGrantVerifier`] for ZK
//! ticket authorization — see `orbis-zk-ticket-core`'s own module doc
//! comment, and `docs/zk-ticket-authorization.md`, for the mechanism this
//! is one backend of.
//!
//! This crate owns everything specific to one proof suite
//! (`groth16-bls12-381-v1`): parsing a registered verifying key and a
//! submitted proof from snarkjs' own JSON encoding (via
//! `taceo-circom-types`), and reconstructing that suite's exact public
//! inputs from a [`GrantAuthorizationStatement`] and the caller-supplied
//! context `ZkGrantVerifier::verify` documents. `orbis-zk-ticket-core`
//! itself stays free of Arkworks types so that this crate's Arkworks
//! `0.6.x` dependency tree never has to agree with the rest of this
//! workspace's Arkworks `0.4.x` tree — see this crate's `Cargo.toml` and
//! `crates/zk-ticket/circuits/README.md`.
//!
//! The circuit this verifies against is `crates/zk-ticket/circuits/grant_binding.circom`
//! — an explicitly **unreviewed strawman** (see that circuit's own
//! `README.md`). The exact public-input encoding below (order, field
//! reduction for each value) is this crate's concrete pinning of that
//! circuit's currently-illustrative wire format; both are pending real
//! cryptographic review together, before Sign or PRE's ticket paths depend
//! on them in production.

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, Proof as ArkProof, VerifyingKey as ArkVerifyingKey};
use ark_snark::SNARK;
use orbis_integration_core::CanonicalOperation;
use orbis_zk_ticket_core::{
    GrantAuthorizationStatement, Result, ZkGrantVerifier, ZkProof, ZkSuiteId, ZkTicketError,
    ZkVerifierConfig,
};
use sha2::{Digest, Sha256};
use taceo_circom_types::groth16::{Proof as CircomProof, VerificationKey as CircomVerificationKey};

/// The only circuit version this crate currently understands. Bumped
/// whenever `grant_binding.circom`'s public-input arity or order changes
/// incompatibly; a [`ZkVerifierConfig`] declaring any other value is
/// rejected by [`Groth16Bls12381Verifier::validate_config`] rather than
/// guessed at.
pub const CIRCUIT_VERSION_V1: u32 = 1;

/// Public-input count `grant_binding.circom` declares (`scope`,
/// `commitment`, `grantHash`, `authTag`, in that order — see this crate's
/// own module doc comment on why that order is pinned here).
const PUBLIC_INPUT_ARITY: usize = 4;

/// Verifies `groth16-bls12-381-v1` ZK ticket proofs. Stateless — safe to
/// construct once and share (it implements [`Send`] + [`Sync`] via
/// [`ZkGrantVerifier`]'s own bound).
#[derive(Debug, Default, Clone, Copy)]
pub struct Groth16Bls12381Verifier;

impl Groth16Bls12381Verifier {
    pub fn new() -> Self {
        Self
    }

    /// Runs every check [`ZkGrantVerifier::validate_config`] promises, and
    /// also returns the parsed verifying key so [`Self::verify`] doesn't
    /// have to parse it a second time.
    fn checked_verifying_key(config: &ZkVerifierConfig) -> Result<ArkVerifyingKey<Bls12_381>> {
        config.check_size_bounds()?;
        if config.suite_id != ZkSuiteId::Groth16Bls12381V1 {
            return Err(ZkTicketError::UnsupportedSuite(
                config.suite_id.as_str().to_string(),
            ));
        }
        if config.circuit_version != CIRCUIT_VERSION_V1 {
            return Err(ZkTicketError::InvalidConfig(format!(
                "unsupported circuit_version {} for suite {} (this verifier only understands {CIRCUIT_VERSION_V1})",
                config.circuit_version,
                config.suite_id.as_str()
            )));
        }
        let circom_vk: CircomVerificationKey<Bls12_381> =
            serde_json::from_slice(&config.verifying_key).map_err(|e| {
                ZkTicketError::InvalidConfig(format!(
                    "verifying key is not valid snarkjs verification_key.json: {e}"
                ))
            })?;
        let vk: ArkVerifyingKey<Bls12_381> = circom_vk.into();
        // One coefficient per public input, plus one for the constant term.
        if vk.gamma_abc_g1.len() != PUBLIC_INPUT_ARITY + 1 {
            return Err(ZkTicketError::InvalidConfig(format!(
                "verifying key has {} public-input coefficients, expected {} for circuit_version {CIRCUIT_VERSION_V1}",
                vk.gamma_abc_g1.len(),
                PUBLIC_INPUT_ARITY + 1
            )));
        }
        // `groth16 setup`'s own initial zkey has delta=1, so gamma_g2==delta_g2
        // exactly when no phase-2 contribution was ever made to it. When that
        // holds, the public-input and `C` pairing terms cancel regardless of
        // the proof, so any claimed public inputs verify without a proving
        // key or knowledge of `K` at all -- see
        // `crates/zk-ticket/circuits/README.md`'s own note on this and
        // `docs/zk-ticket-cryptographic-review.md`'s F05. Reject it here so
        // every real `verify()` call is covered too, since it already routes
        // through this same function.
        if vk.gamma_g2 == vk.delta_g2 {
            return Err(ZkTicketError::InvalidConfig(
                "verifying key has gamma_g2 == delta_g2 -- it was never phase-2 contributed to; proofs against it can be forged without K or a proving key".to_string(),
            ));
        }
        Ok(vk)
    }

    /// Reduces arbitrary bytes to a field element the same way for every
    /// public input this crate reconstructs (`scope`, `commitment`, and
    /// `authTag` via `redemption_tag`) — see this crate's own module doc
    /// comment: the exact reduction is part of the currently-provisional
    /// wire format.
    fn scalar_from_bytes(bytes: &[u8]) -> Fr {
        Fr::from_be_bytes_mod_order(bytes)
    }

    /// `grantHash`'s field-element value is never passed in by a caller —
    /// unlike `scope`/`commitment`/`redemption_tag`, it's wholly derived
    /// from `statement` itself, exactly like every other Orbis mechanism's
    /// signed-operation hash.
    fn grant_hash_scalar(statement: &GrantAuthorizationStatement) -> Fr {
        let digest = Sha256::digest(statement.canonical_bytes());
        Self::scalar_from_bytes(&digest)
    }

    /// Requires `bytes` to already be the single canonical big-endian
    /// encoding of a field element: exactly 32 bytes, strictly less than
    /// the field modulus. Used only for `redemption_tag` — see F04 in
    /// `docs/zk-ticket-cryptographic-review.md`: `scalar_from_bytes`'s bare
    /// reduction means any byte string congruent to a real tag mod `r`
    /// (e.g. the same value plus `r`, still 32 bytes) verifies identically,
    /// so a redeemer-supplied tag isn't uniquely represented by its bytes
    /// unless this is checked. `scope`/`commitment`/`grantHash` keep the
    /// permissive reduction: they're either not live-redeemer-supplied
    /// (`commitment` comes from the registered config, `scope` is resolved
    /// server-side) or an intentional hash-to-field reduction
    /// (`grantHash`), not a value meant to have one unique raw encoding.
    fn canonical_scalar_from_bytes(bytes: &[u8]) -> Result<Fr> {
        if bytes.len() != 32 {
            return Err(ZkTicketError::VerificationFailed(format!(
                "redemption_tag must be the canonical 32-byte encoding of a field element, got {} bytes",
                bytes.len()
            )));
        }
        let reduced = Fr::from_be_bytes_mod_order(bytes);
        let mut round_tripped = reduced.into_bigint().to_bytes_be();
        // `BigInt::to_bytes_be` strips leading zero bytes rather than
        // padding to a fixed width -- pad back out to 32 bytes before
        // comparing, or a canonical value with leading zero bytes would be
        // wrongly rejected as non-canonical.
        if round_tripped.len() < 32 {
            let mut padded = vec![0u8; 32 - round_tripped.len()];
            padded.append(&mut round_tripped);
            round_tripped = padded;
        }
        if round_tripped != bytes {
            return Err(ZkTicketError::VerificationFailed(
                "redemption_tag is not the canonical encoding of its field element (>= field modulus)".to_string(),
            ));
        }
        Ok(reduced)
    }

    /// Public inputs in exactly the order `grant_binding.circom` declares
    /// them (`public [scope, commitment, grantHash, authTag]`) — changing
    /// this order without also changing the circuit silently breaks every
    /// proof.
    fn public_inputs(
        owner_secret_commitment: &[u8],
        statement: &GrantAuthorizationStatement,
        redemption_tag: &[u8],
    ) -> Result<[Fr; PUBLIC_INPUT_ARITY]> {
        Ok([
            Self::scalar_from_bytes(&statement.account_scope),
            Self::scalar_from_bytes(owner_secret_commitment),
            Self::grant_hash_scalar(statement),
            Self::canonical_scalar_from_bytes(redemption_tag)?,
        ])
    }
}

impl ZkGrantVerifier for Groth16Bls12381Verifier {
    fn suite_id(&self) -> ZkSuiteId {
        ZkSuiteId::Groth16Bls12381V1
    }

    fn validate_config(&self, config: &ZkVerifierConfig) -> Result<()> {
        Self::checked_verifying_key(config)?;
        Ok(())
    }

    fn verify(
        &self,
        config: &ZkVerifierConfig,
        owner_secret_commitment: &[u8],
        statement: &GrantAuthorizationStatement,
        redemption_tag: &[u8],
        proof: &ZkProof,
    ) -> Result<()> {
        let vk = Self::checked_verifying_key(config)?;

        let circom_proof: CircomProof<Bls12_381> = serde_json::from_slice(proof.as_bytes())
            .map_err(|e| {
                ZkTicketError::VerificationFailed(format!(
                    "proof is not valid snarkjs proof.json: {e}"
                ))
            })?;
        let ark_proof: ArkProof<Bls12_381> = circom_proof.into();

        let inputs = Self::public_inputs(owner_secret_commitment, statement, redemption_tag)?;

        let pvk = Groth16::<Bls12_381>::process_vk(&vk).map_err(|e| {
            ZkTicketError::VerificationFailed(format!("failed to process verifying key: {e}"))
        })?;
        let ok = Groth16::<Bls12_381>::verify_proof(&pvk, &ark_proof, &inputs).map_err(|e| {
            ZkTicketError::VerificationFailed(format!("pairing check errored: {e}"))
        })?;
        if !ok {
            return Err(ZkTicketError::VerificationFailed(
                "proof did not satisfy the verifying key for the reconstructed public inputs"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbis_zk_ticket_core::{ClaimConstraint, SignTicketRestrictions, ZkTicketOperation};
    use std::path::Path;

    const FIXTURES: &str = "../../../crates/zk-ticket/circuits/fixtures";

    fn read_fixture(name: &str) -> Vec<u8> {
        std::fs::read(Path::new(FIXTURES).join(name))
            .unwrap_or_else(|e| panic!("reading fixture {name}: {e}"))
    }

    fn sample_config() -> ZkVerifierConfig {
        ZkVerifierConfig {
            suite_id: ZkSuiteId::Groth16Bls12381V1,
            circuit_version: CIRCUIT_VERSION_V1,
            verifying_key: read_fixture("example_verification_key.json"),
            proving_artifacts_digest: None,
        }
    }

    /// Exactly the statement used to produce
    /// `fixtures/grant_example_{proof,public}.json` -- see
    /// `crates/zk-ticket/circuits/README.md` and this crate's own module doc
    /// comment. Changing any field here without regenerating those fixtures
    /// will make `verifies_a_real_statement_grounded_proof` fail, which is
    /// the point: it's exercising the real canonical-encoding ->
    /// SHA-256 -> field-reduction path, not a mocked one.
    fn grounded_statement() -> GrantAuthorizationStatement {
        GrantAuthorizationStatement {
            ticket_id: vec![0xAA, 0xBB, 0xCC],
            ticket_pubkey: vec![0x11; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-zk-groth16-fixture".to_string(),
            account_scope: 111_222_333_444_555u64.to_be_bytes().to_vec(),
            config_revision: 1,
            operation: ZkTicketOperation::Sign {
                derivation_id: "deriv-zk-groth16-fixture".to_string(),
                restrictions: SignTicketRestrictions {
                    allowed_audience: Some("defra.example".to_string()),
                    allowed_claims: vec![ClaimConstraint {
                        claim: "sub".to_string(),
                        value: "agent-1".to_string(),
                    }],
                    max_jwt_lifetime_secs: Some(3600),
                    absolute_jwt_deadline: None,
                },
            },
            redemption_deadline: 1_900_000_000,
            nonce: [0x42; 16],
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // owner_secret_commitment / redemption_tag bytes below are the big-endian
    // encoding of the exact Fr values snarkjs computed as `commitment` /
    // `authTag` for `grounded_statement()` -- see
    // `crates/zk-ticket/circuits/README.md`'s regeneration steps for how to
    // reproduce these.
    fn grounded_owner_secret_commitment() -> Vec<u8> {
        hex_decode("4a216e9d2db272dd4304db9fad9f95f25d335bc9f6fcb493d5560703c71d6db2")
    }

    fn grounded_redemption_tag() -> Vec<u8> {
        hex_decode("521d275d50f7481a661b1e94b34f689c4da63ba0e092bc24b7483d2c72a8ac4b")
    }

    fn grounded_proof() -> ZkProof {
        ZkProof::new(read_fixture("grant_example_proof.json")).unwrap()
    }

    #[test]
    fn suite_id_matches() {
        assert_eq!(
            Groth16Bls12381Verifier::new().suite_id(),
            ZkSuiteId::Groth16Bls12381V1
        );
    }

    #[test]
    fn validate_config_accepts_the_real_verifying_key() {
        assert!(Groth16Bls12381Verifier::new()
            .validate_config(&sample_config())
            .is_ok());
    }

    #[test]
    fn validate_config_rejects_wrong_circuit_version() {
        let config = ZkVerifierConfig {
            circuit_version: CIRCUIT_VERSION_V1 + 1,
            ..sample_config()
        };
        assert!(Groth16Bls12381Verifier::new()
            .validate_config(&config)
            .is_err());
    }

    /// Reproduces `docs/zk-ticket-cryptographic-review.md`'s F05: a
    /// verifying key with no phase-2 contribution (`vk_gamma_2 ==
    /// vk_delta_2`) must be rejected before it ever reaches `verify`, not
    /// silently accepted as a degenerate-but-structurally-valid key.
    /// Constructed by copying the real fixture's own `vk_gamma_2` over its
    /// `vk_delta_2` -- a real snarkjs JSON document, not a mocked struct.
    #[test]
    fn validate_config_rejects_a_verifying_key_with_no_phase_two_contribution() {
        let mut vk_json: serde_json::Value =
            serde_json::from_slice(&read_fixture("example_verification_key.json")).unwrap();
        let gamma = vk_json["vk_gamma_2"].clone();
        vk_json["vk_delta_2"] = gamma;
        let config = ZkVerifierConfig {
            verifying_key: serde_json::to_vec(&vk_json).unwrap(),
            ..sample_config()
        };

        assert!(Groth16Bls12381Verifier::new()
            .validate_config(&config)
            .is_err());
        assert!(Groth16Bls12381Verifier::new()
            .verify(
                &config,
                &grounded_owner_secret_commitment(),
                &grounded_statement(),
                &grounded_redemption_tag(),
                &grounded_proof(),
            )
            .is_err());
    }

    #[test]
    fn validate_config_rejects_garbage_verifying_key_bytes() {
        let config = ZkVerifierConfig {
            verifying_key: vec![0u8; 128],
            ..sample_config()
        };
        assert!(Groth16Bls12381Verifier::new()
            .validate_config(&config)
            .is_err());
    }

    /// The end-to-end path this crate exists for: a real
    /// `GrantAuthorizationStatement`'s canonical bytes, hashed and reduced
    /// exactly as `Groth16Bls12381Verifier` does internally, fed through
    /// the real strawman circuit (circom -> snarkjs, outside this repo's
    /// normal build), verified here via `ark-groth16`. If the Rust-side
    /// reconstruction (field reduction, public-input order) drifts from
    /// what the circuit actually expects, this is the test that catches it
    /// -- unlike a test built from arbitrary mocked bytes.
    #[test]
    fn verifies_a_real_statement_grounded_proof() {
        let verifier = Groth16Bls12381Verifier::new();
        let config = sample_config();
        let statement = grounded_statement();
        statement.validate().expect("fixture statement is valid");

        verifier
            .verify(
                &config,
                &grounded_owner_secret_commitment(),
                &statement,
                &grounded_redemption_tag(),
                &grounded_proof(),
            )
            .expect("the real proof should verify against the real statement");
    }

    #[test]
    fn rejects_wrong_owner_secret_commitment() {
        let verifier = Groth16Bls12381Verifier::new();
        let mut wrong_commitment = grounded_owner_secret_commitment();
        wrong_commitment[0] ^= 0xFF;

        assert!(verifier
            .verify(
                &sample_config(),
                &wrong_commitment,
                &grounded_statement(),
                &grounded_redemption_tag(),
                &grounded_proof(),
            )
            .is_err());
    }

    #[test]
    fn rejects_wrong_redemption_tag() {
        let verifier = Groth16Bls12381Verifier::new();
        let mut wrong_tag = grounded_redemption_tag();
        wrong_tag[0] ^= 0xFF;

        assert!(verifier
            .verify(
                &sample_config(),
                &grounded_owner_secret_commitment(),
                &grounded_statement(),
                &wrong_tag,
                &grounded_proof(),
            )
            .is_err());
    }

    #[test]
    fn rejects_a_statement_that_was_not_the_one_proved() {
        let verifier = Groth16Bls12381Verifier::new();
        let mut different_statement = grounded_statement();
        different_statement.ticket_id = vec![0xDE, 0xAD, 0xBE, 0xEF];

        assert!(verifier
            .verify(
                &sample_config(),
                &grounded_owner_secret_commitment(),
                &different_statement,
                &grounded_redemption_tag(),
                &grounded_proof(),
            )
            .is_err());
    }

    /// F04 in `docs/zk-ticket-cryptographic-review.md`: a 31- or 33-byte
    /// `redemption_tag` must be rejected outright, not silently reduced.
    #[test]
    fn rejects_a_redemption_tag_of_the_wrong_length() {
        let verifier = Groth16Bls12381Verifier::new();
        let mut too_short = grounded_redemption_tag();
        too_short.remove(0);
        assert!(verifier
            .verify(
                &sample_config(),
                &grounded_owner_secret_commitment(),
                &grounded_statement(),
                &too_short,
                &grounded_proof(),
            )
            .is_err());

        let mut too_long = grounded_redemption_tag();
        too_long.insert(0, 0);
        assert!(verifier
            .verify(
                &sample_config(),
                &grounded_owner_secret_commitment(),
                &grounded_statement(),
                &too_long,
                &grounded_proof(),
            )
            .is_err());
    }

    /// F04: `tag + r` is a different 32-byte big-endian encoding
    /// congruent to the real tag mod the field modulus `r` — before this
    /// check existed, `scalar_from_bytes`'s bare reduction accepted it as
    /// equivalent to the real tag. A real fixture proof must now reject it
    /// even though it reduces to the exact same field element.
    #[test]
    fn rejects_a_non_canonical_redemption_tag_congruent_to_the_real_one() {
        let verifier = Groth16Bls12381Verifier::new();
        let tag_plus_r =
            hex_decode("c60aceb07a94c5629954f69cbcf140a1a163dfa3e0911823b7483d2b72a8ac4c");

        assert!(verifier
            .verify(
                &sample_config(),
                &grounded_owner_secret_commitment(),
                &grounded_statement(),
                &tag_plus_r,
                &grounded_proof(),
            )
            .is_err());
    }
}

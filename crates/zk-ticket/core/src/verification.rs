//! This crate's complete ticket redemption verification path. See the
//! crate-level doc comment for the overall design.

use thiserror::Error;

use crate::{
    GrantAuthorizationStatement, ZkGrantVerifier, ZkProof, ZkTicketAuth, ZkTicketEndpoint,
    ZkTicketError, ZkTicketEvidence,
};

/// Errors from [`verify_ticket_auth`] — this crate's complete ticket
/// redemption verification path, analogous to
/// `orbis_webauthn::WebAuthnAuthError`/`orbis_email::EmailAuthError`.
#[derive(Debug, Error)]
pub enum ZkTicketAuthError {
    #[error("ticket redemption deadline has passed")]
    Expired,
    #[error("ticket redemption targets configuration revision {actual}, current is {expected}")]
    RevisionMismatch { expected: u64, actual: u64 },
    #[error("ticket evidence nonce must be 16 bytes")]
    InvalidNonceLength,
    #[error("ticket public key must be 32 bytes")]
    InvalidTicketPublicKeyLength,
    #[error("invalid Ed25519 ticket public key")]
    MalformedTicketPublicKey,
    #[error("ticket signature must be 64 bytes")]
    InvalidTicketSignatureLength,
    #[error("ticket signature verification failed")]
    TicketSignatureInvalid,
    #[error("{0}")]
    Grant(#[from] ZkTicketError),
}

/// Everything the caller must resolve itself before calling
/// [`verify_ticket_auth`] — the target's registered configuration (0.5's
/// side-record) plus network/ring context — never trusted from the
/// request, per the crate-level doc comment.
pub struct TicketVerificationContext<'a> {
    pub network_id: &'a str,
    pub ring_id: &'a str,
    /// The same scope value the target's registered commitment was
    /// computed over — see [`GrantAuthorizationStatement::account_scope`]'s
    /// own doc comment.
    pub account_scope: &'a [u8],
    pub registered: &'a ZkTicketAuth,
}

/// Verifies ZK ticket redemption evidence for one endpoint `E` and returns
/// a `BearerToken` carrying its synthesized claims, alongside the
/// reconstructed statement (the caller's license to treat `redemption_tag`
/// as a spend-tracking key — see [`ZkGrantVerifier::verify`]'s own doc
/// comment) — the complete ZK ticket authentication path for one endpoint,
/// self-contained in this crate. Mirrors
/// `orbis_webauthn::verify_endpoint_auth` in role; see
/// [`ZkTicketEndpoint`]'s own doc comment for why the signature differs.
///
/// Per `docs/zk-ticket-authorization.md`'s "PRE admission must explicitly
/// integrate with ACP" line versus this implementation's actual decision:
/// **ticket-authenticated requests skip ACP entirely** (deliberate design
/// choice, not an oversight). This function's returned token is never fed
/// into `request_actor`/`check_policy_access_at`
/// by its callers; `issuer_id` is a `zk-ticket:{hex(ticket_id)}` label, not
/// a DID, exactly because nothing downstream needs it to resolve to one.
#[allow(clippy::too_many_arguments)]
pub fn verify_ticket_auth<E: ZkTicketEndpoint>(
    fields: &E::Fields,
    restrictions: E::Restrictions,
    evidence: &ZkTicketEvidence,
    ctx: &TicketVerificationContext,
    verifier: &dyn ZkGrantVerifier,
    current_time: u64,
) -> std::result::Result<
    (authn::BearerToken<E::Claims>, GrantAuthorizationStatement),
    ZkTicketAuthError,
> {
    if current_time > evidence.redemption_deadline {
        return Err(ZkTicketAuthError::Expired);
    }
    if evidence.config_revision != ctx.registered.revision {
        return Err(ZkTicketAuthError::RevisionMismatch {
            expected: ctx.registered.revision,
            actual: evidence.config_revision,
        });
    }
    let nonce: [u8; 16] = evidence
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ZkTicketAuthError::InvalidNonceLength)?;

    let operation = E::ticket_operation(fields, restrictions);
    let statement = GrantAuthorizationStatement {
        ticket_id: evidence.ticket_id.clone(),
        ticket_pubkey: evidence.ticket_pubkey.clone(),
        network_id: ctx.network_id.to_string(),
        ring_id: ctx.ring_id.to_string(),
        account_scope: ctx.account_scope.to_vec(),
        config_revision: evidence.config_revision,
        operation,
        redemption_deadline: evidence.redemption_deadline,
        nonce,
    };
    statement.validate()?;

    let request_binding = E::request_binding(fields);
    verify_ticket_signature(&statement, &request_binding, &evidence.ticket_signature)?;

    let proof = ZkProof::new(evidence.proof.clone())?;
    verifier.verify(
        &ctx.registered.verifier,
        &ctx.registered.owner_secret_commitment,
        &statement,
        &evidence.redemption_tag,
        &proof,
    )?;

    let claims = E::claims(fields);
    let token = authn::BearerToken {
        issuer_id: format!("zk-ticket:{}", hex::encode(&evidence.ticket_id)),
        subject_id: None,
        issued_time: current_time,
        expiration_time: evidence.redemption_deadline,
        not_before: None,
        jwt_id: hex::encode(nonce),
        claims,
    };
    Ok((token, statement))
}

/// Checks Bob's possession signature — see [`ZkTicketEvidence::ticket_signature`]'s
/// own doc comment and [`GrantAuthorizationStatement::signing_payload`] for
/// why `request_binding` is checked here too, not just the statement.
fn verify_ticket_signature(
    statement: &GrantAuthorizationStatement,
    request_binding: &[u8],
    ticket_signature: &[u8],
) -> std::result::Result<(), ZkTicketAuthError> {
    let pubkey_bytes: [u8; 32] = statement
        .ticket_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| ZkTicketAuthError::InvalidTicketPublicKeyLength)?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|_| ZkTicketAuthError::MalformedTicketPublicKey)?;
    let sig_bytes: [u8; 64] = ticket_signature
        .try_into()
        .map_err(|_| ZkTicketAuthError::InvalidTicketSignatureLength)?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(&statement.signing_payload(request_binding), &signature)
        .map_err(|_| ZkTicketAuthError::TicketSignatureInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Result, SignTicketRestrictions, ZkSuiteId, ZkTicket, ZkTicketOperation, ZkVerifierConfig,
    };
    use orbis_integration_core::CanonicalOperation;

    struct StubVerifier {
        should_succeed: bool,
    }

    impl ZkGrantVerifier for StubVerifier {
        fn suite_id(&self) -> ZkSuiteId {
            ZkSuiteId::Groth16Bls12381V1
        }

        fn validate_config(&self, config: &ZkVerifierConfig) -> Result<()> {
            config.check_size_bounds()
        }

        fn verify(
            &self,
            _config: &ZkVerifierConfig,
            _owner_secret_commitment: &[u8],
            _statement: &GrantAuthorizationStatement,
            _redemption_tag: &[u8],
            _proof: &ZkProof,
        ) -> Result<()> {
            if self.should_succeed {
                Ok(())
            } else {
                Err(ZkTicketError::VerificationFailed(
                    "stub rejected".to_string(),
                ))
            }
        }
    }

    fn ticket_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn ticket_sign_fields() -> authn::endpoints::sign::SignFields {
        authn::endpoints::sign::SignFields {
            derivation_id: "deriv-1".to_string(),
            message_sha256: vec![1, 2, 3],
        }
    }

    fn registered_ticket_auth() -> ZkTicketAuth {
        ZkTicketAuth {
            revision: 1,
            owner_secret_commitment: vec![9; 32],
            require_ticket_and_acp: false,
            verifier: ZkVerifierConfig {
                suite_id: ZkSuiteId::Groth16Bls12381V1,
                circuit_version: 1,
                verifying_key: vec![0u8; 128],
                proving_artifacts_digest: None,
            },
        }
    }

    fn ticket_verification_context(registered: &ZkTicketAuth) -> TicketVerificationContext<'_> {
        TicketVerificationContext {
            network_id: "9000",
            ring_id: "ring-1",
            account_scope: &[4, 5, 6],
            registered,
        }
    }

    /// Builds a validly-signed [`ZkTicketEvidence`] for [`ticket_sign_fields`]
    /// under `signing_key`, so each test below only has to vary the one
    /// thing it means to test.
    fn build_sign_evidence(
        signing_key: &ed25519_dalek::SigningKey,
        config_revision: u64,
        redemption_deadline: u64,
    ) -> ZkTicketEvidence {
        use ed25519_dalek::Signer;

        let fields = ticket_sign_fields();
        let statement = GrantAuthorizationStatement {
            ticket_id: vec![1, 2, 3],
            ticket_pubkey: signing_key.verifying_key().to_bytes().to_vec(),
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            account_scope: vec![4, 5, 6],
            config_revision,
            operation: ZkTicketOperation::Sign {
                derivation_id: fields.derivation_id.clone(),
                restrictions: SignTicketRestrictions::default(),
            },
            redemption_deadline,
            nonce: [7; 16],
        };
        let signature = signing_key.sign(&statement.signing_payload(&fields.message_sha256));
        ZkTicketEvidence {
            ticket_id: statement.ticket_id.clone(),
            ticket_pubkey: statement.ticket_pubkey.clone(),
            config_revision,
            redemption_deadline,
            nonce: statement.nonce.to_vec(),
            proof: vec![0u8; 16],
            redemption_tag: vec![1, 1, 1],
            ticket_signature: signature.to_bytes().to_vec(),
        }
    }

    #[test]
    fn verify_ticket_auth_succeeds_with_a_valid_signature_and_verifier() {
        let signing_key = ticket_signing_key();
        let evidence = build_sign_evidence(&signing_key, 1, 1_900_000_000);
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn verify_ticket_auth_rejects_an_expired_deadline() {
        let signing_key = ticket_signing_key();
        let evidence = build_sign_evidence(&signing_key, 1, 1_000_000_000);
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_001,
        );
        assert!(matches!(result, Err(ZkTicketAuthError::Expired)));
    }

    #[test]
    fn verify_ticket_auth_rejects_a_revision_mismatch() {
        let signing_key = ticket_signing_key();
        let evidence = build_sign_evidence(&signing_key, 2, 1_900_000_000);
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(matches!(
            result,
            Err(ZkTicketAuthError::RevisionMismatch {
                expected: 1,
                actual: 2
            })
        ));
    }

    #[test]
    fn verify_ticket_auth_rejects_an_invalid_nonce_length() {
        let signing_key = ticket_signing_key();
        let mut evidence = build_sign_evidence(&signing_key, 1, 1_900_000_000);
        evidence.nonce.truncate(10);
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(matches!(result, Err(ZkTicketAuthError::InvalidNonceLength)));
    }

    #[test]
    fn verify_ticket_auth_rejects_a_tampered_ticket_signature() {
        let signing_key = ticket_signing_key();
        let mut evidence = build_sign_evidence(&signing_key, 1, 1_900_000_000);
        evidence.ticket_signature[0] ^= 0xFF;
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(matches!(
            result,
            Err(ZkTicketAuthError::TicketSignatureInvalid)
        ));
    }

    #[test]
    fn verify_ticket_auth_rejects_a_signature_over_a_different_operation() {
        // Same ticket key pair, but the signature was produced over a
        // *different* grant (a different derivation_id) -- the possession
        // check must bind the exact statement, not just the key pair.
        let signing_key = ticket_signing_key();
        let mut evidence = build_sign_evidence(&signing_key, 1, 1_900_000_000);
        let mut other_fields = ticket_sign_fields();
        other_fields.derivation_id = "deriv-2".to_string();
        let other_statement = GrantAuthorizationStatement {
            ticket_id: evidence.ticket_id.clone(),
            ticket_pubkey: evidence.ticket_pubkey.clone(),
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            account_scope: vec![4, 5, 6],
            config_revision: 1,
            operation: ZkTicketOperation::Sign {
                derivation_id: other_fields.derivation_id.clone(),
                restrictions: SignTicketRestrictions::default(),
            },
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
        };
        use ed25519_dalek::Signer;
        evidence.ticket_signature = signing_key
            .sign(&other_statement.canonical_bytes())
            .to_bytes()
            .to_vec();

        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(matches!(
            result,
            Err(ZkTicketAuthError::TicketSignatureInvalid)
        ));
    }

    #[test]
    fn zk_ticket_redeem_produces_evidence_verify_ticket_auth_accepts() {
        // The client-side half (`ZkTicket::redeem`) and the server-side
        // half (`verify_ticket_auth`) must agree on exactly what gets
        // signed — this is the one test that exercises both together,
        // rather than each independently against hand-built fixtures.
        let signing_key = ticket_signing_key();
        let ticket = ZkTicket {
            ticket_id: vec![1, 2, 3],
            ticket_signing_key: signing_key.to_bytes(),
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            config_revision: 1,
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
            proof: vec![0u8; 16],
            redemption_tag: vec![1, 1, 1],
        };
        let fields = ticket_sign_fields();
        let evidence = ticket.redeem::<authn::endpoints::sign::SignEndpoint>(
            &fields,
            SignTicketRestrictions::default(),
        );

        let registered = ZkTicketAuth {
            revision: 1,
            owner_secret_commitment: vec![9; 32],
            require_ticket_and_acp: false,
            verifier: ZkVerifierConfig {
                suite_id: ZkSuiteId::Groth16Bls12381V1,
                circuit_version: 1,
                verifying_key: vec![0u8; 128],
                proving_artifacts_digest: None,
            },
        };
        let ctx = TicketVerificationContext {
            network_id: "9000",
            ring_id: "ring-1",
            account_scope: fields.derivation_id.as_bytes(),
            registered: &registered,
        };
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &fields,
            SignTicketRestrictions::default(),
            &evidence,
            &ctx,
            &verifier,
            1_000_000_000,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn verify_ticket_auth_rejects_a_signature_replayed_against_a_different_message() {
        // The exact substitution attack `request_binding` exists to close:
        // a validly-signed assertion for one message must not verify
        // against a *different* message presented at redemption, even
        // though the statement itself (derivation_id, restrictions, etc.)
        // is identical either way.
        let signing_key = ticket_signing_key();
        let evidence = build_sign_evidence(&signing_key, 1, 1_900_000_000);
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: true,
        };
        let mut other_fields = ticket_sign_fields();
        other_fields.message_sha256 = vec![9, 9, 9];
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &other_fields,
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(matches!(
            result,
            Err(ZkTicketAuthError::TicketSignatureInvalid)
        ));
    }

    #[test]
    fn verify_ticket_auth_propagates_verifier_rejection() {
        let signing_key = ticket_signing_key();
        let evidence = build_sign_evidence(&signing_key, 1, 1_900_000_000);
        let registered = registered_ticket_auth();
        let verifier = StubVerifier {
            should_succeed: false,
        };
        let result = verify_ticket_auth::<authn::endpoints::sign::SignEndpoint>(
            &ticket_sign_fields(),
            SignTicketRestrictions::default(),
            &evidence,
            &ticket_verification_context(&registered),
            &verifier,
            1_000_000_000,
        );
        assert!(matches!(result, Err(ZkTicketAuthError::Grant(_))));
    }
}

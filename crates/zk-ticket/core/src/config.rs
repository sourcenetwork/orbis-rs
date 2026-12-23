//! Suite identification, this crate's error type, and the registered,
//! per-object configuration a node needs to verify a ticket proof — the
//! data [`crate::verification::verify_ticket_auth`] consumes but doesn't
//! define. See the crate-level doc comment for the overall design.

use thiserror::Error;

/// Identifies an approved ZK proof suite. The only value in use today is
/// [`ZkSuiteId::Groth16Bls12381V1`]. Suite dispatch is a closed, explicit
/// set a node already supports — never inferred from configuration content,
/// and never something a caller's request can select on its own (see
/// `docs/zk-ticket-authorization.md`'s "Trait and package boundaries":
/// "configuration never downloads executable verifier code").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZkSuiteId {
    Groth16Bls12381V1,
}

impl ZkSuiteId {
    /// The exact string this suite is identified by in registered
    /// configuration and canonical encodings — never renamed once any
    /// configuration references it.
    pub fn as_str(&self) -> &'static str {
        match self {
            ZkSuiteId::Groth16Bls12381V1 => "groth16-bls12-381-v1",
        }
    }

    /// Parses [`Self::as_str`]'s own encoding back into a suite id.
    /// `None` for anything else — the explicit, closed set this crate's
    /// own module doc comment describes, never a fallback or a guess at
    /// an unrecognized string's intent.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "groth16-bls12-381-v1" => Some(ZkSuiteId::Groth16Bls12381V1),
            _ => None,
        }
    }
}

/// This crate's own error type for every fallible operation it exposes —
/// both the structural validation below and the [`crate::ZkGrantVerifier`]
/// trait's own methods (named after this crate, matching this workspace's
/// existing per-crate error types, e.g. `authn::error::AuthNError`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ZkTicketError {
    #[error("proof is {actual} bytes, must be between 1 and {max}")]
    ProofSize { actual: usize, max: usize },
    #[error("verifying key is {actual} bytes, must be between 1 and {max}")]
    VerifyingKeySize { actual: usize, max: usize },
    #[error("ticket id is {actual} bytes, must be between 1 and {max}")]
    TicketIdSize { actual: usize, max: usize },
    #[error("ticket public key is {actual} bytes, must be between 1 and {max}")]
    TicketPublicKeySize { actual: usize, max: usize },
    #[error("audience is {actual} bytes, must be at most {max}")]
    AudienceTooLong { actual: usize, max: usize },
    #[error("{actual} claim constraints exceed the maximum of {max}")]
    TooManyClaimConstraints { actual: usize, max: usize },
    #[error("claim constraint is {actual} bytes, must be at most {max}")]
    ClaimConstraintTooLong { actual: usize, max: usize },
    #[error("unsupported suite: {0}")]
    UnsupportedSuite(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("proof verification failed: {0}")]
    VerificationFailed(String),
    #[error("invalid ticket wire JSON: {0}")]
    InvalidWireJson(String),
}

/// Result type for this crate's fallible operations.
pub type Result<T> = std::result::Result<T, ZkTicketError>;

/// Maximum size, in bytes, this crate accepts for a serialized ZK proof —
/// bounds deserialization cost from hostile input before any cryptographic
/// verification begins. A Groth16 proof itself is a handful of fixed-size
/// group elements (on the order of 200 bytes for BLS12-381); this ceiling
/// is deliberately generous, not a tight fit to one specific suite's exact
/// encoding, so a future suite with a slightly larger proof doesn't need
/// this constant to move.
pub const MAX_PROOF_BYTES: usize = 4 * 1024;

/// A serialized ZK proof, opaque to this crate — the backend (a
/// [`crate::ZkGrantVerifier`] implementor) owns its exact encoding. Bounded
/// at construction so nothing downstream needs to re-check size before
/// allocating or parsing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkProof(Vec<u8>);

impl ZkProof {
    /// Wraps `bytes` as a proof, rejecting anything empty or over
    /// [`MAX_PROOF_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PROOF_BYTES {
            return Err(ZkTicketError::ProofSize {
                actual: bytes.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Maximum size, in bytes, this crate accepts for a registered verifying
/// key. Generous relative to a Groth16 verifying key's actual size (which
/// grows with public-input count, kept small by design — see
/// [`crate::GrantAuthorizationStatement`]'s own doc comment).
pub const MAX_VERIFYING_KEY_BYTES: usize = 16 * 1024;

/// Registered, per-object verifier configuration — what a node needs to
/// verify a ticket proof against one specific `KeyDerivation` or
/// `DocumentPayload`. Installed and updated only by that object's owner
/// (see `docs/zk-ticket-authorization.md`'s "Owner setup and artifact
/// storage"); nodes resolve this from registered configuration themselves,
/// never from caller-supplied request data — see the crate-level doc
/// comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkVerifierConfig {
    pub suite_id: ZkSuiteId,
    /// Identifies the approved circuit construction within `suite_id`.
    /// Fully determines the expected public-input count and order —
    /// deliberately not a separate, independently configurable field (an
    /// owner could otherwise claim a public-input schema inconsistent with
    /// what their own verifying key structurally supports).
    pub circuit_version: u32,
    /// The verifying key, in the backend's own canonical serialized form.
    /// Nodes need this for every verification; the much larger proving
    /// artifacts (`.zkey`, circuit `.wasm`) are never required here — see
    /// `proving_artifacts_digest`.
    pub verifying_key: Vec<u8>,
    /// Content-addressed digest of this configuration's proving artifacts,
    /// held in artifact storage elsewhere — a reference, never the
    /// artifacts themselves. `None` when the owner hasn't published a
    /// retrievable reference; nodes don't need one to verify.
    pub proving_artifacts_digest: Option<Vec<u8>>,
}

impl ZkVerifierConfig {
    /// Byte-size bounds every suite shares, independent of backend —
    /// intended to be called first by a [`crate::ZkGrantVerifier::validate_config`]
    /// implementation, before its own suite-specific structural checks
    /// (curve/field match, exact public-input arity for `circuit_version`).
    pub fn check_size_bounds(&self) -> Result<()> {
        if self.verifying_key.is_empty() || self.verifying_key.len() > MAX_VERIFYING_KEY_BYTES {
            return Err(ZkTicketError::VerifyingKeySize {
                actual: self.verifying_key.len(),
                max: MAX_VERIFYING_KEY_BYTES,
            });
        }
        Ok(())
    }
}

/// Per-object ticket-authorization configuration — the thing an owner
/// installs or retires on a `KeyDerivation`/`DocumentPayload`. Conceptually
/// matches `docs/zk-ticket-authorization.md`'s `ZkTicketAuth` (there marked
/// "conceptual, not final wire schema"); this is this crate's own concrete
/// version of it. Stored separately from the parent object's own
/// content-addressed fields: `KeyDerivation`/`DocumentPayload` are
/// write-once, content-addressed objects on both chain backends (a
/// chain-side duplicate is a no-op, never an authorized overwrite), so
/// this needs to be a mutable side-record rather than part of the
/// object's immutable hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkTicketAuth {
    /// Bumped on every owner-authorized configuration change. A redemption
    /// against a retired revision is rejected — see
    /// `docs/zk-ticket-authorization.md`'s "Single use, updates and failure
    /// handling".
    pub revision: u64,
    /// `C = H(protocol_domain, account_scope, K)` — computed and installed
    /// by the owner; this crate never sees `K` itself.
    pub owner_secret_commitment: Vec<u8>,
    /// When true, a redemption against this object must *also* carry and
    /// independently verify a second, ACP-resolvable identity (JWT,
    /// WebAuthn, or email — whichever this object's non-ticket path
    /// already accepts) alongside the ticket itself. The ticket still
    /// proves delegation (e.g. Alice issued it); this proves the holder's
    /// own, already-ACP-granted identity (e.g. Bob's own key). The
    /// consuming node's ACP policy check then runs against *that*
    /// identity's resolved actor id — never against this ticket's own
    /// `zk-ticket:{hex(ticket_id)}` pseudonym, which is not and can never
    /// be an ACP-resolvable DID (see `docs/zk-ticket-authorization.md`'s
    /// "Ticket admission deliberately skips ACP entirely"). A sibling of
    /// `owner_secret_commitment`, not nested in `verifier`: this is about
    /// whether ACP additionally applies, not about proof verification,
    /// which is completely unaffected by this field either way. `false`
    /// (the default) is today's unchanged "ticket alone suffices"
    /// behavior.
    pub require_ticket_and_acp: bool,
    pub verifier: ZkVerifierConfig,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_id_as_str_is_stable() {
        assert_eq!(
            ZkSuiteId::Groth16Bls12381V1.as_str(),
            "groth16-bls12-381-v1"
        );
    }

    #[test]
    fn suite_id_parse_round_trips_through_as_str_and_rejects_unknown_strings() {
        assert_eq!(
            ZkSuiteId::parse(ZkSuiteId::Groth16Bls12381V1.as_str()),
            Some(ZkSuiteId::Groth16Bls12381V1)
        );
        assert_eq!(ZkSuiteId::parse("not-a-real-suite"), None);
    }

    #[test]
    fn zk_proof_rejects_empty_and_oversized() {
        assert!(ZkProof::new(Vec::new()).is_err());
        assert!(ZkProof::new(vec![0u8; MAX_PROOF_BYTES + 1]).is_err());
        assert!(ZkProof::new(vec![0u8; MAX_PROOF_BYTES]).is_ok());
    }

    #[test]
    fn verifier_config_rejects_empty_and_oversized_verifying_key() {
        let base = ZkVerifierConfig {
            suite_id: ZkSuiteId::Groth16Bls12381V1,
            circuit_version: 1,
            verifying_key: Vec::new(),
            proving_artifacts_digest: None,
        };
        assert!(base.check_size_bounds().is_err());

        let too_big = ZkVerifierConfig {
            verifying_key: vec![0u8; MAX_VERIFYING_KEY_BYTES + 1],
            ..base
        };
        assert!(too_big.check_size_bounds().is_err());

        let ok = ZkVerifierConfig {
            verifying_key: vec![0u8; 128],
            ..too_big
        };
        assert!(ok.check_size_bounds().is_ok());
    }
}

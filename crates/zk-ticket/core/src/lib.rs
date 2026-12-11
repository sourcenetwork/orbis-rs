//! Shared, backend-agnostic types for ZK ticket authorization: an
//! owner-issued, single-use, anonymous delegation ticket, redeemable
//! directly against Sign or PRE, authenticated by a zero-knowledge proof
//! rather than a persistent identity. See `docs/zk-ticket-authorization.md`
//! for the full design this crate implements a slice of.
//!
//! Unlike WebAuthn or email, a ticket has no reusable identity behind it:
//! Alice (the owner) proves knowledge of her own secret `K` once, offline,
//! to authorize one exact grant; Bob (the recipient, unknown to Alice at
//! issuance time) later proves possession of the matching ticket key pair
//! to redeem it, exactly once. Everything in this crate describes that
//! grant and its redemption — never how a specific proof system checks it.
//!
//! This crate knows nothing about any specific proof system, curve, or
//! Arkworks type. [`ZkGrantVerifier`] is the seam a concrete backend
//! implements — the first (and so far only) implementation,
//! `Groth16Bls12381Verifier`, lives in the separate `orbis-zk-groth16`
//! crate. Keeping that split lets a future suite replace the proof backend
//! without touching anything that builds a grant, resolves registered
//! configuration, or spends a ticket.
//!
//! As with every other Orbis authentication mechanism, nodes resolve the
//! bulk of what the proof must commit to ([`GrantAuthorizationStatement`]'s
//! own fields, and the target's registered `owner_secret_commitment`) themselves
//! — never from anything a caller supplies inside the proof or request. One
//! value is a deliberate exception: see [`ZkGrantVerifier::verify`]'s own
//! doc comment on `redemption_tag`, which only the caller can supply. A
//! verification result produced in one process is not proof for another:
//! every participating Orbis node must independently verify the original
//! proof itself.

use orbis_integration_core::CanonicalOperation;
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
/// both the structural validation below and the [`ZkGrantVerifier`] trait's
/// own methods (named after this crate, matching this workspace's existing
/// per-crate error types, e.g. `authn::error::AuthNError`).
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
/// [`ZkGrantVerifier`] implementor) owns its exact encoding. Bounded at
/// construction so nothing downstream needs to re-check size before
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
/// [`GrantAuthorizationStatement`]'s own doc comment).
pub const MAX_VERIFYING_KEY_BYTES: usize = 16 * 1024;

/// Registered, per-object verifier configuration — what a node needs to
/// verify a ticket proof against one specific `KeyDerivation` or
/// `DocumentPayload`. Installed and updated only by that object's owner
/// (see `docs/zk-ticket-authorization.md`'s "Owner setup and artifact
/// storage"); nodes resolve this from registered configuration themselves,
/// never from caller-supplied request data — see this crate's own module
/// doc comment.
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
    /// intended to be called first by a [`ZkGrantVerifier::validate_config`]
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
    pub verifier: ZkVerifierConfig,
}

/// Maximum number of claim constraints a [`SignTicketRestrictions`] may
/// carry — see `docs/zk-ticket-authorization.md`'s "Operating limits".
pub const MAX_CLAIM_CONSTRAINTS: usize = 8;
/// Maximum byte length of a single claim constraint's name or value.
pub const MAX_CLAIM_CONSTRAINT_BYTES: usize = 128;
/// Maximum byte length of the permitted JWT audience.
pub const MAX_AUDIENCE_BYTES: usize = 256;
/// Maximum byte length of a ticket id.
pub const MAX_TICKET_ID_BYTES: usize = 64;
/// Maximum byte length of a ticket public key.
pub const MAX_TICKET_PUBLIC_KEY_BYTES: usize = 128;

/// One claim Sign's ticket-authorized path must find, with this exact
/// value, in the JWT it's asked to sign — see
/// `docs/zk-ticket-authorization.md`'s "Signing and JWTs": "Orbis must
/// parse and enforce the permitted claims instead of treating a valid
/// ticket as permission to sign arbitrary bytes."
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaimConstraint {
    pub claim: String,
    pub value: String,
}

/// Restrictions a Sign ticket grant places on the JWT it authorizes.
/// `allowed_audience`/`allowed_claims` are permitted, not required to be
/// present in the signed token's structure beyond what the token format
/// itself needs — restricting, never expanding, what the holder of a valid
/// ticket may get signed.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct SignTicketRestrictions {
    pub allowed_audience: Option<String>,
    pub allowed_claims: Vec<ClaimConstraint>,
    pub max_jwt_lifetime_secs: Option<u64>,
    /// An absolute Unix-seconds ceiling on the JWT's own `exp`, independent
    /// of `max_jwt_lifetime_secs` and of the ticket's own
    /// [`GrantAuthorizationStatement::redemption_deadline`] — see
    /// `docs/zk-ticket-authorization.md`'s "Ticket redemption expiry and
    /// JWT expiry are separate checks."
    pub absolute_jwt_deadline: Option<u64>,
}

impl SignTicketRestrictions {
    /// Enforces this crate's own [`MAX_AUDIENCE_BYTES`]/[`MAX_CLAIM_CONSTRAINTS`]/
    /// [`MAX_CLAIM_CONSTRAINT_BYTES`] bounds.
    pub fn validate(&self) -> Result<()> {
        if let Some(audience) = &self.allowed_audience {
            if audience.len() > MAX_AUDIENCE_BYTES {
                return Err(ZkTicketError::AudienceTooLong {
                    actual: audience.len(),
                    max: MAX_AUDIENCE_BYTES,
                });
            }
        }
        if self.allowed_claims.len() > MAX_CLAIM_CONSTRAINTS {
            return Err(ZkTicketError::TooManyClaimConstraints {
                actual: self.allowed_claims.len(),
                max: MAX_CLAIM_CONSTRAINTS,
            });
        }
        for constraint in &self.allowed_claims {
            if constraint.claim.len() > MAX_CLAIM_CONSTRAINT_BYTES
                || constraint.value.len() > MAX_CLAIM_CONSTRAINT_BYTES
            {
                return Err(ZkTicketError::ClaimConstraintTooLong {
                    actual: constraint.claim.len().max(constraint.value.len()),
                    max: MAX_CLAIM_CONSTRAINT_BYTES,
                });
            }
        }
        Ok(())
    }

    fn write_canonical(&self, out: &mut Vec<u8>) {
        write_optional_bytes(out, self.allowed_audience.as_deref().map(str::as_bytes));
        out.extend_from_slice(&(self.allowed_claims.len() as u64).to_be_bytes());
        for constraint in &self.allowed_claims {
            write_len_prefixed(out, constraint.claim.as_bytes());
            write_len_prefixed(out, constraint.value.as_bytes());
        }
        write_optional_u64(out, self.max_jwt_lifetime_secs);
        write_optional_u64(out, self.absolute_jwt_deadline);
    }
}

/// Restrictions a PRE ticket grant places on redemption. Authorizing "the
/// specified document" is the [`ZkTicketOperation::Pre`] variant's own
/// `object_id`, not a field here; this struct only carries the
/// *operation-specific* restriction the spec calls out — recipient
/// selection — see `docs/zk-ticket-authorization.md`'s "PRE restrictions
/// authorize the specified document and may restrict recipient selection.
/// Alice can leave the recipient unknown until redemption."
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct PreTicketRestrictions {
    /// Pins redemption to one specific reader key. `None` leaves the
    /// recipient unknown until redemption, per this struct's own doc
    /// comment. Distinct from the request-bound ephemeral reader key PRE
    /// already requires on every call — see
    /// `docs/zk-ticket-authorization.md`'s "PRE" section: "Bob generates a
    /// fresh, independent ephemeral reader key pair for each new PRE
    /// operation."
    pub allowed_reader_pubkey: Option<Vec<u8>>,
}

impl PreTicketRestrictions {
    fn write_canonical(&self, out: &mut Vec<u8>) {
        write_optional_bytes(out, self.allowed_reader_pubkey.as_deref());
    }
}

/// The explicit operation and typed target a grant authorizes — exactly
/// one of Sign against a key derivation, or PRE against a document. A
/// signing grant cannot be reinterpreted for PRE, or against any target
/// other than the one named here: both the operation's variant and its
/// target id are part of what [`GrantAuthorizationStatement::canonical_bytes`]
/// commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkTicketOperation {
    Sign {
        derivation_id: String,
        restrictions: SignTicketRestrictions,
    },
    Pre {
        object_id: String,
        restrictions: PreTicketRestrictions,
    },
}

impl ZkTicketOperation {
    fn write_canonical(&self, out: &mut Vec<u8>) {
        match self {
            ZkTicketOperation::Sign {
                derivation_id,
                restrictions,
            } => {
                out.push(0);
                write_len_prefixed(out, derivation_id.as_bytes());
                restrictions.write_canonical(out);
            }
            ZkTicketOperation::Pre {
                object_id,
                restrictions,
            } => {
                out.push(1);
                write_len_prefixed(out, object_id.as_bytes());
                restrictions.write_canonical(out);
            }
        }
    }
}

/// Domain separator for the ZK ticket grant encoding. Bump the version
/// suffix on any incompatible change to the encoded fields or their order.
pub const ZK_TICKET_GRANT_DOMAIN: &[u8] = b"orbis-integration-zk-ticket-grant-v1";

/// Everything a ticket redemption's ZK proof must cryptographically bind —
/// a node reconstructs this from the live redemption request plus the
/// target's own registered [`ZkVerifierConfig`], exactly as every other
/// `CanonicalOperation` in this workspace is reconstructed rather than
/// trusted from caller-supplied data. See
/// `docs/zk-ticket-authorization.md`'s "Grants and proof statement".
///
/// [`CanonicalOperation::canonical_bytes`] is not itself fed through a
/// SNARK-friendly hash — it's the same domain-separated, length-prefixed
/// byte encoding every other operation in this workspace uses. A backend
/// (`orbis-zk-groth16`) is responsible for turning these bytes into
/// whatever field-element representation its own circuit's `grant_hash`
/// public input needs (e.g. hashing then reducing modulo the proof
/// system's scalar field) — this crate stays independent of that choice,
/// per its own module doc comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAuthorizationStatement {
    pub ticket_id: Vec<u8>,
    /// The ticket's own public key `T` (raw, mechanism-specific encoding —
    /// Ed25519 today). Bob signs the redemption request with the matching
    /// private key `t`; this proof never touches that key pair itself,
    /// only binds `T` into what the grant authorizes, so a redemption
    /// signed by a different key pair fails even with an otherwise-valid
    /// proof and grant.
    pub ticket_pubkey: Vec<u8>,
    pub network_id: String,
    pub ring_id: String,
    /// The same scope value the target's registered commitment
    /// (`ZkTicketAuth::owner_secret_commitment`) was computed over. A node
    /// reconstructs this from the live target being redeemed against,
    /// never from the request — see this crate's own module doc comment.
    pub account_scope: Vec<u8>,
    pub config_revision: u64,
    pub operation: ZkTicketOperation,
    /// Unix seconds; redemption is rejected once `now` passes this.
    /// Chosen by Alice when she issues the ticket, not derived. Distinct
    /// from any JWT-specific deadline inside `operation`'s own
    /// restrictions — see `docs/zk-ticket-authorization.md`'s "Ticket
    /// redemption expiry and JWT expiry are separate checks."
    pub redemption_deadline: u64,
    /// Per-grant randomness. Not a security boundary by itself — the
    /// fields above already bind the request to one exact grant — but it
    /// lets a caller that wants extra single-use bookkeeping track
    /// consumed nonces itself. This crate holds no state of its own; see
    /// `orbis_integration_core::SignOperation::nonce`'s doc comment for the
    /// same reasoning in the existing WebAuthn/email mechanisms.
    pub nonce: [u8; 16],
}

impl GrantAuthorizationStatement {
    /// Enforces this crate's own structural bounds — ticket id/public key
    /// sizes, and (via each operation variant's own restrictions)
    /// audience/claim-constraint bounds. Does not and cannot validate
    /// anything about the proof itself; see [`ZkGrantVerifier::verify`].
    pub fn validate(&self) -> Result<()> {
        if self.ticket_id.is_empty() || self.ticket_id.len() > MAX_TICKET_ID_BYTES {
            return Err(ZkTicketError::TicketIdSize {
                actual: self.ticket_id.len(),
                max: MAX_TICKET_ID_BYTES,
            });
        }
        if self.ticket_pubkey.is_empty() || self.ticket_pubkey.len() > MAX_TICKET_PUBLIC_KEY_BYTES {
            return Err(ZkTicketError::TicketPublicKeySize {
                actual: self.ticket_pubkey.len(),
                max: MAX_TICKET_PUBLIC_KEY_BYTES,
            });
        }
        match &self.operation {
            ZkTicketOperation::Sign { restrictions, .. } => restrictions.validate()?,
            ZkTicketOperation::Pre { .. } => {}
        }
        Ok(())
    }

    /// The exact bytes Bob signs with `t` to claim this ticket: this
    /// statement's own canonical encoding, followed by a length-prefixed
    /// binding to the live request's own content
    /// (`request_binding` — see [`ZkTicketEndpoint::request_binding`]'s own
    /// doc comment for why this can't be folded into the statement itself,
    /// bound into the ZK proof, the way every other field here is). Alice
    /// fixes every field of the statement offline, before Bob or his
    /// request exist; `request_binding` is the one piece Bob supplies
    /// fresh, at redemption, which is exactly why it has to be covered by
    /// his live signature rather than her offline proof. Both this crate's
    /// own [`verify_ticket_auth`] and whatever produces `ticket_signature`
    /// (the SDK/WASM layer, not this crate) must compute this identically —
    /// the single source of truth for what `t` actually signs.
    pub fn signing_payload(&self, request_binding: &[u8]) -> Vec<u8> {
        let mut out = self.canonical_bytes();
        write_len_prefixed(&mut out, request_binding);
        out
    }
}

impl CanonicalOperation for GrantAuthorizationStatement {
    /// Canonical, deterministic, domain-separated encoding — see
    /// `orbis_integration_core::SignOperation::canonical_bytes`'s own doc
    /// comment for why every variable-length field is length-prefixed, and
    /// [`write_optional_bytes`] for why an absent optional field can't just
    /// encode as a zero-length one.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ZK_TICKET_GRANT_DOMAIN);
        write_len_prefixed(&mut out, &self.ticket_id);
        write_len_prefixed(&mut out, &self.ticket_pubkey);
        write_len_prefixed(&mut out, self.network_id.as_bytes());
        write_len_prefixed(&mut out, self.ring_id.as_bytes());
        write_len_prefixed(&mut out, &self.account_scope);
        out.extend_from_slice(&self.config_revision.to_be_bytes());
        self.operation.write_canonical(&mut out);
        out.extend_from_slice(&self.redemption_deadline.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }
}

/// Verifies ZK ticket-authorization proofs for one suite. The initial
/// implementation, `Groth16Bls12381Verifier`, lives in the separate
/// `orbis-zk-groth16` crate — see this crate's own module doc comment for
/// why the split exists.
pub trait ZkGrantVerifier: Send + Sync {
    /// The suite this verifier implements. Dispatch on this is explicit
    /// and closed — see [`ZkSuiteId`]'s own doc comment.
    fn suite_id(&self) -> ZkSuiteId;

    /// Structural validation of `config` for this suite: curve/field
    /// match, verifying-key size, and exact public-input arity for the
    /// declared `circuit_version`. Implementors should call
    /// [`ZkVerifierConfig::check_size_bounds`] first, then apply their own
    /// suite-specific checks. Does not (and cannot) prove the owner's
    /// setup ceremony was performed honestly — see
    /// `docs/zk-ticket-authorization.md`'s "Owner setup and artifact
    /// storage" for why that's not needed: a malicious owner setup can
    /// only forge things about objects that owner already controls.
    fn validate_config(&self, config: &ZkVerifierConfig) -> Result<()>;

    /// Verifies `proof` against `statement`, under `config`, the target's
    /// registered `owner_secret_commitment` (`ZkTicketAuth`'s own field of that
    /// name — the `C` the owner committed to at setup time), and
    /// `redemption_tag`.
    ///
    /// `owner_secret_commitment` is passed separately from `config` rather than
    /// folded into it because a [`ZkVerifierConfig`] describes the proof
    /// system/circuit, which an owner can reuse unchanged across objects
    /// with different commitments; both still change together under
    /// `ZkTicketAuth`'s own `revision`.
    ///
    /// `redemption_tag` is **not** reconstructed by the implementor the way
    /// every other public input is — it's supplied by the caller (echoed
    /// from the redemption request, alongside `proof`), because by
    /// construction it's a value only someone who knows the owner's secret
    /// can produce (a backend's circuit binds it to that secret and to
    /// `statement`, e.g. by hashing them together), so the verifier cannot
    /// derive it independently; that's what makes it safe to use as-is.
    /// A successful `verify()` is the caller's license to treat
    /// `redemption_tag` as that proof's own anti-replay key — e.g. as the
    /// `redemption_digest` a `Bulletin::reserve_ticket_spend` call records,
    /// so a second redemption presenting the same tag for the same ticket
    /// is rejected even though it would otherwise re-verify.
    fn verify(
        &self,
        config: &ZkVerifierConfig,
        owner_secret_commitment: &[u8],
        statement: &GrantAuthorizationStatement,
        redemption_tag: &[u8],
        proof: &ZkProof,
    ) -> Result<()>;
}

/// The raw wire-level evidence a ZK ticket redemption carries, independent
/// of any specific endpoint — e.g. the `ZkTicketAssertion` proto message
/// (duplicated per service that accepts one; see `docs/zk-ticket-authorization.md`
/// and this workspace's existing `WebAuthnAssertion`/`EmailAssertion`
/// per-service-duplication convention). `nonce` and `proof`/`ticket_signature`
/// are kept as plain `Vec<u8>` here, converted/validated inside
/// [`verify_ticket_auth`] — same style this workspace's sibling mechanisms
/// (`orbis_webauthn::WebAuthnEvidence`, `orbis_email::EmailEvidence`) use
/// for their own wire evidence types.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ZkTicketEvidence {
    pub ticket_id: Vec<u8>,
    /// The ticket's own public key `T` (raw Ed25519, 32 bytes).
    pub ticket_pubkey: Vec<u8>,
    pub config_revision: u64,
    /// Unix seconds; redemption is rejected once `now` passes this.
    pub redemption_deadline: u64,
    /// Per-grant randomness; must be exactly 16 bytes.
    pub nonce: Vec<u8>,
    pub proof: Vec<u8>,
    /// Caller-supplied anti-replay tag — see [`ZkGrantVerifier::verify`]'s
    /// own doc comment on this field.
    pub redemption_tag: Vec<u8>,
    /// Bob's Ed25519 signature, with `ticket_pubkey`, over
    /// [`GrantAuthorizationStatement::signing_payload`] — proves possession
    /// of the matching private key `t`, not possession of anything else
    /// (e.g. PRE's own reader key — see `docs/zk-ticket-authorization.md`'s
    /// "PRE" section on why both are verified independently), *and* intent
    /// behind this exact live request (see [`ZkTicketEndpoint::request_binding`]).
    pub ticket_signature: Vec<u8>,
}

/// Everything Alice hands Bob out of band to redeem one grant: her
/// offline-fixed statement fields, the proof she generated against them,
/// and the private half (`t`) of the ticket key pair she authorized —
/// everything [`ZkTicketEvidence`] carries except `ticket_signature`
/// itself, which only Bob (holding `t`) can produce, and only once his
/// live request's own content exists to bind (see
/// [`ZkTicketEndpoint::request_binding`]). Nothing here varies between
/// redemption attempts of the same ticket — [`ZkTicket::redeem`] is a pure
/// function of this plus the live request.
///
/// Lives here, not in the SDK or WASM crate, so both share the exact same
/// signing logic — the same "one source of truth" reasoning as this
/// crate's own canonical encoding (see the module doc comment): the
/// browser package wraps this crate's logic rather than reimplementing it.
#[derive(Debug, Clone)]
pub struct ZkTicket {
    pub ticket_id: Vec<u8>,
    /// The ticket's own private key `t` (raw Ed25519 seed, 32 bytes).
    /// Alice generates this fresh per ticket and never keeps a copy —
    /// handing it to Bob *is* what authorizes him, and only him, to
    /// redeem this one grant.
    pub ticket_signing_key: [u8; 32],
    pub network_id: String,
    pub ring_id: String,
    pub config_revision: u64,
    pub redemption_deadline: u64,
    pub nonce: [u8; 16],
    pub proof: Vec<u8>,
    pub redemption_tag: Vec<u8>,
}

impl ZkTicket {
    /// Builds the exact [`GrantAuthorizationStatement`] this ticket's proof
    /// was generated against (`account_scope` reconstructed from `fields`
    /// exactly as a node would — see [`ZkTicketEndpoint::target_object_id`]),
    /// signs its
    /// [`GrantAuthorizationStatement::signing_payload`] with `t`, and
    /// returns the complete [`ZkTicketEvidence`] ready to attach to a
    /// request. Call once per redemption — a single-use ticket has nothing
    /// to gain from calling this twice for the same request, and calling
    /// it for two *different* requests produces two independently-rejected
    /// redemptions once the node-local `TicketSpendCache` sees the first.
    pub fn redeem<E: ZkTicketEndpoint>(
        &self,
        fields: &E::Fields,
        restrictions: E::Restrictions,
    ) -> ZkTicketEvidence {
        use ed25519_dalek::Signer;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&self.ticket_signing_key);
        let ticket_pubkey = signing_key.verifying_key().to_bytes().to_vec();
        let statement = GrantAuthorizationStatement {
            ticket_id: self.ticket_id.clone(),
            ticket_pubkey: ticket_pubkey.clone(),
            network_id: self.network_id.clone(),
            ring_id: self.ring_id.clone(),
            account_scope: E::target_object_id(fields).as_bytes().to_vec(),
            config_revision: self.config_revision,
            operation: E::ticket_operation(fields, restrictions),
            redemption_deadline: self.redemption_deadline,
            nonce: self.nonce,
        };
        let request_binding = E::request_binding(fields);
        let ticket_signature = signing_key
            .sign(&statement.signing_payload(&request_binding))
            .to_bytes()
            .to_vec();
        ZkTicketEvidence {
            ticket_id: self.ticket_id.clone(),
            ticket_pubkey,
            config_revision: self.config_revision,
            redemption_deadline: self.redemption_deadline,
            nonce: self.nonce.to_vec(),
            proof: self.proof.clone(),
            redemption_tag: self.redemption_tag.clone(),
            ticket_signature,
        }
    }

    /// The canonical JSON wire shape for a complete ticket, Alice hands
    /// Bob out of band -- the exact field names `crates/zk-ticket/wasm`'s
    /// `finish_sign_ticket` has always produced (byte fields as lowercase
    /// hex; `proof` nested as its own JSON object rather than hex, since
    /// snarkjs's own proof format already is JSON, and `self.proof` is
    /// that JSON's own serialized bytes -- see [`Self::redeem`]'s doc
    /// comment on where `proof` comes from). One shared conversion, here
    /// rather than duplicated in the WASM crate or any native caller
    /// (an e2e test, a future reference app's backend) that needs to read
    /// a ticket back from JSON -- same "one source of truth" reasoning as
    /// this crate's own canonical statement encoding.
    pub fn to_wire_json(&self) -> serde_json::Value {
        let proof: serde_json::Value =
            serde_json::from_slice(&self.proof).unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "ticket_id_hex": hex::encode(&self.ticket_id),
            "ticket_signing_key_hex": hex::encode(self.ticket_signing_key),
            "network_id": self.network_id,
            "ring_id": self.ring_id,
            "config_revision": self.config_revision,
            "redemption_deadline": self.redemption_deadline,
            "nonce_hex": hex::encode(self.nonce),
            "proof": proof,
            "redemption_tag_hex": hex::encode(&self.redemption_tag),
        })
    }

    /// The inverse of [`Self::to_wire_json`].
    pub fn from_wire_json(v: &serde_json::Value) -> Result<Self> {
        fn str_field<'a>(v: &'a serde_json::Value, name: &str) -> Result<&'a str> {
            v.get(name)
                .and_then(|f| f.as_str())
                .ok_or_else(|| ZkTicketError::InvalidWireJson(format!("missing field: {name}")))
        }
        fn hex_field(v: &serde_json::Value, name: &str) -> Result<Vec<u8>> {
            hex::decode(str_field(v, name)?)
                .map_err(|e| ZkTicketError::InvalidWireJson(format!("{name}: {e}")))
        }
        fn hex_array<const N: usize>(v: &serde_json::Value, name: &str) -> Result<[u8; N]> {
            hex_field(v, name)?
                .try_into()
                .map_err(|_| ZkTicketError::InvalidWireJson(format!("{name} must be {N} bytes")))
        }
        fn u64_field(v: &serde_json::Value, name: &str) -> Result<u64> {
            v.get(name)
                .and_then(|f| f.as_u64())
                .ok_or_else(|| ZkTicketError::InvalidWireJson(format!("missing field: {name}")))
        }
        Ok(ZkTicket {
            ticket_id: hex_field(v, "ticket_id_hex")?,
            ticket_signing_key: hex_array(v, "ticket_signing_key_hex")?,
            network_id: str_field(v, "network_id")?.to_string(),
            ring_id: str_field(v, "ring_id")?.to_string(),
            config_revision: u64_field(v, "config_revision")?,
            redemption_deadline: u64_field(v, "redemption_deadline")?,
            nonce: hex_array(v, "nonce_hex")?,
            proof: serde_json::to_vec(
                v.get("proof")
                    .ok_or_else(|| ZkTicketError::InvalidWireJson("missing field: proof".into()))?,
            )
            .map_err(|e| ZkTicketError::InvalidWireJson(format!("proof: {e}")))?,
            redemption_tag: hex_field(v, "redemption_tag_hex")?,
        })
    }
}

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

/// Extends an endpoint's normal (JWT) authentication shape
/// (`authn::endpoints::EndpointAuth`) with what ZK ticket redemption needs
/// on top. Unlike `orbis_webauthn::WebAuthnEndpoint`/
/// `orbis_email::EmailEndpoint`, this trait supplies only the per-endpoint
/// *shape* — ticket verification itself ([`verify_ticket_auth`]) needs the
/// target's registered [`ZkTicketAuth`] (an async chain/Bulletin read the
/// caller already does elsewhere in its own request pipeline) and a
/// suite-dispatched [`ZkGrantVerifier`], neither of which a purely
/// synchronous per-endpoint trait method could supply — that's why this
/// differs in shape (not spirit) from those two mechanisms' own extension
/// traits. `endpoints/` holds one file per endpoint with that endpoint's
/// `impl ZkTicketEndpoint`, mirroring
/// `authn::endpoints`'/`orbis_webauthn::endpoints`'s own layout.
/// Only Sign and PRE implement this — never `StoreSecretEndpoint`: a
/// ticket redeems an existing grant, it does not authenticate creating one.
pub trait ZkTicketEndpoint: authn::endpoints::EndpointAuth {
    /// This endpoint's operation-specific restrictions type —
    /// [`SignTicketRestrictions`] for Sign, [`PreTicketRestrictions`] for
    /// PRE.
    type Restrictions;

    /// The id of the `KeyDerivation`/`DocumentPayload` this endpoint's
    /// ticket redemption targets — the id the registered [`ZkTicketAuth`]
    /// side-record is looked up under.
    fn target_object_id(fields: &Self::Fields) -> &str;

    /// Builds the typed, endpoint-specific operation this grant must
    /// authorize, from `fields` and the assertion's own restrictions.
    fn ticket_operation(
        fields: &Self::Fields,
        restrictions: Self::Restrictions,
    ) -> ZkTicketOperation;

    /// Builds the claims a ticket-authorized request's synthetic token
    /// carries, from `fields` alone — never checked against anything
    /// beyond what the proof itself already binds, same reasoning as
    /// `WebAuthnEndpoint::claims`.
    fn claims(fields: &Self::Fields) -> Self::Claims;

    /// The live request's own content that Bob's `ticket_signature` must
    /// cover in addition to the statement itself (see
    /// [`GrantAuthorizationStatement::signing_payload`]) — never part of
    /// `ticket_operation`'s result, because that's bound into the ZK proof,
    /// which Alice computes *offline, before this request exists*. Without
    /// this, `ticket_signature` would cover only fields Alice already fixed
    /// in advance, making a valid assertion a static blob replayable
    /// against a *different* request of an observer's choosing — the
    /// request binding closes exactly that gap.
    ///
    /// Sign returns `fields.message_sha256`: nothing else about a Sign
    /// request varies independently of the statement. PRE returns an empty
    /// binding: `ReaderAuthorizationSignature` already binds `object_id`
    /// into its own, pre-existing, ticket-independent challenge (see that
    /// type's own doc comment for the identical substitution attack it was
    /// already built to close), so there is nothing left for a ticket to
    /// additionally bind.
    fn request_binding(fields: &Self::Fields) -> Vec<u8>;
}

/// Everything the caller must resolve itself before calling
/// [`verify_ticket_auth`] — the target's registered configuration (0.5's
/// side-record) plus network/ring context — never trusted from the
/// request, per this crate's own module doc comment.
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

pub mod endpoints;

pub mod restrictions;
pub use restrictions::{check_reader_pubkey_restriction, enforce_sign_ticket_restrictions};

// See `native/mod.rs`'s own module doc comment for why this is the
// crate's one and only `#[cfg(feature = "native")]` boundary.
#[cfg(feature = "native")]
mod native;
#[cfg(feature = "native")]
pub use native::{
    pre_wire, sign_wire,
    spend_cache::{TicketSpendCache, TicketSpendConflict},
    ticket_auth_resolution::{
        verify_ticket_evidence, zk_ticket_auth_from_record, ZkTicketAuthRecordError,
    },
};

/// A present-but-empty field must not encode identically to an absent one,
/// so this writes a presence byte before the length-prefixed bytes rather
/// than treating `None` as a zero-length `Some` — same reasoning as
/// `orbis_integration_core`'s own private helper of the same shape.
fn write_optional_bytes(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => {
            out.push(1);
            write_len_prefixed(out, bytes);
        }
        None => out.push(0),
    }
}

fn write_optional_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zk_ticket_wire_json_round_trips() {
        let ticket = ZkTicket {
            ticket_id: vec![1, 2, 3, 4],
            ticket_signing_key: [9; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            config_revision: 3,
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
            proof: serde_json::json!({"pi_a": [1, 2, 3], "pi_b": "stub"})
                .to_string()
                .into_bytes(),
            redemption_tag: vec![5, 6, 7, 8],
        };
        let wire = ticket.to_wire_json();
        assert_eq!(wire["ticket_id_hex"], "01020304");
        assert_eq!(wire["network_id"], "9000");
        assert_eq!(wire["proof"]["pi_b"], "stub");

        let round_tripped = ZkTicket::from_wire_json(&wire).expect("valid wire JSON");
        assert_eq!(round_tripped.ticket_id, ticket.ticket_id);
        assert_eq!(round_tripped.ticket_signing_key, ticket.ticket_signing_key);
        assert_eq!(round_tripped.network_id, ticket.network_id);
        assert_eq!(round_tripped.ring_id, ticket.ring_id);
        assert_eq!(round_tripped.config_revision, ticket.config_revision);
        assert_eq!(
            round_tripped.redemption_deadline,
            ticket.redemption_deadline
        );
        assert_eq!(round_tripped.nonce, ticket.nonce);
        assert_eq!(round_tripped.redemption_tag, ticket.redemption_tag);
        // `proof` round-trips through JSON re-serialization, not
        // byte-for-byte -- confirm it parses back to the same value rather
        // than requiring identical whitespace/key order.
        let original_proof: serde_json::Value = serde_json::from_slice(&ticket.proof).unwrap();
        let round_tripped_proof: serde_json::Value =
            serde_json::from_slice(&round_tripped.proof).unwrap();
        assert_eq!(original_proof, round_tripped_proof);
    }

    #[test]
    fn zk_ticket_from_wire_json_rejects_missing_field() {
        let wire = serde_json::json!({"ticket_id_hex": "01020304"});
        let err = ZkTicket::from_wire_json(&wire).unwrap_err();
        assert!(matches!(err, ZkTicketError::InvalidWireJson(_)));
    }

    fn sample_sign() -> GrantAuthorizationStatement {
        GrantAuthorizationStatement {
            ticket_id: vec![1, 2, 3],
            ticket_pubkey: vec![9; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            account_scope: vec![4, 5, 6],
            config_revision: 1,
            operation: ZkTicketOperation::Sign {
                derivation_id: "deriv-1".to_string(),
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
            nonce: [7; 16],
        }
    }

    fn sample_pre() -> GrantAuthorizationStatement {
        GrantAuthorizationStatement {
            ticket_id: vec![1, 2, 3],
            ticket_pubkey: vec![9; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            account_scope: vec![4, 5, 6],
            config_revision: 1,
            operation: ZkTicketOperation::Pre {
                object_id: "doc-1".to_string(),
                restrictions: PreTicketRestrictions {
                    allowed_reader_pubkey: None,
                },
            },
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
        }
    }

    #[test]
    fn signing_payload_is_deterministic_and_varies_with_request_binding() {
        let statement = sample_sign();
        assert_eq!(
            statement.signing_payload(b"msg-a"),
            statement.signing_payload(b"msg-a")
        );
        assert_ne!(
            statement.signing_payload(b"msg-a"),
            statement.signing_payload(b"msg-b")
        );
        assert_ne!(statement.signing_payload(b""), statement.canonical_bytes());
    }

    #[test]
    fn canonical_bytes_is_deterministic() {
        assert_eq!(
            sample_sign().canonical_bytes(),
            sample_sign().canonical_bytes()
        );
        assert_eq!(
            sample_pre().canonical_bytes(),
            sample_pre().canonical_bytes()
        );
    }

    #[test]
    fn sign_and_pre_operations_never_collide() {
        // Same ticket/network/ring/scope/revision/deadline/nonce, only the
        // operation variant differs — the tag byte must keep these apart.
        assert_ne!(
            sample_sign().canonical_bytes(),
            sample_pre().canonical_bytes()
        );
    }

    #[test]
    fn differing_ticket_id_or_pubkey_changes_encoding() {
        let base = sample_sign();

        let mut different_id = base.clone();
        different_id.ticket_id = vec![9, 9, 9];
        assert_ne!(base.canonical_bytes(), different_id.canonical_bytes());

        let mut different_pubkey = base.clone();
        different_pubkey.ticket_pubkey = vec![1; 32];
        assert_ne!(base.canonical_bytes(), different_pubkey.canonical_bytes());
    }

    #[test]
    fn differing_network_or_ring_changes_encoding() {
        let base = sample_sign();

        let mut different_network = base.clone();
        different_network.network_id = "9001".to_string();
        assert_ne!(base.canonical_bytes(), different_network.canonical_bytes());

        let mut different_ring = base.clone();
        different_ring.ring_id = "ring-2".to_string();
        assert_ne!(base.canonical_bytes(), different_ring.canonical_bytes());
    }

    #[test]
    fn differing_revision_or_deadline_or_nonce_changes_encoding() {
        let base = sample_sign();

        let mut different_revision = base.clone();
        different_revision.config_revision += 1;
        assert_ne!(base.canonical_bytes(), different_revision.canonical_bytes());

        let mut different_deadline = base.clone();
        different_deadline.redemption_deadline += 1;
        assert_ne!(base.canonical_bytes(), different_deadline.canonical_bytes());

        let mut different_nonce = base.clone();
        different_nonce.nonce = [8; 16];
        assert_ne!(base.canonical_bytes(), different_nonce.canonical_bytes());
    }

    #[test]
    fn differing_target_or_restrictions_changes_encoding() {
        let base = sample_sign();

        let mut different_target = base.clone();
        different_target.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-2".to_string(),
            restrictions: SignTicketRestrictions::default(),
        };
        assert_ne!(base.canonical_bytes(), different_target.canonical_bytes());

        let mut different_audience = base.clone();
        different_audience.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_audience: Some("other.example".to_string()),
                ..SignTicketRestrictions::default()
            },
        };
        assert_ne!(base.canonical_bytes(), different_audience.canonical_bytes());
    }

    #[test]
    fn pre_absent_reader_pubkey_differs_from_present_empty() {
        let absent = sample_pre();
        let mut present_empty = sample_pre();
        present_empty.operation = ZkTicketOperation::Pre {
            object_id: "doc-1".to_string(),
            restrictions: PreTicketRestrictions {
                allowed_reader_pubkey: Some(Vec::new()),
            },
        };
        assert_ne!(absent.canonical_bytes(), present_empty.canonical_bytes());
    }

    #[test]
    fn differing_claim_split_does_not_collide() {
        // Same concatenated bytes across two claim constraints' fields,
        // split differently — length-prefixing must keep these apart.
        let mut a = sample_sign();
        a.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_claims: vec![ClaimConstraint {
                    claim: "AB".to_string(),
                    value: "C".to_string(),
                }],
                ..SignTicketRestrictions::default()
            },
        };
        let mut b = sample_sign();
        b.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_claims: vec![ClaimConstraint {
                    claim: "A".to_string(),
                    value: "BC".to_string(),
                }],
                ..SignTicketRestrictions::default()
            },
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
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

    #[test]
    fn sign_restrictions_reject_oversized_audience_and_too_many_claims() {
        let too_long_audience = SignTicketRestrictions {
            allowed_audience: Some("a".repeat(MAX_AUDIENCE_BYTES + 1)),
            ..SignTicketRestrictions::default()
        };
        assert!(too_long_audience.validate().is_err());

        let too_many_claims = SignTicketRestrictions {
            allowed_claims: (0..MAX_CLAIM_CONSTRAINTS + 1)
                .map(|i| ClaimConstraint {
                    claim: format!("claim-{i}"),
                    value: "v".to_string(),
                })
                .collect(),
            ..SignTicketRestrictions::default()
        };
        assert!(too_many_claims.validate().is_err());

        let claim_too_long = SignTicketRestrictions {
            allowed_claims: vec![ClaimConstraint {
                claim: "a".repeat(MAX_CLAIM_CONSTRAINT_BYTES + 1),
                value: "v".to_string(),
            }],
            ..SignTicketRestrictions::default()
        };
        assert!(claim_too_long.validate().is_err());

        assert!(SignTicketRestrictions::default().validate().is_ok());
    }

    #[test]
    fn grant_validate_rejects_oversized_ticket_id_and_pubkey() {
        let mut too_long_id = sample_sign();
        too_long_id.ticket_id = vec![0u8; MAX_TICKET_ID_BYTES + 1];
        assert!(too_long_id.validate().is_err());

        let mut too_long_pubkey = sample_sign();
        too_long_pubkey.ticket_pubkey = vec![0u8; MAX_TICKET_PUBLIC_KEY_BYTES + 1];
        assert!(too_long_pubkey.validate().is_err());

        assert!(sample_sign().validate().is_ok());
        assert!(sample_pre().validate().is_ok());
    }

    #[test]
    fn grant_validate_propagates_sign_restriction_violations() {
        let mut invalid = sample_sign();
        invalid.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_audience: Some("a".repeat(MAX_AUDIENCE_BYTES + 1)),
                ..SignTicketRestrictions::default()
            },
        };
        assert!(invalid.validate().is_err());
    }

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

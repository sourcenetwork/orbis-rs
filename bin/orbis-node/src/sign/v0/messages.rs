//! Sign Protocol Messages
//!
//! This module defines the message types used for threshold BLS signing
//! protocol communication between nodes over the network.

use crate::reporting::v0::types::{RelayRequestStatement, ReportSigningContext};
use authz::request::ValidWindow;
use bulletin::r#trait::KeyDerivation;
use common::blockchain::orbis::{
    RING_GOVERNANCE_UPDATE_SIGN_DOC_DOMAIN, RING_RESHARE_FINALIZE_SIGN_DOC_DOMAIN,
};
use serde::{Deserialize, Serialize};

/// Domain separator for signed ring reshare bulletin updates.
pub const RING_RESHARE_UPDATE_DOMAIN: &str = RING_RESHARE_FINALIZE_SIGN_DOC_DOMAIN;
/// Domain separator for signed self-governed administrative ring updates.
pub const RING_STATE_UPDATE_DOMAIN: &str = RING_GOVERNANCE_UPDATE_SIGN_DOC_DOMAIN;
/// Domain separator for discarded post-refresh diagnostic signatures.
pub const REFRESH_HEALTH_CHECK_DOMAIN: &str = "orbis-pss-refresh-healthcheck-v1";

/// Payload for the `Policy` variant of [`SignContext`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyContext {
    /// Raw JWT string issued by the caller. `None` when `webauthn_assertion`
    /// is set instead — the two authentication methods are mutually
    /// exclusive for a given request.
    pub token_string: Option<String>,
    /// Passkey-authorized signing evidence, in place of `token_string`.
    /// `None` for the ordinary JWT path. See `sign::v0::webauthn_auth` —
    /// converted once at the service boundary
    /// (`stages::authenticate_sign_request`) and carried unverified from
    /// there on; every peer node independently re-verifies it from these
    /// same raw bytes, never trusting the coordinator's word that it
    /// already passed.
    pub webauthn_assertion: Option<orbis_webauthn::WebAuthnEvidence>,
    /// Email-authorized signing evidence, in place of `token_string` —
    /// same mutual-exclusivity and re-verification notes as
    /// `webauthn_assertion` apply, also with respect to that field. See
    /// `sign::v0::email_auth`.
    pub email_assertion: Option<orbis_email::EmailEvidence>,
    /// ZK-ticket-authorized signing evidence, in place of `token_string` —
    /// same mutual-exclusivity and re-verification notes as
    /// `webauthn_assertion` apply, with one exception: `token_string`/
    /// `webauthn_assertion`/`email_assertion` are *not* necessarily `None`
    /// here. Normally this field's presence means ACP was never run for
    /// this request at all (see
    /// `crate::helpers::auth::resolve_request_auth`'s own doc comment) —
    /// but when the ticket's own registered `ZkTicketAuth.require_ticket_and_acp` is
    /// set, one of those three fields is also required, carries a second,
    /// real identity, and ACP *does* run, against that identity — a peer
    /// resolves it the normal (non-ticket) way, from whichever of
    /// `token_string`/`webauthn_assertion`/`email_assertion` the caller
    /// sent alongside this field, exactly like `coordinator::handlers`'
    /// own `require_ticket_and_acp` branches do. Every peer re-verifies the proof
    /// itself, not a trust claim that ACP already passed — same for the
    /// secondary identity when present. See `orbis_zk_ticket_core::sign_wire`.
    pub zk_ticket_assertion: Option<orbis_zk_ticket_core::sign_wire::SignTicketAssertionEvidence>,
    /// SHA-256 of the message being signed, computed once at stage 1.
    /// FROST's Round 1 (`handle_nonce_request`) has no message bytes of its
    /// own to hash — the JWT path defers message checking to Round 2, but
    /// WebAuthn verification can't: the expected challenge (and so the
    /// signature check itself) depends on this digest, so it has to be
    /// available already in Round 1.
    pub message_sha256: Vec<u8>,
    /// Object ID of the key derivation entry
    pub derivation_id: String,
    /// Optional valid window for time-bounded authz checks
    pub valid_window: Option<ValidWindow>,
    /// Key derivation payload fetched from the bulletin by the coordinator.
    /// Carried here to avoid a redundant bulletin lookup for the coordinator;
    /// peer nodes always re-fetch independently.
    pub key_derivation: KeyDerivation,
    /// The relayer's signed record of this request, so a peer whose ACP re-check fails can attribute
    /// the relaying node via an `unauthorized_request` report. Always set on the live relay path;
    /// `None` only in unit tests that construct the context directly.
    pub relay_statement: Option<RelayRequestStatement>,
    pub relay_signature: Vec<u8>,
}

/// Canonical message signed by the new committee before a reshare bulletin update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingReshareUpdateStatement {
    /// Domain separator, must equal [`RING_RESHARE_UPDATE_DOMAIN`].
    pub domain: String,
    /// DKG/PSS reshare session that produced the new shares.
    pub session_id: u128,
    /// Vera chain ID that will verify the signature.
    pub chain_id: String,
    /// Hex-encoded ring public key. Reshare preserves this key.
    pub ring_pk: String,
    /// Ring ID of the ring being updated.
    pub ring_id: String,
    /// SHA-256 hex of the current ring state (proto-encoded for Vera).
    pub current_ring_sha256: String,
    /// SHA-256 hex of the finalized ring state after reshare.
    pub finalized_ring_sha256: String,
    /// Current payload block-number nonce used for replay protection.
    pub block_number_nonce: u64,
}

/// Payload for reshare-update signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingReshareUpdateContext {
    pub statement: RingReshareUpdateStatement,
}

/// Canonical message signed by a ring's own current committee to authorize
/// one administrative update, once the ring governs itself. Unlike
/// [`RingReshareUpdateStatement`], this binds the *current* committee (ring
/// membership is not changing) and an operator-approved proposal rather than
/// an automatically-announced transition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingStateUpdateStatement {
    /// Domain separator, must equal [`RING_STATE_UPDATE_DOMAIN`].
    pub domain: String,
    /// Vera chain ID that will verify the signature.
    pub chain_id: String,
    /// Hex-encoded ring public key.
    pub ring_pk: String,
    /// Ring ID of the ring being updated.
    pub ring_id: String,
    /// Ring sequence this update was computed against (replay/staleness
    /// protection) -- named to match `RingPayload::block_number_nonce`,
    /// which carries the ring's sequence on the native backend.
    pub block_number_nonce: u64,
    /// Unix seconds after which this statement is no longer valid.
    pub expires_at: u64,
    /// Operator-assigned id for the approved proposal this statement
    /// authorizes -- binds this signing attempt to one local approval
    /// manifest per signer.
    pub proposal_id: String,
    /// The administrative change being authorized, canonically JSON-encoded
    /// (kept as opaque bytes here so this module stays backend-agnostic).
    pub update: Vec<u8>,
}

/// Payload for self-governed administrative update signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingStateUpdateContext {
    pub statement: RingStateUpdateStatement,
}

/// Canonical message signed as a post-refresh smoke test.
///
/// This signature is never posted or persisted. It exists only to prove that at
/// least a threshold subset can sign using the refreshed active public polynomial.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshHealthCheckStatement {
    /// Domain separator, must equal [`REFRESH_HEALTH_CHECK_DOMAIN`].
    pub domain: String,
    /// DKG/PSS refresh session that produced the current refreshed shares.
    pub session_id: u128,
    /// Hex-encoded ring public key. Refresh preserves this key.
    pub ring_pk: String,
    /// SHA-256 hex of the refreshed public polynomial bytes.
    pub public_polynomial_sha256: String,
    /// SHA-256 hex of the canonical sorted peer node key list.
    pub peer_node_keys_sha256: String,
    /// Current ring threshold.
    pub threshold: u32,
    /// Current ring committee size.
    pub total_participants: u32,
}

/// Payload for refresh health-check signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshHealthCheckContext {
    pub statement: RefreshHealthCheckStatement,
}

/// Distinguishes the two signing pathways.
///
/// - `Bulletin`: message is a serialized `BulletinPost`; authorization is its existence on chain.
///   Signs from the root key (no derivation, no metadata).
/// - `Policy`: policy-authorized derivation signing with JWT auth, mirrors the PRE flow.
/// - `RingReshareUpdate`: new-committee signing for an in-place ring bulletin update.
/// - `RefreshHealthCheck`: post-refresh diagnostic signing with no persisted result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignContext {
    /// Message bytes are a serialized `BulletinPost` verified against the chain.
    /// The object ID lets nonce responders resolve and gate the authoritative ring.
    Bulletin { object_id: String },
    /// Policy-authorized signing: JWT token is validated and policy access is checked.
    /// The derivation path is stored on the bulletin in the `KeyDerivation` entry and is
    /// NOT passed by the client — it is fetched from the chain and used directly.
    Policy(Box<PolicyContext>),
    /// Reshare bulletin update signing. Responders validate the announced transition
    /// and sign the canonical statement from the new shares.
    RingReshareUpdate(Box<RingReshareUpdateContext>),
    /// Self-governed administrative ring update signing. Responders
    /// validate the statement against current ring state and their own
    /// local governance-approval manifest before contributing, and sign
    /// from their current (not staged/new) shares.
    RingStateUpdate(Box<RingStateUpdateContext>),
    /// PSS refresh health check. Responders validate the canonical statement
    /// against their staged refreshed bundle and sign only this domain.
    RefreshHealthCheck(Box<RefreshHealthCheckContext>),
    /// MPC fault report. Responders independently validate the report type and
    /// perform any report-specific checks before contributing a signature share.
    Report(Box<ReportSigningContext>),
}

/// Wire message sent from the coordinator to each ring node requesting a nonce commitment
/// (FROST Round 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonceRequest {
    pub request_id: String,
    pub from_node_id: u32,
    /// Serialized ring public key (used to look up DKG share)
    pub ring_pk: Vec<u8>,
    /// Auth context — responder validates auth here before generating the nonce,
    /// so nonces are never burned for unauthorized requests.
    pub context: SignContext,
}

/// Wire message sent from the coordinator to each ring node requesting a signature share.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignRequest {
    pub request_id: String,
    pub from_node_id: u32,
    /// Raw message to sign (will be hashed internally using hash-to-curve)
    pub message: Vec<u8>,
    /// Serialized list of (node_id, commitment_bytes) for FROST; empty for BLS
    pub all_commitments: Vec<u8>,
    /// Signing pathway and auth context
    pub context: SignContext,
}

/// Sign protocol message types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignMessage {
    /// Request from coordinator to ring node for nonce commitments (FROST Round 1)
    NonceRequest(NonceRequest),
    /// Response with nonce commitment (FROST Round 1)
    NonceResponse {
        request_id: String,
        from_node_id: u32,
        /// Serialized NonceCommitment
        nonce_commitment: Vec<u8>,
    },
    /// Request from coordinator to ring node for signing
    SignRequest(SignRequest),
    /// Response from ring node to coordinator with signature share
    SignResponse {
        request_id: String,
        from_node_id: u32,
        /// Serialized signature share
        sig_share: Vec<u8>,
        /// Unix seconds at which the responder produced and signed the response
        /// evidence statement.
        signed_at: u64,
        /// Node-key signature over the canonical Sign response statement.
        response_signature: Vec<u8>,
    },
    /// Error message
    Error { request_id: String, error: String },
}

impl SignMessage {
    /// Get the request ID from any message
    pub fn request_id(&self) -> &str {
        match self {
            SignMessage::NonceRequest(req) => &req.request_id,
            SignMessage::NonceResponse { request_id, .. } => request_id,
            SignMessage::SignRequest(req) => &req.request_id,
            SignMessage::SignResponse { request_id, .. } => request_id,
            SignMessage::Error { request_id, .. } => request_id,
        }
    }

    /// Get the from_node_id for response messages (used for deduplication)
    pub fn sender_node_id(&self) -> Option<u32> {
        match self {
            SignMessage::NonceResponse { from_node_id, .. } => Some(*from_node_id),
            SignMessage::SignResponse { from_node_id, .. } => Some(*from_node_id),
            _ => None,
        }
    }
}

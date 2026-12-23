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
//!
//! Split into one file per concept: `config` (suite id, error type,
//! proof/verifier-config primitives, the registered `ZkTicketAuth`
//! side-record), [`restrictions`] (a grant's own restriction types plus
//! their runtime enforcement), `statement` (the operation+target a
//! grant authorizes and its canonical encoding), `verifier` (the
//! external backend seam), `endpoint` (the per-endpoint shape ticket
//! redemption needs), `ticket` (the wire evidence and the complete
//! ticket Alice hands Bob), `verification` (the complete redemption
//! verification path). Everything is re-exported here so external call
//! sites are unaffected by this split.

mod config;
pub use config::{
    Result, ZkProof, ZkSuiteId, ZkTicketAuth, ZkTicketError, ZkVerifierConfig, MAX_PROOF_BYTES,
    MAX_VERIFYING_KEY_BYTES,
};

pub mod restrictions;
pub use restrictions::{
    check_reader_pubkey_restriction, enforce_sign_ticket_restrictions, ClaimConstraint,
    PreTicketRestrictions, SignTicketRestrictions, MAX_AUDIENCE_BYTES, MAX_CLAIM_CONSTRAINTS,
    MAX_CLAIM_CONSTRAINT_BYTES,
};

mod statement;
pub use statement::{
    GrantAuthorizationStatement, ZkTicketOperation, MAX_TICKET_ID_BYTES,
    MAX_TICKET_PUBLIC_KEY_BYTES, ZK_TICKET_GRANT_DOMAIN,
};

mod verifier;
pub use verifier::ZkGrantVerifier;

mod endpoint;
pub use endpoint::ZkTicketEndpoint;

mod ticket;
pub use ticket::{ZkTicket, ZkTicketEvidence};

mod verification;
pub use verification::{verify_ticket_auth, TicketVerificationContext, ZkTicketAuthError};

pub mod endpoints;

// See `native/mod.rs`'s own module doc comment for why this is the
// crate's one and only `#[cfg(feature = "native")]` boundary.
#[cfg(feature = "native")]
mod native;
#[cfg(feature = "native")]
pub use native::{
    pre_wire, sign_wire,
    spend_cache::{TicketSpendCache, TicketSpendConflict},
    ticket_auth_resolution::{
        target_requires_ticket, verify_ticket_evidence, zk_ticket_auth_from_record,
        TicketAuthResolution, ZkTicketAuthRecordError,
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

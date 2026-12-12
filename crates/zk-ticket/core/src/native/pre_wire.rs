//! Converts PRE's wire-level ZK ticket assertion
//! (`proto::v0::pre::ZkTicketAssertion`) into this crate's shared
//! evidence/restrictions types, and back -- see
//! `crate::native::sign_wire`'s own doc comment for why both directions
//! live together here, shared rather than duplicated between ingress and
//! submission callers.

use crate::{PreTicketRestrictions, ZkTicketEvidence};

/// Everything a PRE request's own policy/dispatch context needs to carry
/// a ticket-authenticated request's evidence from ingress through to every
/// committee member's own independent re-verification -- see Sign's
/// identically-shaped [`crate::native::sign_wire::SignTicketAssertionEvidence`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PreTicketAssertionEvidence {
    pub evidence: ZkTicketEvidence,
    pub restrictions: PreTicketRestrictions,
}

/// Converts the wire-level proto assertion's evidence fields into the
/// shared evidence type. Does not convert `restrictions` -- see
/// [`restrictions_from_proto`].
pub fn evidence_from_proto(assertion: &proto::v0::pre::ZkTicketAssertion) -> ZkTicketEvidence {
    ZkTicketEvidence {
        ticket_id: assertion.ticket_id.clone(),
        ticket_pubkey: assertion.ticket_pubkey.clone(),
        config_revision: assertion.config_revision,
        redemption_deadline: assertion.redemption_deadline,
        nonce: assertion.nonce.clone(),
        proof: assertion.proof.clone(),
        redemption_tag: assertion.redemption_tag.clone(),
        ticket_signature: assertion.ticket_signature.clone(),
    }
}

/// Converts the wire-level proto assertion's `restrictions` field. Absent
/// on the wire (a message field's presence is always optional in proto3)
/// converts to the same all-permissive default
/// [`PreTicketRestrictions::default`] an explicitly-empty one would.
pub fn restrictions_from_proto(
    assertion: &proto::v0::pre::ZkTicketAssertion,
) -> PreTicketRestrictions {
    let Some(restrictions) = assertion.restrictions.as_ref() else {
        return PreTicketRestrictions::default();
    };
    PreTicketRestrictions {
        allowed_reader_pubkey: restrictions.allowed_reader_pubkey.clone(),
    }
}

/// Converts a full wire-level assertion into the bundle a PRE request's
/// own policy/dispatch context carries.
pub fn assertion_evidence_from_proto(
    assertion: &proto::v0::pre::ZkTicketAssertion,
) -> PreTicketAssertionEvidence {
    PreTicketAssertionEvidence {
        evidence: evidence_from_proto(assertion),
        restrictions: restrictions_from_proto(assertion),
    }
}

/// The inverse of [`assertion_evidence_from_proto`] -- see
/// `crate::native::sign_wire::assertion_to_proto`'s own doc comment.
pub fn assertion_to_proto(
    evidence: &ZkTicketEvidence,
    restrictions: &PreTicketRestrictions,
) -> proto::v0::pre::ZkTicketAssertion {
    proto::v0::pre::ZkTicketAssertion {
        ticket_id: evidence.ticket_id.clone(),
        ticket_pubkey: evidence.ticket_pubkey.clone(),
        config_revision: evidence.config_revision,
        redemption_deadline: evidence.redemption_deadline,
        nonce: evidence.nonce.clone(),
        proof: evidence.proof.clone(),
        redemption_tag: evidence.redemption_tag.clone(),
        ticket_signature: evidence.ticket_signature.clone(),
        restrictions: Some(proto::v0::pre::PreTicketRestrictions {
            allowed_reader_pubkey: restrictions.allowed_reader_pubkey.clone(),
        }),
    }
}

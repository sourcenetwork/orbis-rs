//! Converts Sign's wire-level ZK ticket assertion
//! (`proto::v0::sign::ZkTicketAssertion`) into this crate's shared
//! evidence/restrictions types, and back -- the single shared
//! implementation for both directions, used by whichever ingress
//! (`orbis-node`'s own request dispatch) and submission (`orbis-sdk`'s
//! `submit_sign_with_ticket`) sides need it, instead of each
//! hand-maintaining the other's mirror image.

use crate::{ClaimConstraint, SignTicketRestrictions, ZkTicketEvidence};

/// Everything a Sign request's own policy/dispatch context needs to carry
/// a ticket-authenticated request's evidence from ingress through to every
/// committee member's own independent re-verification -- bundled into one
/// field the same way `webauthn_assertion`/`email_assertion` are each one
/// field, rather than two separately-optional ones that could disagree
/// about whether a ticket was presented at all.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignTicketAssertionEvidence {
    pub evidence: ZkTicketEvidence,
    pub restrictions: SignTicketRestrictions,
}

/// Converts the wire-level proto assertion's evidence fields into the
/// shared evidence type. Does not convert `restrictions` -- see
/// [`restrictions_from_proto`].
pub fn evidence_from_proto(assertion: &proto::v0::sign::ZkTicketAssertion) -> ZkTicketEvidence {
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
/// [`SignTicketRestrictions::default`] an explicitly-empty one would.
pub fn restrictions_from_proto(
    assertion: &proto::v0::sign::ZkTicketAssertion,
) -> SignTicketRestrictions {
    let Some(restrictions) = assertion.restrictions.as_ref() else {
        return SignTicketRestrictions::default();
    };
    SignTicketRestrictions {
        allowed_audience: restrictions.allowed_audience.clone(),
        allowed_claims: restrictions
            .allowed_claims
            .iter()
            .map(|c| ClaimConstraint {
                claim: c.claim.clone(),
                value: c.value.clone(),
            })
            .collect(),
        max_jwt_lifetime_secs: restrictions.max_jwt_lifetime_secs,
        absolute_jwt_deadline: restrictions.absolute_jwt_deadline,
    }
}

/// Converts a full wire-level assertion into the bundle a Sign request's
/// own policy/dispatch context carries.
pub fn assertion_evidence_from_proto(
    assertion: &proto::v0::sign::ZkTicketAssertion,
) -> SignTicketAssertionEvidence {
    SignTicketAssertionEvidence {
        evidence: evidence_from_proto(assertion),
        restrictions: restrictions_from_proto(assertion),
    }
}

/// The inverse of [`assertion_evidence_from_proto`]: builds the wire-level
/// proto assertion a ticket redemption submits, from the evidence
/// [`crate::ZkTicket::redeem`] produced plus the restrictions it was
/// redeemed with. The one place a client (`orbis-sdk`'s
/// `submit_sign_with_ticket`) needs to go from this crate's types to the
/// wire, mirroring [`assertion_evidence_from_proto`]'s own reverse
/// direction exactly, field for field.
pub fn assertion_to_proto(
    evidence: &ZkTicketEvidence,
    restrictions: &SignTicketRestrictions,
) -> proto::v0::sign::ZkTicketAssertion {
    proto::v0::sign::ZkTicketAssertion {
        ticket_id: evidence.ticket_id.clone(),
        ticket_pubkey: evidence.ticket_pubkey.clone(),
        config_revision: evidence.config_revision,
        redemption_deadline: evidence.redemption_deadline,
        nonce: evidence.nonce.clone(),
        proof: evidence.proof.clone(),
        redemption_tag: evidence.redemption_tag.clone(),
        ticket_signature: evidence.ticket_signature.clone(),
        restrictions: Some(proto::v0::sign::SignTicketRestrictions {
            allowed_audience: restrictions.allowed_audience.clone(),
            allowed_claims: restrictions
                .allowed_claims
                .iter()
                .map(|c| proto::v0::sign::ZkTicketClaimConstraint {
                    claim: c.claim.clone(),
                    value: c.value.clone(),
                })
                .collect(),
            max_jwt_lifetime_secs: restrictions.max_jwt_lifetime_secs,
            absolute_jwt_deadline: restrictions.absolute_jwt_deadline,
        }),
    }
}

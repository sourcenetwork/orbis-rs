//! Converts Sign's wire-level ZK ticket assertion into the shared
//! evidence/restrictions types. Authentication itself is dispatched
//! generically — see `authn::endpoints::sign::SignEndpoint` and
//! `crate::helpers::auth::resolve_request_auth`, called directly from
//! `sign::v0::service::stages`.

use orbis_zk_ticket_core::{ClaimConstraint, SignTicketRestrictions, ZkTicketEvidence};
use serde::{Deserialize, Serialize};

/// Everything [`crate::sign::v0::messages::PolicyContext`] needs to carry a
/// ticket-authenticated request's evidence from stage 1 through to every
/// committee member's own independent Round 1 re-verification — bundled
/// into one field the same way `webauthn_assertion`/`email_assertion` are
/// each one field, rather than two separately-optional ones that could
/// disagree about whether a ticket was presented at all.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ZkTicketAssertionEvidence {
    pub(crate) evidence: ZkTicketEvidence,
    pub(crate) restrictions: SignTicketRestrictions,
}

/// Converts the wire-level proto assertion's evidence fields into the
/// shared evidence type carried through
/// [`crate::sign::v0::messages::PolicyContext`]. Does not convert
/// `restrictions` — see [`restrictions_from_proto`].
pub(crate) fn evidence_from_proto(
    assertion: &proto::v0::sign::ZkTicketAssertion,
) -> ZkTicketEvidence {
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
pub(crate) fn restrictions_from_proto(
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

/// Converts a full wire-level assertion into the bundle
/// [`crate::sign::v0::messages::PolicyContext`] carries.
pub(crate) fn assertion_evidence_from_proto(
    assertion: &proto::v0::sign::ZkTicketAssertion,
) -> ZkTicketAssertionEvidence {
    ZkTicketAssertionEvidence {
        evidence: evidence_from_proto(assertion),
        restrictions: restrictions_from_proto(assertion),
    }
}

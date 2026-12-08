//! Converts PRE's wire-level ZK ticket assertion into the shared
//! evidence/restrictions types. Authentication itself is dispatched
//! generically — see `authn::endpoints::pre::PreEndpoint` and
//! `crate::helpers::auth::resolve_request_auth`, called directly from
//! `pre::v0::service::stages`.

use orbis_zk_ticket_core::{PreTicketRestrictions, ZkTicketEvidence};
use serde::{Deserialize, Serialize};

/// Everything [`crate::pre::v0::messages::PreRequestContext`] needs to
/// carry a ticket-authenticated request's evidence from stage 1 through to
/// every committee member's own independent re-verification — see Sign's
/// identically-shaped [`crate::sign::v0::zk_ticket_auth::ZkTicketAssertionEvidence`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ZkTicketAssertionEvidence {
    pub(crate) evidence: ZkTicketEvidence,
    pub(crate) restrictions: PreTicketRestrictions,
}

/// Converts the wire-level proto assertion's evidence fields into the
/// shared evidence type carried through
/// [`crate::pre::v0::messages::PreRequestContext`]. Does not convert
/// `restrictions` — see [`restrictions_from_proto`].
pub(crate) fn evidence_from_proto(
    assertion: &proto::v0::pre::ZkTicketAssertion,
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
/// [`PreTicketRestrictions::default`] an explicitly-empty one would.
pub(crate) fn restrictions_from_proto(
    assertion: &proto::v0::pre::ZkTicketAssertion,
) -> PreTicketRestrictions {
    let Some(restrictions) = assertion.restrictions.as_ref() else {
        return PreTicketRestrictions::default();
    };
    PreTicketRestrictions {
        allowed_reader_pubkey: restrictions.allowed_reader_pubkey.clone(),
    }
}

/// Converts a full wire-level assertion into the bundle
/// [`crate::pre::v0::messages::PreRequestContext`] carries.
pub(crate) fn assertion_evidence_from_proto(
    assertion: &proto::v0::pre::ZkTicketAssertion,
) -> ZkTicketAssertionEvidence {
    ZkTicketAssertionEvidence {
        evidence: evidence_from_proto(assertion),
        restrictions: restrictions_from_proto(assertion),
    }
}

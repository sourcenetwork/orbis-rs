//! Sign's [`super::super::ZkTicketEndpoint`] shape.

use crate::{SignTicketRestrictions, ZkTicketEndpoint, ZkTicketOperation};
use authn::endpoints::sign::{SignClaims, SignEndpoint, SignFields};

impl ZkTicketEndpoint for SignEndpoint {
    type Restrictions = SignTicketRestrictions;

    fn target_object_id(fields: &SignFields) -> &str {
        &fields.derivation_id
    }

    fn ticket_operation(
        fields: &SignFields,
        restrictions: SignTicketRestrictions,
    ) -> ZkTicketOperation {
        ZkTicketOperation::Sign {
            derivation_id: fields.derivation_id.clone(),
            restrictions,
        }
    }

    fn claims(fields: &SignFields) -> SignClaims {
        SignClaims {
            derivation_id: fields.derivation_id.clone(),
            message_sha256: fields.message_sha256.clone(),
        }
    }

    fn request_binding(fields: &SignFields) -> Vec<u8> {
        fields.message_sha256.clone()
    }
}

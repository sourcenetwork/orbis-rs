//! PRE's [`super::super::ZkTicketEndpoint`] shape.

use crate::{PreTicketRestrictions, ZkTicketEndpoint, ZkTicketOperation};
use authn::endpoints::pre::{PreClaims, PreEndpoint, PreFields};

impl ZkTicketEndpoint for PreEndpoint {
    type Restrictions = PreTicketRestrictions;

    fn target_object_id(fields: &PreFields) -> &str {
        &fields.object_id
    }

    fn ticket_operation(
        fields: &PreFields,
        restrictions: PreTicketRestrictions,
    ) -> ZkTicketOperation {
        ZkTicketOperation::Pre {
            object_id: fields.object_id.clone(),
            restrictions,
        }
    }

    fn claims(fields: &PreFields) -> PreClaims {
        PreClaims {
            rdr_pk: fields.rdr_pk.clone(),
            object_id: fields.object_id.clone(),
            derivation: fields.derivation.clone(),
            salt: fields.salt.clone(),
        }
    }

    fn request_binding(_fields: &PreFields) -> Vec<u8> {
        // Already bound by `ReaderAuthorizationSignature`'s own, pre-existing
        // challenge — see `ZkTicketEndpoint::request_binding`'s doc comment.
        Vec::new()
    }
}

//! The per-endpoint shape ZK ticket redemption needs on top of an
//! endpoint's normal (JWT) authentication shape. See the crate-level doc
//! comment for the overall design.

use crate::ZkTicketOperation;

/// Extends an endpoint's normal (JWT) authentication shape
/// (`authn::endpoints::EndpointAuth`) with what ZK ticket redemption needs
/// on top. Unlike `orbis_webauthn::WebAuthnEndpoint`/
/// `orbis_email::EmailEndpoint`, this trait supplies only the per-endpoint
/// *shape* — ticket verification itself ([`crate::verify_ticket_auth`])
/// needs the target's registered [`crate::ZkTicketAuth`] (an async
/// chain/Bulletin read the caller already does elsewhere in its own
/// request pipeline) and a suite-dispatched [`crate::ZkGrantVerifier`],
/// neither of which a purely synchronous per-endpoint trait method could
/// supply — that's why this differs in shape (not spirit) from those two
/// mechanisms' own extension traits. `endpoints/` holds one file per
/// endpoint with that endpoint's `impl ZkTicketEndpoint`, mirroring
/// `authn::endpoints`'/`orbis_webauthn::endpoints`'s own layout.
/// Only Sign and PRE implement this — never `StoreSecretEndpoint`: a
/// ticket redeems an existing grant, it does not authenticate creating one.
pub trait ZkTicketEndpoint: authn::endpoints::EndpointAuth {
    /// This endpoint's operation-specific restrictions type —
    /// [`crate::SignTicketRestrictions`] for Sign, [`crate::PreTicketRestrictions`]
    /// for PRE.
    type Restrictions;

    /// The id of the `KeyDerivation`/`DocumentPayload` this endpoint's
    /// ticket redemption targets — the id the registered
    /// [`crate::ZkTicketAuth`] side-record is looked up under.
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
    /// [`crate::GrantAuthorizationStatement::signing_payload`]) — never
    /// part of `ticket_operation`'s result, because that's bound into the
    /// ZK proof, which Alice computes *offline, before this request
    /// exists*. Without this, `ticket_signature` would cover only fields
    /// Alice already fixed in advance, making a valid assertion a static
    /// blob replayable against a *different* request of an observer's
    /// choosing — the request binding closes exactly that gap.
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

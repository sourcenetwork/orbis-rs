//! One file per endpoint, each implementing [`super::ZkTicketEndpoint`]
//! for that endpoint's marker type from `authn::endpoints` — mirroring
//! that module's own one-file-per-endpoint layout (and
//! `orbis_webauthn::endpoints`'s/`orbis_email::endpoints`'s identical
//! choice to implement a foreign trait for a foreign type here rather
//! than in `authn` itself, for the same orphan-rule reason those modules'
//! own doc comments explain). Only Sign and PRE — never
//! `store_secret`, see [`super::ZkTicketEndpoint`]'s own doc comment.

mod pre;
mod sign;

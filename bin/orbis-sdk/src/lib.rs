//! Client SDK for integrating external applications with an Orbis ring:
//! Sign (threshold signing), PRE (proxy re-encryption / decrypt), and
//! StoreSecret (posting a locally-encrypted document), plus the local
//! cryptography and identity helpers those flows need.
//!
//! This crate never assumes how a caller creates or stores its secrets.
//! Long-lived identity keys are accepted through traits
//! ([`ChainIdentity`], [`JwtIdentitySigner`]) — a caller with its own key
//! custody (HSM, KMS, OS keychain) implements one directly and this crate
//! never receives, generates, or persists the private key itself. The one
//! exception is PRE's ephemeral reader keypair, which is deliberately
//! *not* behind either trait: it's protocol scaffolding generated fresh
//! per request, not a caller-owned credential — see [`pre::PendingPre`]'s
//! own doc comment.
//!
//! Authorization evidence comes in three shapes:
//! - A JWT, self-signed by a [`JwtIdentitySigner`] — `submit_*_with_jwt`.
//! - Evidence from an external authentication mechanism (WebAuthn today,
//!   via the `webauthn` feature; email/DKIM via the `email` feature),
//!   produced against an exact challenge via
//!   `orbis_integration_core::ChallengeEvidence` — `build_*_challenge` +
//!   `submit_*_with_evidence`.
//! - A ZK ticket redemption (via the `zk-ticket` feature), authenticating
//!   one single-use grant rather than a persistent identity — no
//!   node-issued challenge to build ahead of time, so this is one call,
//!   `submit_sign_with_ticket`, not a build/submit pair. See
//!   [`orbis_zk_ticket_core::ZkTicket`]'s own doc comment for what the
//!   caller must already hold before calling it, and
//!   `docs/zk-ticket-authorization.md` for the full design.
//!
//! Everything here talks to one orbis-node endpoint through an
//! [`OrbisClient`].

mod bulletin;
mod client;
mod crypto;
mod dkg;
mod error;
#[cfg(any(feature = "webauthn", feature = "email"))]
mod evidence;
mod governance;
mod identity;
mod jwt;
mod pre;
mod query;
mod sign;
mod store_secret;

pub use ::bulletin::r#trait::{
    BulletinKind, BulletinWriteKind, ZkTicketAuthPayload, ZkTicketAuthRecord,
};
pub use bulletin::{
    add_bulletin_collaborator, create_bulletin_post, list_bulletin_posts, post_key_derivation,
    read_bulletin_post, read_zk_ticket_auth, register_bulletin_namespace, retire_zk_ticket_auth,
    set_zk_ticket_auth,
};
pub use client::OrbisClient;
pub use common::blockchain::ChainConfig;
pub use crypto::{
    encrypt_secret, generate_pet_tag, prepare_secret, prove_pet_tag_knowledge, PreparedPetTag,
    PreparedSecret,
};
pub use dkg::DkgResult;
pub use error::{Result, SdkError};
#[cfg(any(feature = "webauthn", feature = "email"))]
pub use evidence::{ChallengeEvidence, WireEvidence};
pub use governance::{GovernanceApprovalManifest, GOVERNANCE_MANIFEST_SCHEMA_VERSION};
#[cfg(feature = "email")]
pub use identity::email_issuer_did;
pub use identity::{
    derive_signer_did, reader_did_from_seed, secp256k1_pubkey_to_did, ChainIdentity,
    InMemoryChainIdentity, InMemoryEd25519Signer, JwtIdentitySigner,
};
#[cfg(feature = "zk-ticket")]
pub use orbis_zk_ticket_core::{
    ClaimConstraint, PreTicketRestrictions, SignTicketRestrictions, ZkTicket,
};
pub use pre::{build_pre_challenge, retrieve_pre, PendingPre, PendingPreRetrieval};
pub use query::NodeInfoResult;
pub use sign::{build_sign_challenge, PendingSign, SignResult};
pub use store_secret::StoreSecretResult;

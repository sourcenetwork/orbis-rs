mod did_key;

pub mod endpoints;
pub mod error;
// Everything native-only (needs `ring` -- no `wasm32-unknown-unknown`
// support, it shells out to a C compiler -- or `tonic`, and so
// `tokio`/`mio`, also unavailable there) lives in this one module, so
// this is the crate's single `#[cfg(feature = "native")]` boundary: the
// module declaration and its matching re-export below, nowhere else --
// see `native`'s own doc comment in `Cargo.toml`.
#[cfg(feature = "native")]
pub mod jwt_builder;
#[cfg(feature = "native")]
pub use jwt_builder::{
    add_auth_header, create_authenticated_request, extract_bearer_token, resolve_jwt_did,
    JwtSigner, TokenMetadata,
};

use error::{AuthNError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests;

/// Base JWT claims that are always present and validated.
/// Custom claims are flattened into the same JSON object.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BearerToken<T = ()> {
    /// DID URI of the issuer (e.g., did:key:z6Mk...)
    #[serde(rename = "iss")]
    pub issuer_id: String,
    /// Actor delegated by a configured trusted relay.
    #[serde(rename = "sub", skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    /// Issued at timestamp (Unix epoch seconds)
    #[serde(rename = "iat")]
    pub issued_time: u64,
    /// Expiration timestamp (Unix epoch seconds)
    #[serde(rename = "exp")]
    pub expiration_time: u64,
    /// Not-before timestamp (Unix epoch seconds); token is invalid before this time
    #[serde(rename = "nbf", skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    /// Unique token id. A random 128-bit value emitted by [`jwt_builder::JwtSigner`];
    /// lets a verifier enforce single use (reject a token it has already accepted).
    /// `resolve_jwt_did` only parses it through — replay enforcement is the caller's
    /// (see `orbis-node`'s `JtiReplayGuard`). Empty means a token minted before this
    /// field existed.
    #[serde(rename = "jti", default, skip_serializing_if = "String::is_empty")]
    pub jwt_id: String,
    /// Custom claims specific to the endpoint
    #[serde(flatten)]
    pub claims: T,
}

/// Returns the actor represented by a verified token.
pub fn resolve_actor_id<'a, T>(
    token: &'a BearerToken<T>,
    trusted_relay_issuers: &[String],
) -> Result<&'a str> {
    let Some(subject_id) = token.subject_id.as_deref() else {
        return Ok(&token.issuer_id);
    };
    if !trusted_relay_issuers.contains(&token.issuer_id) {
        return Err(AuthNError::Unauthorized(
            "token issuer is not allowed to delegate an actor".to_string(),
        ));
    }
    let mut parts = subject_id.splitn(3, ':');
    let valid_did = parts.next() == Some("did")
        && parts.next().is_some_and(|method| {
            !method.is_empty()
                && method
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        && parts
            .next()
            .is_some_and(|identifier| !identifier.is_empty());
    if subject_id.len() > 255
        || !valid_did
        || subject_id
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(AuthNError::Unauthorized(
            "delegated actor must be a valid DID".to_string(),
        ));
    }
    Ok(subject_id)
}

/// Validates a relay issuer DID accepted by the JWT verifier.
pub fn validate_relay_issuer(issuer_id: &str) -> Result<()> {
    did_key::ed25519_public_key(issuer_id)?;

    Ok(())
}

/// Decodes a P-256 public key from a `did:key:z...` issuer DID.
///
/// Used by WebAuthn-authenticated requests, where a passkey's own credential
/// public key *is* the identity ACP grants/revokes directly — there is no
/// separate enrollment registry to resolve through.
pub fn p256_public_key_from_did(did: &str) -> Result<[u8; 33]> {
    did_key::p256_public_key(did)
}

/// Encodes a compressed SEC1 P-256 public key as the `did:key` identity it
/// stands for. The inverse of [`p256_public_key_from_did`].
pub fn did_from_p256_public_key(compressed_pubkey: &[u8; 33]) -> String {
    did_key::encode_p256_did(compressed_pubkey)
}

/// Encodes a verified email address as the `did:emailhash:` identity ACP
/// grants/revokes for it — a lowercase SHA-256 hex digest of the address,
/// trimmed and lowercased first so the identity is stable regardless of
/// case or surrounding whitespace. Not a real decoded key, unlike
/// [`did_from_p256_public_key`]: this is its own dedicated DID method (see
/// the `orbis-email` crate's own `verify_email_message`/`build_token` for
/// why — the single place that independently derives the address this
/// hashes, and the only thing that should ever call this with a value it
/// hasn't itself verified via DKIM).
///
/// The single source of truth for this identity scheme — every other
/// place that needs to compute or preview it (the SDK, `cli-tool`,
/// `orbis-node`'s own Docker e2e test fixtures) calls this instead of
/// re-deriving the formula.
pub fn did_from_email_address(address: &str) -> String {
    let normalized = address.trim().to_lowercase();
    format!(
        "did:emailhash:{}",
        hex::encode(Sha256::digest(normalized.as_bytes()))
    )
}

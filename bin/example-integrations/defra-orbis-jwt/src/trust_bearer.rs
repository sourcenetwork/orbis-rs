//! A short-lived bearer credential for reaching trust-api's native
//! `/vera/v1/orbis/sign` route — see trust-api's
//! `docs/native-deployment.md` ("Route scope") for that route itself.
//!
//! Unlike `passkey-sign`'s own `trust_bearer.rs`, this needs no separate,
//! throwaway identity: that route resolves the caller's authenticated
//! actor straight from this bearer's own `iss`, and Trust forwards a
//! relay-minted JWT naming that exact actor as `sub` to the node's ACP
//! check — so the bearer has to be signed by the same key [`grant`] gave
//! ACP `signer` access to, not an unrelated one. [`sign`] reuses the same
//! `InMemoryEd25519Signer` it already built for that agent.
//!
//! Matches trust-api's `internal/jws/bearer_token.go`'s `CreateJWS` shape
//! byte for byte (`{"alg":"EdDSA","typ":"JWT"}`, `{iss, iat, exp}`),
//! verified with the standard `jwx` JWS library on that side.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use orbis_sdk::JwtIdentitySigner;
use std::time::{SystemTime, UNIX_EPOCH};

/// A fresh bearer JWS, signed by `signer`, valid for 5 minutes — comfortably
/// under Trust's own TTL ceiling (`maxBearerTokenTTL` in
/// `internal/middleware/auth.go`, ~11 minutes) and ample for one Sign round
/// trip. Minted fresh per call rather than cached.
pub fn bearer_token(signer: &impl JwtIdentitySigner) -> String {
    #[derive(serde::Serialize)]
    struct Claims<'a> {
        iss: &'a str,
        iat: i64,
        exp: i64,
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_secs() as i64;
    let claims = Claims {
        iss: signer.did(),
        iat: now,
        exp: now + 300,
    };
    let header = br#"{"alg":"EdDSA","typ":"JWT"}"#;
    let payload = serde_json::to_vec(&claims).expect("claims always serialize");
    let signing_input = format!("{}.{}", b64(header), b64(&payload));
    let signature = signer.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64(&signature))
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

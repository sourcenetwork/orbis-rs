//! A self-signed bearer credential for reaching trust-api's native
//! Sign/PRE passthrough instead of an orbis-node endpoint directly — see
//! trust-api's `docs/native-deployment.md` ("Route scope") for the
//! passthrough itself, mounted at the node's own canonical
//! `orbis.v0.sign.SignService`/`orbis.v0.pre.PreService` paths.
//!
//! Trust's `HTTPAuthMiddleware` requires *some* credential on every
//! request before forwarding it anywhere — this bearer exists only to
//! satisfy that gate, never consulted for the on-chain/node-side
//! authorization decision itself: the ticket evidence already in the
//! request body remains the node's complete authorization, exactly as
//! `orbis_sdk::OrbisClient::submit_sign_with_evidence_and_jwt`'s own doc
//! comment describes. Trust's bearer-signature check
//! (`middleware.verifyBearerTokenSignature`) is a pure local ES256K
//! signature check against the DID's own self-certifying public key — no
//! registration, no on-chain lookup, no OpenPubkey involvement — so a
//! fresh, ad hoc secp256k1 keypair generated at this process's own
//! startup is exactly as good as any other syntactically valid
//! `did:key:`-style secp256k1 DID.
//!
//! Matches `bin/orbis-node/src/tests/e2e/trust_gateway.rs`'s own
//! `mint_bearer_jws` byte for byte — see that module's doc comment for how
//! this exact shape (ES256K JWS, `CreateSigningInput`/
//! `CreateJWSFromSignature` in `internal/jws/bearer_token.go`) was verified
//! against a real vector captured from trust-api's own
//! `auth.BearerTokenGenerator`.

use base64::Engine as _;
use k256::ecdsa::{signature::Signer, Signature, SigningKey as Secp256k1SigningKey};
use std::time::{SystemTime, UNIX_EPOCH};

/// A self-signed Trust-gateway identity, generated once per process.
pub struct TrustIdentity {
    signing_key: Secp256k1SigningKey,
    issuer_did: String,
}

impl TrustIdentity {
    pub fn generate() -> Self {
        let secret_bytes: [u8; 32] = rand::random();
        let signing_key =
            Secp256k1SigningKey::from_slice(&secret_bytes).expect("valid secp256k1 scalar");
        let issuer_did = vera_crypto::secp256k1::did_from_secp256k1_pubkey(
            signing_key.verifying_key().to_sec1_bytes().as_ref(),
        )
        .expect("derive did:key from secp256k1 pubkey");
        Self {
            signing_key,
            issuer_did,
        }
    }

    /// A fresh, short-lived bearer JWS (10-minute window, matching
    /// `jws.DefaultExpirationTime`) — minted fresh per call rather than
    /// cached, same as `trust_gateway.rs`'s own `bearer_token` method.
    pub fn bearer_token(&self) -> String {
        #[derive(serde::Serialize)]
        struct Claims<'a> {
            iss: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            authorized_account: &'a str,
            iat: i64,
            exp: i64,
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = Claims {
            iss: &self.issuer_did,
            authorized_account: "",
            iat: now,
            exp: now + 600,
        };
        let header = br#"{"alg":"ES256K","typ":"JWT"}"#;
        let payload = serde_json::to_vec(&claims).unwrap();
        let signing_input = format!("{}.{}", b64(header), b64(&payload));
        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64(&signature.to_bytes()))
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

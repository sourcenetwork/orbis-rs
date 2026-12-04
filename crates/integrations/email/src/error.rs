//! Error types for [`crate::verify_email_message`] (wire-level/DKIM checks)
//! and [`crate::verify_and_build_token`]/[`crate::verify_endpoint_auth`]
//! (the higher-level authentication path built on top of it).

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed RFC 5322 message")]
    MalformedMessage,
    #[error("message carries no DKIM-Signature header")]
    NoSignature,
    #[error("no DKIM signature both verified and aligned with the From: domain")]
    NoAlignedPassingSignature,
    #[error("the expected operation's challenge text was not found in the message body")]
    TextNotFound,
    #[error("claimed_address did not match the DKIM-verified From address")]
    ClaimedAddressMismatch,
    #[error(
        "message is signed by a domain/selector not present in the pinned key set; \
         pinned-key mode never falls back to live DNS"
    )]
    UnpinnedSigningKey,
    #[error(
        "DKIM signer {selector}._domainkey.{domain} did not resolve with a secure DNSSEC chain"
    )]
    DnssecValidationFailed { domain: String, selector: String },
    #[error(
        "message carries {count} DKIM-Signature header(s), more than the {limit} this node \
         will resolve per message"
    )]
    TooManySignatures { count: usize, limit: usize },
    #[error("DKIM key resolution for this message exceeded its {limit_secs}s budget")]
    DnssecResolutionTimedOut { limit_secs: u64 },
}

#[derive(Debug, thiserror::Error)]
pub enum EmailAuthError {
    #[error("email-authorized requests are not configured on this node")]
    NotConfigured,
    #[error("email evidence has expired")]
    Expired,
    #[error("email evidence's validity period exceeds the maximum this node allows")]
    LifetimeTooLong,
    #[error("email evidence nonce must be 16 bytes")]
    InvalidNonce,
    #[error("email verification failed: {0}")]
    Verification(#[from] VerifyError),
}

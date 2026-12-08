use authn::{resolve_actor_id, BearerToken};
use authz::request::ValidWindow;
use orbis_email::EmailEvidence;
use orbis_webauthn::WebAuthnEvidence;
use orbis_zk_ticket_core::{TicketVerificationContext, ZkGrantVerifier, ZkTicketEvidence};
use std::time::{SystemTime, UNIX_EPOCH};

/// Return the current time as seconds since the Unix epoch.
///
/// Returns an error string on the (essentially impossible) case where the
/// system clock is set before the epoch.
pub fn current_unix_time() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("Failed to get timestamp: {}", e))
}

pub fn request_actor<C>(
    token: &BearerToken<C>,
    trusted_relay_issuers: Option<&[String]>,
) -> Result<String, String> {
    resolve_actor_id(token, trusted_relay_issuers.unwrap_or_default())
        .map(str::to_string)
        .map_err(|error| error.to_string())
}

/// Convert a client-supplied optional timestamp range (PRE's and Sign's
/// generated `TimestampRange` are distinct wire types with the same two
/// `u64` fields) into the `authz::request::ValidWindow` used for ACP checks.
pub fn client_valid_window(range: Option<(u64, u64)>) -> Option<ValidWindow> {
    range.map(|(start, end)| ValidWindow { start, end })
}

/// The one place in this codebase that decides which authentication
/// mechanism applies to a request: the normal JWT path
/// (`authn::endpoints::resolve_jwt_auth`), or — if the request carries
/// WebAuthn or email evidence instead — that mechanism's own verifier
/// (`orbis_webauthn::verify_endpoint_auth` / `orbis_email::verify_endpoint_auth`).
/// All three are mutually exclusive; WebAuthn takes priority over email,
/// which takes priority over the bearer token, and neither evidence kind
/// ever falls through to inspect it. That exclusivity is a convention
/// enforced only here, never on the wire — `StartPreRequest`/
/// `StartSignRequest`/`StoreSecretRequest` carry `webauthn_assertion` and
/// `email_assertion` as two independent `optional` proto fields, not a
/// `oneof`, so nothing stops a caller from setting both (or all three,
/// alongside an Authorization header) at once. If it does: whichever
/// lower-priority evidence loses isn't just deprioritized, it's never
/// validated at all — a malformed or garbage email/JWT value sent
/// alongside valid WebAuthn evidence has no effect, good or bad. And
/// there's no fallback between mechanisms: if the winning evidence fails
/// verification, the request fails outright, even if a lower-priority one
/// would have succeeded on its own. A JWT is additionally never even
/// extracted from the request once either evidence type is present at
/// all — see each service's own `stages.rs` (`has_evidence`), upstream of
/// this function.
///
/// This lives in `orbis-node`, not in `authn`, `orbis-webauthn`, or
/// `orbis-email`, deliberately: none of those crates can know about each
/// other (see `authn::endpoints`'s own doc comment for the dependency
/// direction), so the only place that can decide "try JWT, then try
/// WebAuthn, then try email" is a caller that depends on all three. A
/// future authentication mechanism that applies to *every* endpoint using
/// this function (as WebAuthn/email do — Sign, PRE, and StoreSecret all
/// call this) is added here the same way — one more optional evidence
/// parameter and branch — never by reaching into an existing mechanism's
/// crate to extend its dispatch, since none has any to extend. ZK ticket
/// redemption does *not* get added here, despite being a fourth
/// authentication mechanism: it applies only to Sign and PRE (never
/// StoreSecret — see the implementation plan's 0.7/0.8), and needs state
/// (the target's registered `ZkTicketAuth`, resolved via an async
/// bulletin read) none of this function's other callers have any reason
/// to resolve — see [`resolve_request_auth_with_ticket`], which wraps this
/// function rather than growing it, so StoreSecret's (and anything else's)
/// call sites are completely unaffected by ticket support existing at all.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_request_auth<E>(
    fields: &E::Fields,
    token_string: Option<&str>,
    webauthn_evidence: Option<&WebAuthnEvidence>,
    rp_id: Option<&str>,
    origin: Option<&str>,
    email_evidence: Option<&EmailEvidence>,
    email_authenticator: Option<&mail_auth::MessageAuthenticator>,
    email_dns_cache: Option<&orbis_email::EmailDnsCache>,
    current_time: u64,
    max_token_lifetime_secs: u64,
    max_jwt_bytes: usize,
    clock_skew_leeway_secs: u64,
) -> Result<BearerToken<E::Claims>, String>
where
    E: orbis_webauthn::WebAuthnEndpoint + orbis_email::EmailEndpoint,
{
    // Matches `JtiReplayGuard::retention`'s own cap exactly: evidence whose
    // validity period either mechanism accepts must not outlive what the
    // replay cache can still remember it for, or single-use protection
    // silently stops applying once the cache forgets it.
    let max_lifetime_secs = max_token_lifetime_secs.saturating_add(clock_skew_leeway_secs);

    if let Some(evidence) = webauthn_evidence {
        return orbis_webauthn::verify_endpoint_auth::<E>(
            fields,
            evidence,
            rp_id,
            origin,
            current_time,
            max_lifetime_secs,
        )
        .map_err(|e| e.to_string());
    }

    if let Some(evidence) = email_evidence {
        let authenticator = email_authenticator
            .ok_or_else(|| "email evidence not configured on this node".to_string())?;
        // Always `Some` alongside `email_authenticator` in production
        // (`AppState::new`'s own doc comment) — pinned-file or live
        // DNSSEC-validated, never unvalidated live DNS; see
        // `orbis_email::EmailDnsCache`'s own doc comment.
        let cache = email_dns_cache
            .ok_or_else(|| "email evidence not configured on this node".to_string())?;
        return orbis_email::verify_endpoint_auth_auto::<E>(
            authenticator,
            cache,
            fields,
            evidence,
            current_time,
            max_lifetime_secs,
        )
        .await
        .map_err(|e| e.to_string());
    }

    let token_string = token_string.ok_or_else(|| {
        "request carries neither a JWT, WebAuthn evidence, nor email evidence".to_string()
    })?;
    authn::endpoints::resolve_jwt_auth::<E>(
        token_string,
        fields,
        current_time,
        max_token_lifetime_secs,
        max_jwt_bytes,
        clock_skew_leeway_secs,
    )
    .map_err(|e| e.to_string())
}

/// Everything a ZK-ticket-authorized dispatch needs beyond what
/// [`resolve_request_auth`]'s own parameters cover. Bundled, unlike
/// WebAuthn/email's parameters, because ticket verification needs state
/// the *caller* must resolve itself before ever reaching this function —
/// the target's registered `ZkTicketAuth` (an async bulletin read) and
/// network/ring context — never anything this function could default or
/// look up on its own. `restrictions` is the assertion's own nested
/// restrictions, already converted by the caller (see e.g.
/// `sign::v0::zk_ticket_auth::restrictions_from_proto`).
pub struct ZkTicketDispatch<'a, R> {
    pub evidence: &'a ZkTicketEvidence,
    pub restrictions: R,
    pub ctx: &'a TicketVerificationContext<'a>,
    pub verifier: &'a dyn ZkGrantVerifier,
}

/// [`resolve_request_auth`], extended with a ZK ticket branch — used only
/// by Sign and PRE's own call sites, never StoreSecret's (which calls
/// [`resolve_request_auth`] directly, untouched), per this module's own
/// doc comment on why ticket support doesn't just grow that function's
/// parameter list. When `zk_ticket` is present it takes priority over
/// every other mechanism (checked first, before this function defers to
/// [`resolve_request_auth`] for the WebAuthn/email/JWT branches), for the
/// same "mutually exclusive, no fallback between mechanisms" reasoning
/// that function's own doc comment explains for its three.
///
/// Unlike those three mechanisms, a ZK-ticket-authenticated result is
/// never fed into an ACP check by this function's callers — see the ZK
/// ticket implementation plan's Finding 6: the verified proof plus the
/// target's registered configuration plus Bob's ticket-possession
/// signature *is* the complete authorization, by explicit decision, not
/// an oversight here.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_request_auth_with_ticket<E>(
    fields: &E::Fields,
    token_string: Option<&str>,
    webauthn_evidence: Option<&WebAuthnEvidence>,
    rp_id: Option<&str>,
    origin: Option<&str>,
    email_evidence: Option<&EmailEvidence>,
    email_authenticator: Option<&mail_auth::MessageAuthenticator>,
    email_dns_cache: Option<&orbis_email::EmailDnsCache>,
    zk_ticket: Option<ZkTicketDispatch<'_, E::Restrictions>>,
    current_time: u64,
    max_token_lifetime_secs: u64,
    max_jwt_bytes: usize,
    clock_skew_leeway_secs: u64,
) -> Result<BearerToken<E::Claims>, String>
where
    E: orbis_webauthn::WebAuthnEndpoint
        + orbis_email::EmailEndpoint
        + orbis_zk_ticket_core::ZkTicketEndpoint,
{
    if let Some(dispatch) = zk_ticket {
        let (token, _statement) = orbis_zk_ticket_core::verify_ticket_auth::<E>(
            fields,
            dispatch.restrictions,
            dispatch.evidence,
            dispatch.ctx,
            dispatch.verifier,
            current_time,
        )
        .map_err(|e| e.to_string())?;
        return Ok(token);
    }

    resolve_request_auth::<E>(
        fields,
        token_string,
        webauthn_evidence,
        rp_id,
        origin,
        email_evidence,
        email_authenticator,
        email_dns_cache,
        current_time,
        max_token_lifetime_secs,
        max_jwt_bytes,
        clock_skew_leeway_secs,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbis_integration_core::CanonicalOperation;
    use p256::ecdsa::SigningKey;

    const RP_ID: &str = "example.test";
    const ORIGIN: &str = "https://example.test";

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    struct ToyClaims {
        value: String,
    }

    struct ToyOperation {
        value: &'static str,
    }

    impl CanonicalOperation for ToyOperation {
        fn canonical_bytes(&self) -> Vec<u8> {
            self.value.as_bytes().to_vec()
        }
    }

    impl orbis_integration_core::CanonicalDisplay for ToyOperation {
        fn canonical_display(&self) -> String {
            format!("TOY OPERATION\nvalue: {}\n", self.value)
        }
    }

    struct ToyEndpoint;

    impl authn::endpoints::EndpointAuth for ToyEndpoint {
        type Claims = ToyClaims;
        type Fields = &'static str;

        fn validate_claims(
            token: &BearerToken<ToyClaims>,
            fields: &&'static str,
        ) -> authn::error::Result<()> {
            if token.claims.value != *fields {
                return Err(authn::error::AuthNError::Unauthorized(
                    "claims mismatch".to_string(),
                ));
            }
            Ok(())
        }
    }

    impl orbis_webauthn::WebAuthnEndpoint for ToyEndpoint {
        type Operation = ToyOperation;

        fn claims(fields: &&'static str) -> ToyClaims {
            ToyClaims {
                value: fields.to_string(),
            }
        }

        fn operation(
            fields: &&'static str,
            _issued_at: u64,
            _expiry: u64,
            _nonce: [u8; 16],
        ) -> ToyOperation {
            ToyOperation { value: fields }
        }
    }

    impl orbis_email::EmailEndpoint for ToyEndpoint {
        type Operation = ToyOperation;

        fn claims(fields: &&'static str) -> ToyClaims {
            ToyClaims {
                value: fields.to_string(),
            }
        }

        fn operation(
            fields: &&'static str,
            _issued_at: u64,
            _expiry: u64,
            _nonce: [u8; 16],
        ) -> ToyOperation {
            ToyOperation { value: fields }
        }
    }

    fn webauthn_evidence_for(key: &SigningKey, did: &str, value: &'static str) -> WebAuthnEvidence {
        let assertion = orbis_webauthn::build_test_assertion(
            key,
            RP_ID,
            ORIGIN,
            &ToyOperation { value }.canonical_bytes(),
        );
        WebAuthnEvidence {
            issuer_did: did.to_string(),
            authenticator_data: assertion.authenticator_data,
            client_data_json: assertion.client_data_json,
            signature: assertion.signature,
            issued_at: 1_700_000_000,
            expiry: 1_700_000_200,
            nonce: vec![1; 16],
        }
    }

    #[tokio::test]
    async fn dispatches_to_webauthn_when_evidence_present() {
        let mut scalar = [0u8; 32];
        scalar[31] = 7;
        let key = SigningKey::from_bytes((&scalar).into()).expect("small nonzero scalar is valid");
        let compressed: [u8; 33] = key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let did = authn::did_from_p256_public_key(&compressed);
        let evidence = webauthn_evidence_for(&key, &did, "op-1");

        let token = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            None,
            Some(&evidence),
            Some(RP_ID),
            Some(ORIGIN),
            None,
            None,
            None,
            1_700_000_100,
            3600,
            16 * 1024,
            30,
        )
        .await
        .expect("well-formed WebAuthn evidence must resolve");

        assert_eq!(token.issuer_id, did);
        assert_eq!(token.claims.value, "op-1");
    }

    #[tokio::test]
    async fn dispatches_to_jwt_when_no_other_evidence_present() {
        let signer = authn::JwtSigner::new();
        let jwt = signer
            .sign(
                ToyClaims {
                    value: "op-1".to_string(),
                },
                std::time::Duration::from_secs(60),
            )
            .expect("sign test JWT");

        let token = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            Some(&jwt),
            None,
            Some(RP_ID),
            Some(ORIGIN),
            None,
            None,
            None,
            current_unix_time().unwrap(),
            3600,
            16 * 1024,
            30,
        )
        .await
        .expect("well-formed JWT must resolve");

        assert_eq!(token.claims.value, "op-1");
    }

    #[tokio::test]
    async fn rejects_when_no_auth_method_present() {
        let result = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            None,
            None,
            Some(RP_ID),
            Some(ORIGIN),
            None,
            None,
            None,
            1_700_000_100,
            3600,
            16 * 1024,
            30,
        )
        .await;
        assert!(result.is_err());
    }

    fn email_evidence_for(
        key: &orbis_email::test_support::TestSigningKey,
        from_address: &str,
        value: &'static str,
    ) -> EmailEvidence {
        let text = orbis_email::challenge_text(&ToyOperation { value });
        let raw_message = key.sign_message(
            from_address,
            "ring@orbis.test",
            &format!("confirming:\n{text}"),
        );
        EmailEvidence {
            claimed_address: from_address.to_string(),
            raw_message,
            issued_at: 1_700_000_000,
            expiry: 1_700_000_200,
            nonce: vec![1; 16],
        }
    }

    #[tokio::test]
    async fn dispatches_to_email_when_evidence_present() {
        const FROM: &str = "alice@example.test";
        let signing_key =
            orbis_email::test_support::TestSigningKey::generate("example.test", "orbistest");
        let cache = orbis_email::test_support::TestDnsCache::default();
        signing_key.register(&cache);
        let evidence = email_evidence_for(&signing_key, FROM, "op-1");
        let authenticator =
            mail_auth::MessageAuthenticator::new_system_conf().expect("authenticator");

        let (operation, claims) = (
            ToyOperation { value: "op-1" },
            ToyClaims {
                value: "op-1".to_string(),
            },
        );
        let token = orbis_email::verify_and_build_token_with_cache(
            &authenticator,
            &cache,
            &evidence,
            operation,
            claims,
            1_700_000_100,
            3600,
        )
        .await
        .expect("well-formed email evidence must resolve directly through orbis-email");
        assert_eq!(token.issuer_id, authn::did_from_email_address(FROM));

        // `resolve_request_auth` resolves this synthetic key's TXT record
        // through the pinned `PinnedDnsCache`, never live DNS — the same
        // seam a node started with `--email-dkim-keys-file` uses in
        // production (`TestDnsCache` above is `orbis-email`'s own offline
        // test seam; this crate's node-side wiring only ever builds the
        // production `PinnedDnsCache` type). See
        // `rejects_email_evidence_over_live_dnssec_when_key_was_never_published`
        // below for the live, non-pinned branch.
        let pinned_cache =
            orbis_email::EmailDnsCache::Pinned(orbis_email::PinnedDnsCache::default());
        match &pinned_cache {
            orbis_email::EmailDnsCache::Pinned(cache) => cache
                .insert_dkim_key("example.test", "orbistest", signing_key.txt_record())
                .expect("valid test DKIM key record"),
            orbis_email::EmailDnsCache::Live(_) => unreachable!(),
        }
        let token = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            None,
            None,
            Some(RP_ID),
            Some(ORIGIN),
            Some(&evidence),
            Some(&authenticator),
            Some(&pinned_cache),
            1_700_000_100,
            3600,
            16 * 1024,
            30,
        )
        .await
        .expect("well-formed email evidence must resolve via the pinned DNS cache");
        assert_eq!(token.issuer_id, authn::did_from_email_address(FROM));
    }

    /// Same dispatch, but through the live, DNSSEC-validating branch — the
    /// synthetic key was never published anywhere real DNS can see, so this
    /// must fail inside the email branch rather than silently falling
    /// through to the JWT path. This makes a real outbound DNS query (for a
    /// name that doesn't exist), the same as this test did before
    /// `EmailDnsCache` existed — not a new category of network dependency
    /// for this suite.
    #[tokio::test]
    async fn rejects_email_evidence_over_live_dnssec_when_key_was_never_published() {
        const FROM: &str = "alice@example.test";
        let signing_key =
            orbis_email::test_support::TestSigningKey::generate("example.test", "orbistest");
        let evidence = email_evidence_for(&signing_key, FROM, "op-1");
        let authenticator =
            mail_auth::MessageAuthenticator::new_system_conf().expect("authenticator");
        let live_cache = orbis_email::EmailDnsCache::Live(Box::new(
            orbis_email::LiveDnssecCache::new(
                crate::constants::MAX_DKIM_SIGNATURES_PER_MESSAGE,
                crate::constants::DKIM_DNSSEC_RESOLUTION_BUDGET,
            )
            .expect("live DNSSEC resolver"),
        ));

        let result = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            None,
            None,
            Some(RP_ID),
            Some(ORIGIN),
            Some(&evidence),
            Some(&authenticator),
            Some(&live_cache),
            1_700_000_100,
            3600,
            16 * 1024,
            30,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn rejects_email_evidence_when_not_configured_on_this_node() {
        const FROM: &str = "alice@example.test";
        let signing_key =
            orbis_email::test_support::TestSigningKey::generate("example.test", "orbistest");
        let evidence = email_evidence_for(&signing_key, FROM, "op-1");

        let result = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            None,
            None,
            Some(RP_ID),
            Some(ORIGIN),
            Some(&evidence),
            None, // no authenticator configured on this node
            None,
            1_700_000_100,
            3600,
            16 * 1024,
            30,
        )
        .await;
        assert!(result.is_err());
    }

    /// Same as above, but with an authenticator configured and no cache —
    /// the two must be configured together in production
    /// (`AppState::new`'s own doc comment), and a caller that violates that
    /// must still be rejected, not silently treated as some other mode.
    #[tokio::test]
    async fn rejects_email_evidence_when_authenticator_configured_without_a_cache() {
        const FROM: &str = "alice@example.test";
        let signing_key =
            orbis_email::test_support::TestSigningKey::generate("example.test", "orbistest");
        let evidence = email_evidence_for(&signing_key, FROM, "op-1");
        let authenticator =
            mail_auth::MessageAuthenticator::new_system_conf().expect("authenticator");

        let result = resolve_request_auth::<ToyEndpoint>(
            &"op-1",
            None,
            None,
            Some(RP_ID),
            Some(ORIGIN),
            Some(&evidence),
            Some(&authenticator),
            None,
            1_700_000_100,
            3600,
            16 * 1024,
            30,
        )
        .await;
        assert!(result.is_err());
    }
}

use super::*;

#[test]
fn direct_token_uses_issuer_as_actor() {
    let token = BearerToken {
        issuer_id: "did:key:direct".to_string(),
        subject_id: None,
        jwt_id: String::new(),
        issued_time: 1,
        expiration_time: 2,
        not_before: None,
        claims: (),
    };

    assert_eq!(resolve_actor_id(&token, &[]).unwrap(), token.issuer_id);
}

#[test]
fn untrusted_issuer_cannot_delegate_actor() {
    let token = BearerToken {
        issuer_id: "did:key:untrusted".to_string(),
        subject_id: Some("did:opk:user".to_string()),
        jwt_id: String::new(),
        issued_time: 1,
        expiration_time: 2,
        not_before: None,
        claims: (),
    };

    assert!(matches!(
        resolve_actor_id(&token, &[]),
        Err(AuthNError::Unauthorized(message)) if message.contains("not allowed")
    ));
}

#[test]
fn trusted_relay_cannot_delegate_invalid_actor() {
    let relay = "did:key:relay".to_string();
    let trusted = vec![relay.clone()];

    for actor in [
        "did:",
        "did::user",
        "did:OPK:user",
        "did:opk:",
        "did:opk:user name",
        "did:opk:user\0name",
    ] {
        let token = BearerToken {
            issuer_id: relay.clone(),
            subject_id: Some(actor.to_string()),
            jwt_id: String::new(),
            issued_time: 1,
            expiration_time: 2,
            not_before: None,
            claims: (),
        };

        assert!(matches!(
            resolve_actor_id(&token, &trusted),
            Err(AuthNError::Unauthorized(message)) if message.contains("valid DID")
        ));
    }
}

#[test]
fn did_from_email_address_is_deterministic_and_normalizes_case_and_whitespace() {
    let did = did_from_email_address("Alice@Example.com");
    assert!(did.starts_with("did:emailhash:"));
    assert_eq!(did, did_from_email_address("  alice@example.com  "));
    assert_ne!(did, did_from_email_address("bob@example.com"));
}

#[test]
fn did_from_email_address_suffix_is_a_sha256_hex_digest() {
    let did = did_from_email_address("alice@example.com");
    let suffix = did.strip_prefix("did:emailhash:").unwrap();
    assert_eq!(suffix.len(), 64);
    assert!(suffix
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(suffix, hex::encode(Sha256::digest(b"alice@example.com")));
}

/// Every test below needs `JwtSigner`/`resolve_jwt_did`, so this crate's
/// one native-only boundary (see `lib.rs`'s own doc comment) extends to
/// this nested test module too — one `#[cfg(feature = "native")]`
/// grouping every native-dependent test, rather than scattered one by
/// one across this file.
#[cfg(feature = "native")]
mod native {
    use super::*;
    use crate::endpoints::dkg::DkgClaims;
    use crate::endpoints::pre::PreClaims;
    use crate::endpoints::sign::SignClaims;
    use crate::jwt_builder::JwtSigner;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn x25519_did() -> String {
        let mut bytes = vec![0xec, 0x01];
        bytes.extend_from_slice(&[7; 32]);
        format!("did:key:z{}", bs58::encode(bytes).into_string())
    }

    const TEST_MAX_LIFETIME: u64 = 86400; // 24 hours, mirrors the node constant
    const TEST_MAX_JWT_BYTES: usize = 16 * 1024; // mirrors the node constant
    const TEST_CLOCK_SKEW_LEEWAY: u64 = 5 * 60; // mirrors the node clock-skew leeway

    /// Helper to create a test JWT with PreClaims
    fn create_test_jwt_with_pre_claims(
        key_pair: &JwtSigner,
        token: &BearerToken<PreClaims>,
    ) -> String {
        key_pair.sign_bearer_token(token).unwrap()
    }

    /// Helper to create a test JWT with PreClaims and an explicit nbf value
    fn create_test_jwt_with_nbf(
        key_pair: &JwtSigner,
        token: &BearerToken<PreClaims>,
        not_before: Option<u64>,
    ) -> String {
        let mut token = token.clone();
        token.not_before = not_before;
        key_pair.sign_bearer_token(&token).unwrap()
    }

    /// Helper to create a test JWT with no custom claims (for DKG)
    fn create_test_jwt_no_claims(key_pair: &JwtSigner, token: &BearerToken<DkgClaims>) -> String {
        key_pair.sign_bearer_token(token).unwrap()
    }

    #[test]
    fn test_resolve_jwt_did_with_pre_claims() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
        let decoded = result.unwrap();
        assert_eq!(decoded.claims.rdr_pk, b"test_rdr_pk".to_vec());
    }

    #[test]
    fn test_resolve_jwt_did_with_dkg_claims() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri.clone(),
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: DkgClaims {
                ring_id: "ring-1".to_string(),
            },
        };

        let jwt = create_test_jwt_no_claims(&key_pair, &token);
        let result: Result<BearerToken<DkgClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
        let decoded = result.unwrap();
        assert_eq!(decoded.issuer_id, did_uri);
    }

    #[test]
    fn test_resolve_jwt_did_rejects_non_did_key_issuer() {
        let key_pair = JwtSigner::new();
        let token: BearerToken<()> = BearerToken {
            issuer_id: "did:web:example.com".to_string(),
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: (),
        };
        let jwt = key_pair.sign_bearer_token(&token).unwrap();

        let result: Result<BearerToken<()>> =
            resolve_jwt_did(&jwt, 1000, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);
        assert!(
            matches!(&result, Err(AuthNError::DidError(msg)) if msg.contains("did:key")),
            "expected did:key method error, got: {result:?}"
        );
    }

    #[test]
    fn test_resolve_jwt_did_rejects_non_ed25519_did_key_issuer() {
        // A did:key X25519 identifier resolves fine and yields a 32-byte key, but it
        // is a key-agreement key, not a signing key — the issuer must be Ed25519.
        let x25519 = x25519_did();
        let signing_key_pair = JwtSigner::new();
        let token: BearerToken<()> = BearerToken {
            issuer_id: x25519.clone(),
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: (),
        };
        let jwt = signing_key_pair.sign_bearer_token(&token).unwrap();

        let result: Result<BearerToken<()>> =
            resolve_jwt_did(&jwt, 1000, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);
        assert!(
            matches!(&result, Err(AuthNError::DidError(msg)) if msg.contains("Ed25519")),
            "expected Ed25519 key-type error, got: {result:?}"
        );
    }

    #[test]
    fn test_resolve_jwt_did_expired() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 3000; // After expiration
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AuthNError::JwtError(_)));
    }

    #[test]
    fn test_resolve_jwt_did_future_issued_time() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 500; // Before issued_time
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AuthNError::JwtError(_)));
    }

    #[test]
    fn test_resolve_jwt_did_accepts_future_issued_time_with_clock_skew() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: current_time + TEST_CLOCK_SKEW_LEEWAY,
            expiration_time: current_time + TEST_CLOCK_SKEW_LEEWAY + 1000,
            not_before: None,
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> = resolve_jwt_did(
            &jwt,
            current_time,
            TEST_MAX_LIFETIME,
            TEST_MAX_JWT_BYTES,
            TEST_CLOCK_SKEW_LEEWAY,
        );

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
    }

    #[test]
    fn test_resolve_jwt_did_rejects_future_issued_time_beyond_clock_skew() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: current_time + TEST_CLOCK_SKEW_LEEWAY + 1,
            expiration_time: current_time + TEST_CLOCK_SKEW_LEEWAY + 1000,
            not_before: None,
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> = resolve_jwt_did(
            &jwt,
            current_time,
            TEST_MAX_LIFETIME,
            TEST_MAX_JWT_BYTES,
            TEST_CLOCK_SKEW_LEEWAY,
        );

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AuthNError::JwtError(msg) if msg.contains("future")),
            "Expected future-issued error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_token_lifetime_at_limit() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let issued_time = 1000;
        let current_time = 1001;
        // Exactly MAX_TOKEN_LIFETIME_SECS (86400) — should be accepted
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time,
            not_before: None,
            expiration_time: issued_time + TEST_MAX_LIFETIME,
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(
            result.is_ok(),
            "Token at exactly the lifetime limit should be accepted, got: {:?}",
            result
        );
    }

    #[test]
    fn test_token_lifetime_one_second_over_limit() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let issued_time = 1000;
        let current_time = 1001;
        // One second over MAX_TOKEN_LIFETIME_SECS — should be rejected
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time,
            not_before: None,
            expiration_time: issued_time + TEST_MAX_LIFETIME + 1,
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AuthNError::JwtError(msg) if msg.contains("lifetime")),
            "Expected lifetime error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_token_lifetime_far_future() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let issued_time = 1_000_000;
        let current_time = 1_000_001;
        // Expiration decades away — should be rejected
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time,
            not_before: None,
            expiration_time: issued_time + (365 * 24 * 60 * 60 * 10), // 10 years
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), AuthNError::JwtError(_)),
            "Expected JwtError for far-future expiry"
        );
    }

    #[test]
    fn test_resolve_jwt_did_invalid_signature() {
        let key_pair1 = JwtSigner::new();
        let key_pair2 = JwtSigner::new();
        let did_uri = key_pair1.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: None,
            claims: PreClaims {
                rdr_pk: b"test_rdr_pk".to_vec(),
                object_id: "".to_string(),
                derivation: None,
                salt: None,
            },
        };

        // Sign with key_pair2 but claim issuer is key_pair1
        let jwt = create_test_jwt_with_pre_claims(&key_pair2, &token);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
    }

    #[test]
    fn test_nbf_in_future_rejected() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: Some(1500),
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_nbf(&key_pair, &token, Some(1500));
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AuthNError::JwtError(msg) if msg.contains("nbf")),
            "Expected nbf error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_nbf_in_past_accepted() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 2000,
            not_before: Some(950),
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_nbf(&key_pair, &token, Some(950));
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&jwt, current_time, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
    }

    #[test]
    fn test_nbf_within_clock_skew_accepted() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let current_time = 1000;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 900,
            expiration_time: 3000,
            not_before: Some(current_time + TEST_CLOCK_SKEW_LEEWAY),
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_nbf(&key_pair, &token, token.not_before);
        let result: Result<BearerToken<PreClaims>> = resolve_jwt_did(
            &jwt,
            current_time,
            TEST_MAX_LIFETIME,
            TEST_MAX_JWT_BYTES,
            TEST_CLOCK_SKEW_LEEWAY,
        );

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
    }

    #[test]
    fn test_expiration_within_clock_skew_accepted() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let expiration_time = 2000;
        let current_time = expiration_time + TEST_CLOCK_SKEW_LEEWAY - 1;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 1000,
            expiration_time,
            not_before: None,
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> = resolve_jwt_did(
            &jwt,
            current_time,
            TEST_MAX_LIFETIME,
            TEST_MAX_JWT_BYTES,
            TEST_CLOCK_SKEW_LEEWAY,
        );

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
    }

    #[test]
    fn test_expiration_at_clock_skew_boundary_rejected() {
        let key_pair = JwtSigner::new();
        let did_uri = key_pair.did_uri.clone();

        let expiration_time = 2000;
        let current_time = expiration_time + TEST_CLOCK_SKEW_LEEWAY;
        let token = BearerToken {
            issuer_id: did_uri,
            subject_id: None,
            jwt_id: String::new(),
            issued_time: 1000,
            expiration_time,
            not_before: None,
            claims: PreClaims::default(),
        };

        let jwt = create_test_jwt_with_pre_claims(&key_pair, &token);
        let result: Result<BearerToken<PreClaims>> = resolve_jwt_did(
            &jwt,
            current_time,
            TEST_MAX_LIFETIME,
            TEST_MAX_JWT_BYTES,
            TEST_CLOCK_SKEW_LEEWAY,
        );

        let err = result.expect_err("token must be rejected once clock-skew leeway is exhausted");
        assert!(
            matches!(&err, AuthNError::JwtError(msg) if msg.contains("expired")),
            "Expected expired error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_oversized_token_rejected_before_decoding() {
        // Build a token that exceeds MAX_JWT_BYTES by padding it with trailing garbage.
        // We don't need a valid JWT structure — the check fires before any parsing.
        let oversized = "x".repeat(TEST_MAX_JWT_BYTES + 1);
        let result: Result<BearerToken<PreClaims>> =
            resolve_jwt_did(&oversized, 1000, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AuthNError::JwtError(msg) if msg.contains("too large")),
            "Expected 'too large' error, got: {:?}",
            err
        );
    }

    #[test]
    fn test_token_at_max_size_reaches_normal_validation() {
        // A valid small JWT produced by JwtSigner is well under MAX_JWT_BYTES.
        // Verify that a legitimately sized token is not rejected by the size check
        // (it will still fail or pass based on its content — here we use a real valid token).
        let signer = JwtSigner::new();
        let token = signer
            .create_sign_jwt("my-derivation-id", b"hello world")
            .expect("create JWT");

        assert!(
            token.len() < TEST_MAX_JWT_BYTES,
            "Normal sign JWT ({} bytes) should be well under TEST_MAX_JWT_BYTES ({})",
            token.len(),
            TEST_MAX_JWT_BYTES
        );

        // resolve_jwt_did will fail with a clock/iat error (the builder sets iat to now),
        // but it must NOT fail with a size error.
        let result: Result<BearerToken<SignClaims>> =
            resolve_jwt_did(&token, u64::MAX, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0);

        assert!(
            !matches!(&result, Err(AuthNError::JwtError(msg)) if msg.contains("too large")),
            "Normal-sized JWT should not be rejected by the size check, got: {:?}",
            result
        );
    }

    #[test]
    fn relay_issuer_must_use_ed25519_key() {
        let ed25519 = JwtSigner::new();
        let ed25519_did = ed25519.did_uri.clone();
        assert!(validate_relay_issuer(&ed25519_did).is_ok());

        let x25519 = x25519_did();
        let x25519_did = x25519.clone();
        assert!(validate_relay_issuer(&x25519_did).is_err());
    }

    #[test]
    fn delegation_is_scoped_to_supplied_relay_set() {
        let relay = JwtSigner::new();
        let jwt = relay
            .sign_for_actor("did:opk:user".to_string(), (), Duration::from_secs(60))
            .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token: BearerToken =
            resolve_jwt_did(&jwt, now, TEST_MAX_LIFETIME, TEST_MAX_JWT_BYTES, 0).unwrap();

        let trusted = vec![relay.did_uri];
        assert_eq!(resolve_actor_id(&token, &trusted).unwrap(), "did:opk:user");
        assert!(resolve_actor_id(&token, &["did:key:other".to_string()]).is_err());
    }
}

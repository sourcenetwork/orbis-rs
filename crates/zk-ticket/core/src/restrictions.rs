//! Enforces a redeemed ticket's own [`crate::SignTicketRestrictions`]/
//! [`crate::PreTicketRestrictions`] against the live request they're
//! attached to. Pure functions, no chain/network access and no
//! `native`-only dependency -- unlike `crate::native`, this module is
//! always compiled, including for the `wasm32-unknown-unknown` build
//! `orbis-zk-ticket-wasm` needs (it never calls these itself today, but
//! nothing here needs the `native` feature's heavier dependencies either).

use crate::{PreTicketRestrictions, SignTicketRestrictions};

/// Enforces `SignTicketRestrictions` against the actual
/// message being signed. The default restrictions (every field unset)
/// place no constraint at all -- Sign's general "sign arbitrary bytes"
/// semantics apply untouched, exactly as for every non-ticket-authenticated
/// call; no parsing happens and `message` may be anything.
///
/// The moment *any* field is set, `message` is required to parse as a
/// compact JWS *signing input* -- `base64url(header).base64url(payload)`,
/// deliberately two segments, not three: there is no signature segment
/// yet, because producing one is exactly what this request is asking
/// Sign to do (see `bin/example-integrations/defra-orbis-jwt`'s own
/// `sign` handler for the real construction this mirrors) -- whose JSON
/// payload carries whatever claims the set fields need. Any parse
/// failure, wrong segment count, or missing/malformed claim a set
/// restriction needs is a rejection, not a skipped check: the
/// alternative (silently letting an unparseable message through once
/// restrictions are set) would let a ticket holder bypass every
/// restriction Alice chose just by asking to sign non-JWT bytes instead,
/// making the restriction mean nothing the moment it's inconvenient.
pub fn enforce_sign_ticket_restrictions(
    restrictions: &SignTicketRestrictions,
    message: &[u8],
) -> Result<(), String> {
    if *restrictions == SignTicketRestrictions::default() {
        return Ok(());
    }

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let message_str = std::str::from_utf8(message)
        .map_err(|_| "restricted ticket requires a UTF-8 JWS signing input".to_string())?;
    let mut parts = message_str.split('.');
    let (header, payload, extra) = (parts.next(), parts.next(), parts.next());
    let payload_b64 = match (header, payload, extra) {
        (Some(_), Some(payload), None) => payload,
        _ => {
            return Err(
                "restricted ticket requires a compact JWS signing input (header.payload)"
                    .to_string(),
            )
        }
    };
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| format!("restricted ticket: invalid JWS payload base64url: {e}"))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("restricted ticket: invalid JWS payload JSON: {e}"))?;
    let claims = claims
        .as_object()
        .ok_or_else(|| "restricted ticket: JWS payload is not a JSON object".to_string())?;

    if let Some(allowed_audience) = &restrictions.allowed_audience {
        let matches = match claims.get("aud") {
            Some(serde_json::Value::String(aud)) => aud == allowed_audience,
            Some(serde_json::Value::Array(auds)) => auds
                .iter()
                .any(|a| a.as_str() == Some(allowed_audience.as_str())),
            _ => false,
        };
        if !matches {
            return Err(
                "restricted ticket: message's `aud` does not match the allowed audience"
                    .to_string(),
            );
        }
    }

    for constraint in &restrictions.allowed_claims {
        let matches = claims
            .get(&constraint.claim)
            .and_then(|v| v.as_str())
            .map(|v| v == constraint.value)
            .unwrap_or(false);
        if !matches {
            return Err(format!(
                "restricted ticket: message's `{}` claim does not match the allowed value",
                constraint.claim
            ));
        }
    }

    if restrictions.max_jwt_lifetime_secs.is_some() || restrictions.absolute_jwt_deadline.is_some()
    {
        let exp = claims.get("exp").and_then(|v| v.as_u64()).ok_or_else(|| {
            "restricted ticket: message is missing a numeric `exp` claim".to_string()
        })?;

        if let Some(max_lifetime) = restrictions.max_jwt_lifetime_secs {
            let iat = claims.get("iat").and_then(|v| v.as_u64()).ok_or_else(|| {
                "restricted ticket: message is missing a numeric `iat` claim".to_string()
            })?;
            let lifetime = exp.checked_sub(iat).ok_or_else(|| {
                "restricted ticket: message's `exp` is before its `iat`".to_string()
            })?;
            if lifetime > max_lifetime {
                return Err(format!(
                    "restricted ticket: message's JWT lifetime ({lifetime}s) exceeds the \
                     allowed maximum ({max_lifetime}s)"
                ));
            }
        }

        if let Some(deadline) = restrictions.absolute_jwt_deadline {
            if exp > deadline {
                return Err(format!(
                    "restricted ticket: message's `exp` ({exp}) is past the ticket's absolute \
                     deadline ({deadline})"
                ));
            }
        }
    }

    Ok(())
}

/// Enforces `PreTicketRestrictions::allowed_reader_pubkey`: when Alice
/// pinned a ticket to one specific reader key at issuance, the proof
/// already binds that pinned key into the
/// `GrantAuthorizationStatement`, but nothing checks it against what the
/// request actually redeems with until this. Without this check, a
/// pinned ticket would verify successfully no matter which live `rdr_pk`
/// the request carried -- the pin would be cryptographically present but
/// functionally inert. `None` (the default, unconstrained-recipient case)
/// always passes. Called independently at every place ticket evidence is
/// verified (both the ingress node and every committee member's own
/// re-verification), the same way `crate::native`'s spend-tracking has to
/// be.
pub fn check_reader_pubkey_restriction(
    restrictions: &PreTicketRestrictions,
    rdr_pk: &[u8],
) -> Result<(), String> {
    match &restrictions.allowed_reader_pubkey {
        Some(pinned) if pinned.as_slice() != rdr_pk => {
            Err("ticket is pinned to a different reader key than this request's rdr_pk".to_string())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod sign_ticket_restriction_tests {
    use super::*;
    use crate::ClaimConstraint;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    fn signing_input(claims: serde_json::Value) -> Vec<u8> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"BLS_AUG_V1","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        format!("{header}.{payload}").into_bytes()
    }

    #[test]
    fn default_restrictions_allow_arbitrary_non_jwt_bytes() {
        enforce_sign_ticket_restrictions(&SignTicketRestrictions::default(), b"not a jwt at all")
            .expect("unconstrained ticket must allow any message");
    }

    #[test]
    fn restricted_ticket_rejects_non_jwt_bytes() {
        let restrictions = SignTicketRestrictions {
            allowed_audience: Some("defra".to_string()),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(&restrictions, b"not a jwt at all")
            .expect_err("a restricted ticket must reject a message that isn't a JWS");
    }

    #[test]
    fn restricted_ticket_rejects_a_full_three_segment_jwt() {
        // Deliberately 3 segments (header.payload.signature) -- the signing
        // *input* this check expects is always 2, since the signature is
        // what's being requested, not something the caller already has.
        let restrictions = SignTicketRestrictions {
            allowed_audience: Some("defra".to_string()),
            ..Default::default()
        };
        let mut message = signing_input(serde_json::json!({"aud": "defra"}));
        message.extend_from_slice(b".sig");
        enforce_sign_ticket_restrictions(&restrictions, &message)
            .expect_err("a 3-segment message must not be accepted as a signing input");
    }

    #[test]
    fn audience_restriction_matches_string_or_array_claim() {
        let restrictions = SignTicketRestrictions {
            allowed_audience: Some("defra".to_string()),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"aud": "defra"})),
        )
        .expect("a string aud matching the allowed audience must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"aud": ["other", "defra"]})),
        )
        .expect("an array aud containing the allowed audience must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"aud": "someone-else"})),
        )
        .expect_err("a mismatched aud must be rejected");
    }

    #[test]
    fn claim_constraint_requires_exact_string_match() {
        let restrictions = SignTicketRestrictions {
            allowed_claims: vec![ClaimConstraint {
                claim: "key_type".to_string(),
                value: "bls12381".to_string(),
            }],
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"key_type": "bls12381"})),
        )
        .expect("a matching claim constraint must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"key_type": "ed25519"})),
        )
        .expect_err("a mismatched claim constraint must be rejected");
        enforce_sign_ticket_restrictions(&restrictions, &signing_input(serde_json::json!({})))
            .expect_err("a missing claim must be rejected");
    }

    #[test]
    fn max_lifetime_restriction_rejects_a_longer_lived_jwt() {
        let restrictions = SignTicketRestrictions {
            max_jwt_lifetime_secs: Some(3600),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"iat": 1_000, "exp": 1_000 + 3600})),
        )
        .expect("a jwt at exactly the max lifetime must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"iat": 1_000, "exp": 1_000 + 3601})),
        )
        .expect_err("a jwt exceeding the max lifetime must be rejected");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"exp": 1_000 + 3600})),
        )
        .expect_err("a missing iat must be rejected when a max lifetime is set");
    }

    #[test]
    fn absolute_deadline_restriction_rejects_a_later_exp() {
        let restrictions = SignTicketRestrictions {
            absolute_jwt_deadline: Some(2_000),
            ..Default::default()
        };
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"exp": 2_000})),
        )
        .expect("an exp exactly at the deadline must pass");
        enforce_sign_ticket_restrictions(
            &restrictions,
            &signing_input(serde_json::json!({"exp": 2_001})),
        )
        .expect_err("an exp past the absolute deadline must be rejected");
    }
}

#[cfg(test)]
mod pre_ticket_restriction_tests {
    use super::*;

    #[test]
    fn unconstrained_restriction_allows_any_reader_key() {
        check_reader_pubkey_restriction(&PreTicketRestrictions::default(), b"any-key")
            .expect("None restriction must allow any rdr_pk");
    }

    #[test]
    fn pinned_restriction_allows_only_the_matching_key() {
        let restrictions = PreTicketRestrictions {
            allowed_reader_pubkey: Some(vec![1, 2, 3]),
        };
        check_reader_pubkey_restriction(&restrictions, &[1, 2, 3])
            .expect("the pinned key must be allowed");
        check_reader_pubkey_restriction(&restrictions, &[4, 5, 6])
            .expect_err("a different key must be rejected");
    }
}

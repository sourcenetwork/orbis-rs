//! The explicit operation+target a grant authorizes, and the complete
//! canonical statement a ticket proof is generated against. See the
//! crate-level doc comment for the overall design.

use orbis_integration_core::CanonicalOperation;

use crate::{PreTicketRestrictions, SignTicketRestrictions};

/// Maximum byte length of a ticket id.
pub const MAX_TICKET_ID_BYTES: usize = 64;
/// Maximum byte length of a ticket public key.
pub const MAX_TICKET_PUBLIC_KEY_BYTES: usize = 128;

/// The explicit operation and typed target a grant authorizes — exactly
/// one of Sign against a key derivation, or PRE against a document. A
/// signing grant cannot be reinterpreted for PRE, or against any target
/// other than the one named here: both the operation's variant and its
/// target id are part of what [`GrantAuthorizationStatement::canonical_bytes`]
/// commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkTicketOperation {
    Sign {
        derivation_id: String,
        restrictions: SignTicketRestrictions,
    },
    Pre {
        object_id: String,
        restrictions: PreTicketRestrictions,
    },
}

impl ZkTicketOperation {
    fn write_canonical(&self, out: &mut Vec<u8>) {
        match self {
            ZkTicketOperation::Sign {
                derivation_id,
                restrictions,
            } => {
                out.push(0);
                crate::write_len_prefixed(out, derivation_id.as_bytes());
                restrictions.write_canonical(out);
            }
            ZkTicketOperation::Pre {
                object_id,
                restrictions,
            } => {
                out.push(1);
                crate::write_len_prefixed(out, object_id.as_bytes());
                restrictions.write_canonical(out);
            }
        }
    }
}

/// Domain separator for the ZK ticket grant encoding. Bump the version
/// suffix on any incompatible change to the encoded fields or their order.
pub const ZK_TICKET_GRANT_DOMAIN: &[u8] = b"orbis-integration-zk-ticket-grant-v1";

/// Everything a ticket redemption's ZK proof must cryptographically bind —
/// a node reconstructs this from the live redemption request plus the
/// target's own registered [`crate::ZkVerifierConfig`], exactly as every
/// other `CanonicalOperation` in this workspace is reconstructed rather
/// than trusted from caller-supplied data. See
/// `docs/zk-ticket-authorization.md`'s "Grants and proof statement".
///
/// [`CanonicalOperation::canonical_bytes`] is not itself fed through a
/// SNARK-friendly hash — it's the same domain-separated, length-prefixed
/// byte encoding every other operation in this workspace uses. A backend
/// (`orbis-zk-groth16`) is responsible for turning these bytes into
/// whatever field-element representation its own circuit's `grant_hash`
/// public input needs (e.g. hashing then reducing modulo the proof
/// system's scalar field) — this crate stays independent of that choice,
/// per the crate-level doc comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAuthorizationStatement {
    pub ticket_id: Vec<u8>,
    /// The ticket's own public key `T` (raw, mechanism-specific encoding —
    /// Ed25519 today). Bob signs the redemption request with the matching
    /// private key `t`; this proof never touches that key pair itself,
    /// only binds `T` into what the grant authorizes, so a redemption
    /// signed by a different key pair fails even with an otherwise-valid
    /// proof and grant.
    pub ticket_pubkey: Vec<u8>,
    pub network_id: String,
    pub ring_id: String,
    /// The same scope value the target's registered commitment
    /// (`crate::ZkTicketAuth::owner_secret_commitment`) was computed over.
    /// A node reconstructs this from the live target being redeemed
    /// against, never from the request — see the crate-level doc comment.
    pub account_scope: Vec<u8>,
    pub config_revision: u64,
    pub operation: ZkTicketOperation,
    /// Unix seconds; redemption is rejected once `now` passes this.
    /// Chosen by Alice when she issues the ticket, not derived. Distinct
    /// from any JWT-specific deadline inside `operation`'s own
    /// restrictions — see `docs/zk-ticket-authorization.md`'s "Ticket
    /// redemption expiry and JWT expiry are separate checks."
    pub redemption_deadline: u64,
    /// Per-grant randomness. Not a security boundary by itself — the
    /// fields above already bind the request to one exact grant — but it
    /// lets a caller that wants extra single-use bookkeeping track
    /// consumed nonces itself. This crate holds no state of its own; see
    /// `orbis_integration_core::SignOperation::nonce`'s doc comment for the
    /// same reasoning in the existing WebAuthn/email mechanisms.
    pub nonce: [u8; 16],
}

impl GrantAuthorizationStatement {
    /// Enforces this crate's own structural bounds — ticket id/public key
    /// sizes, and (via each operation variant's own restrictions)
    /// audience/claim-constraint bounds. Does not and cannot validate
    /// anything about the proof itself; see [`crate::ZkGrantVerifier::verify`].
    pub fn validate(&self) -> crate::Result<()> {
        if self.ticket_id.is_empty() || self.ticket_id.len() > MAX_TICKET_ID_BYTES {
            return Err(crate::ZkTicketError::TicketIdSize {
                actual: self.ticket_id.len(),
                max: MAX_TICKET_ID_BYTES,
            });
        }
        if self.ticket_pubkey.is_empty() || self.ticket_pubkey.len() > MAX_TICKET_PUBLIC_KEY_BYTES {
            return Err(crate::ZkTicketError::TicketPublicKeySize {
                actual: self.ticket_pubkey.len(),
                max: MAX_TICKET_PUBLIC_KEY_BYTES,
            });
        }
        match &self.operation {
            ZkTicketOperation::Sign { restrictions, .. } => restrictions.validate()?,
            ZkTicketOperation::Pre { .. } => {}
        }
        Ok(())
    }

    /// The exact bytes Bob signs with `t` to claim this ticket: this
    /// statement's own canonical encoding, followed by a length-prefixed
    /// binding to the live request's own content
    /// (`request_binding` — see [`crate::ZkTicketEndpoint::request_binding`]'s
    /// own doc comment for why this can't be folded into the statement
    /// itself, bound into the ZK proof, the way every other field here
    /// is). Alice fixes every field of the statement offline, before Bob
    /// or his request exist; `request_binding` is the one piece Bob
    /// supplies fresh, at redemption, which is exactly why it has to be
    /// covered by his live signature rather than her offline proof. Both
    /// this crate's own [`crate::verify_ticket_auth`] and whatever
    /// produces `ticket_signature` (the SDK/WASM layer, not this crate)
    /// must compute this identically — the single source of truth for
    /// what `t` actually signs.
    pub fn signing_payload(&self, request_binding: &[u8]) -> Vec<u8> {
        let mut out = self.canonical_bytes();
        crate::write_len_prefixed(&mut out, request_binding);
        out
    }
}

impl CanonicalOperation for GrantAuthorizationStatement {
    /// Canonical, deterministic, domain-separated encoding — see
    /// `orbis_integration_core::SignOperation::canonical_bytes`'s own doc
    /// comment for why every variable-length field is length-prefixed, and
    /// `crate::write_optional_bytes` for why an absent optional field can't
    /// just encode as a zero-length one.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ZK_TICKET_GRANT_DOMAIN);
        crate::write_len_prefixed(&mut out, &self.ticket_id);
        crate::write_len_prefixed(&mut out, &self.ticket_pubkey);
        crate::write_len_prefixed(&mut out, self.network_id.as_bytes());
        crate::write_len_prefixed(&mut out, self.ring_id.as_bytes());
        crate::write_len_prefixed(&mut out, &self.account_scope);
        out.extend_from_slice(&self.config_revision.to_be_bytes());
        self.operation.write_canonical(&mut out);
        out.extend_from_slice(&self.redemption_deadline.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClaimConstraint, MAX_AUDIENCE_BYTES};

    fn sample_sign() -> GrantAuthorizationStatement {
        GrantAuthorizationStatement {
            ticket_id: vec![1, 2, 3],
            ticket_pubkey: vec![9; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            account_scope: vec![4, 5, 6],
            config_revision: 1,
            operation: ZkTicketOperation::Sign {
                derivation_id: "deriv-1".to_string(),
                restrictions: SignTicketRestrictions {
                    allowed_audience: Some("defra.example".to_string()),
                    allowed_claims: vec![ClaimConstraint {
                        claim: "sub".to_string(),
                        value: "agent-1".to_string(),
                    }],
                    max_jwt_lifetime_secs: Some(3600),
                    absolute_jwt_deadline: None,
                },
            },
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
        }
    }

    fn sample_pre() -> GrantAuthorizationStatement {
        GrantAuthorizationStatement {
            ticket_id: vec![1, 2, 3],
            ticket_pubkey: vec![9; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            account_scope: vec![4, 5, 6],
            config_revision: 1,
            operation: ZkTicketOperation::Pre {
                object_id: "doc-1".to_string(),
                restrictions: PreTicketRestrictions {
                    allowed_reader_pubkey: None,
                },
            },
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
        }
    }

    #[test]
    fn signing_payload_is_deterministic_and_varies_with_request_binding() {
        let statement = sample_sign();
        assert_eq!(
            statement.signing_payload(b"msg-a"),
            statement.signing_payload(b"msg-a")
        );
        assert_ne!(
            statement.signing_payload(b"msg-a"),
            statement.signing_payload(b"msg-b")
        );
        assert_ne!(statement.signing_payload(b""), statement.canonical_bytes());
    }

    #[test]
    fn canonical_bytes_is_deterministic() {
        assert_eq!(
            sample_sign().canonical_bytes(),
            sample_sign().canonical_bytes()
        );
        assert_eq!(
            sample_pre().canonical_bytes(),
            sample_pre().canonical_bytes()
        );
    }

    #[test]
    fn sign_and_pre_operations_never_collide() {
        // Same ticket/network/ring/scope/revision/deadline/nonce, only the
        // operation variant differs — the tag byte must keep these apart.
        assert_ne!(
            sample_sign().canonical_bytes(),
            sample_pre().canonical_bytes()
        );
    }

    #[test]
    fn differing_ticket_id_or_pubkey_changes_encoding() {
        let base = sample_sign();

        let mut different_id = base.clone();
        different_id.ticket_id = vec![9, 9, 9];
        assert_ne!(base.canonical_bytes(), different_id.canonical_bytes());

        let mut different_pubkey = base.clone();
        different_pubkey.ticket_pubkey = vec![1; 32];
        assert_ne!(base.canonical_bytes(), different_pubkey.canonical_bytes());
    }

    #[test]
    fn differing_network_or_ring_changes_encoding() {
        let base = sample_sign();

        let mut different_network = base.clone();
        different_network.network_id = "9001".to_string();
        assert_ne!(base.canonical_bytes(), different_network.canonical_bytes());

        let mut different_ring = base.clone();
        different_ring.ring_id = "ring-2".to_string();
        assert_ne!(base.canonical_bytes(), different_ring.canonical_bytes());
    }

    #[test]
    fn differing_revision_or_deadline_or_nonce_changes_encoding() {
        let base = sample_sign();

        let mut different_revision = base.clone();
        different_revision.config_revision += 1;
        assert_ne!(base.canonical_bytes(), different_revision.canonical_bytes());

        let mut different_deadline = base.clone();
        different_deadline.redemption_deadline += 1;
        assert_ne!(base.canonical_bytes(), different_deadline.canonical_bytes());

        let mut different_nonce = base.clone();
        different_nonce.nonce = [8; 16];
        assert_ne!(base.canonical_bytes(), different_nonce.canonical_bytes());
    }

    #[test]
    fn differing_target_or_restrictions_changes_encoding() {
        let base = sample_sign();

        let mut different_target = base.clone();
        different_target.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-2".to_string(),
            restrictions: SignTicketRestrictions::default(),
        };
        assert_ne!(base.canonical_bytes(), different_target.canonical_bytes());

        let mut different_audience = base.clone();
        different_audience.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_audience: Some("other.example".to_string()),
                ..SignTicketRestrictions::default()
            },
        };
        assert_ne!(base.canonical_bytes(), different_audience.canonical_bytes());
    }

    #[test]
    fn pre_absent_reader_pubkey_differs_from_present_empty() {
        let absent = sample_pre();
        let mut present_empty = sample_pre();
        present_empty.operation = ZkTicketOperation::Pre {
            object_id: "doc-1".to_string(),
            restrictions: PreTicketRestrictions {
                allowed_reader_pubkey: Some(Vec::new()),
            },
        };
        assert_ne!(absent.canonical_bytes(), present_empty.canonical_bytes());
    }

    #[test]
    fn differing_claim_split_does_not_collide() {
        // Same concatenated bytes across two claim constraints' fields,
        // split differently — length-prefixing must keep these apart.
        let mut a = sample_sign();
        a.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_claims: vec![ClaimConstraint {
                    claim: "AB".to_string(),
                    value: "C".to_string(),
                }],
                ..SignTicketRestrictions::default()
            },
        };
        let mut b = sample_sign();
        b.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_claims: vec![ClaimConstraint {
                    claim: "A".to_string(),
                    value: "BC".to_string(),
                }],
                ..SignTicketRestrictions::default()
            },
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }

    #[test]
    fn grant_validate_rejects_oversized_ticket_id_and_pubkey() {
        let mut too_long_id = sample_sign();
        too_long_id.ticket_id = vec![0u8; MAX_TICKET_ID_BYTES + 1];
        assert!(too_long_id.validate().is_err());

        let mut too_long_pubkey = sample_sign();
        too_long_pubkey.ticket_pubkey = vec![0u8; MAX_TICKET_PUBLIC_KEY_BYTES + 1];
        assert!(too_long_pubkey.validate().is_err());

        assert!(sample_sign().validate().is_ok());
        assert!(sample_pre().validate().is_ok());
    }

    #[test]
    fn grant_validate_propagates_sign_restriction_violations() {
        let mut invalid = sample_sign();
        invalid.operation = ZkTicketOperation::Sign {
            derivation_id: "deriv-1".to_string(),
            restrictions: SignTicketRestrictions {
                allowed_audience: Some("a".repeat(MAX_AUDIENCE_BYTES + 1)),
                ..SignTicketRestrictions::default()
            },
        };
        assert!(invalid.validate().is_err());
    }
}

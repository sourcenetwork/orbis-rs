//! The raw wire-level evidence a ticket redemption carries, and the
//! complete ticket Alice hands Bob out of band. See the crate-level doc
//! comment for the overall design.

use crate::{GrantAuthorizationStatement, Result, ZkTicketEndpoint, ZkTicketError};

/// The raw wire-level evidence a ZK ticket redemption carries, independent
/// of any specific endpoint — e.g. the `ZkTicketAssertion` proto message
/// (duplicated per service that accepts one; see `docs/zk-ticket-authorization.md`
/// and this workspace's existing `WebAuthnAssertion`/`EmailAssertion`
/// per-service-duplication convention). `nonce` and `proof`/`ticket_signature`
/// are kept as plain `Vec<u8>` here, converted/validated inside
/// [`crate::verify_ticket_auth`] — same style this workspace's sibling
/// mechanisms (`orbis_webauthn::WebAuthnEvidence`, `orbis_email::EmailEvidence`)
/// use for their own wire evidence types.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ZkTicketEvidence {
    pub ticket_id: Vec<u8>,
    /// The ticket's own public key `T` (raw Ed25519, 32 bytes).
    pub ticket_pubkey: Vec<u8>,
    pub config_revision: u64,
    /// Unix seconds; redemption is rejected once `now` passes this.
    pub redemption_deadline: u64,
    /// Per-grant randomness; must be exactly 16 bytes.
    pub nonce: Vec<u8>,
    pub proof: Vec<u8>,
    /// Caller-supplied anti-replay tag — see [`crate::ZkGrantVerifier::verify`]'s
    /// own doc comment on this field.
    pub redemption_tag: Vec<u8>,
    /// Bob's Ed25519 signature, with `ticket_pubkey`, over
    /// [`GrantAuthorizationStatement::signing_payload`] — proves possession
    /// of the matching private key `t`, not possession of anything else
    /// (e.g. PRE's own reader key — see `docs/zk-ticket-authorization.md`'s
    /// "PRE" section on why both are verified independently), *and* intent
    /// behind this exact live request (see [`crate::ZkTicketEndpoint::request_binding`]).
    pub ticket_signature: Vec<u8>,
}

/// Everything Alice hands Bob out of band to redeem one grant: her
/// offline-fixed statement fields, the proof she generated against them,
/// and the private half (`t`) of the ticket key pair she authorized —
/// everything [`ZkTicketEvidence`] carries except `ticket_signature`
/// itself, which only Bob (holding `t`) can produce, and only once his
/// live request's own content exists to bind (see
/// [`crate::ZkTicketEndpoint::request_binding`]). Nothing here varies
/// between redemption attempts of the same ticket — [`ZkTicket::redeem`]
/// is a pure function of this plus the live request.
///
/// Lives here, not in the SDK or WASM crate, so both share the exact same
/// signing logic — the same "one source of truth" reasoning as this
/// crate's own canonical encoding (see the crate-level doc comment): the
/// browser package wraps this crate's logic rather than reimplementing it.
#[derive(Debug, Clone)]
pub struct ZkTicket {
    pub ticket_id: Vec<u8>,
    /// The ticket's own private key `t` (raw Ed25519 seed, 32 bytes).
    /// Alice generates this fresh per ticket and never keeps a copy —
    /// handing it to Bob *is* what authorizes him, and only him, to
    /// redeem this one grant.
    pub ticket_signing_key: [u8; 32],
    pub network_id: String,
    pub ring_id: String,
    pub config_revision: u64,
    pub redemption_deadline: u64,
    pub nonce: [u8; 16],
    pub proof: Vec<u8>,
    pub redemption_tag: Vec<u8>,
}

impl ZkTicket {
    /// Builds the exact [`GrantAuthorizationStatement`] this ticket's proof
    /// was generated against (`account_scope` reconstructed from `fields`
    /// exactly as a node would — see [`ZkTicketEndpoint::target_object_id`]),
    /// signs its
    /// [`GrantAuthorizationStatement::signing_payload`] with `t`, and
    /// returns the complete [`ZkTicketEvidence`] ready to attach to a
    /// request. Call once per redemption — a single-use ticket has nothing
    /// to gain from calling this twice for the same request, and calling
    /// it for two *different* requests produces two independently-rejected
    /// redemptions once the node-local `TicketSpendCache` sees the first.
    pub fn redeem<E: ZkTicketEndpoint>(
        &self,
        fields: &E::Fields,
        restrictions: E::Restrictions,
    ) -> ZkTicketEvidence {
        use ed25519_dalek::Signer;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&self.ticket_signing_key);
        let ticket_pubkey = signing_key.verifying_key().to_bytes().to_vec();
        let statement = GrantAuthorizationStatement {
            ticket_id: self.ticket_id.clone(),
            ticket_pubkey: ticket_pubkey.clone(),
            network_id: self.network_id.clone(),
            ring_id: self.ring_id.clone(),
            account_scope: E::target_object_id(fields).as_bytes().to_vec(),
            config_revision: self.config_revision,
            operation: E::ticket_operation(fields, restrictions),
            redemption_deadline: self.redemption_deadline,
            nonce: self.nonce,
        };
        let request_binding = E::request_binding(fields);
        let ticket_signature = signing_key
            .sign(&statement.signing_payload(&request_binding))
            .to_bytes()
            .to_vec();
        ZkTicketEvidence {
            ticket_id: self.ticket_id.clone(),
            ticket_pubkey,
            config_revision: self.config_revision,
            redemption_deadline: self.redemption_deadline,
            nonce: self.nonce.to_vec(),
            proof: self.proof.clone(),
            redemption_tag: self.redemption_tag.clone(),
            ticket_signature,
        }
    }

    /// The canonical JSON wire shape for a complete ticket, Alice hands
    /// Bob out of band -- the exact field names `crates/zk-ticket/wasm`'s
    /// `finish_sign_ticket` has always produced (byte fields as lowercase
    /// hex; `proof` nested as its own JSON object rather than hex, since
    /// snarkjs's own proof format already is JSON, and `self.proof` is
    /// that JSON's own serialized bytes -- see [`Self::redeem`]'s doc
    /// comment on where `proof` comes from). One shared conversion, here
    /// rather than duplicated in the WASM crate or any native caller
    /// (an e2e test, a future reference app's backend) that needs to read
    /// a ticket back from JSON -- same "one source of truth" reasoning as
    /// this crate's own canonical statement encoding.
    pub fn to_wire_json(&self) -> serde_json::Value {
        let proof: serde_json::Value =
            serde_json::from_slice(&self.proof).unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "ticket_id_hex": hex::encode(&self.ticket_id),
            "ticket_signing_key_hex": hex::encode(self.ticket_signing_key),
            "network_id": self.network_id,
            "ring_id": self.ring_id,
            "config_revision": self.config_revision,
            "redemption_deadline": self.redemption_deadline,
            "nonce_hex": hex::encode(self.nonce),
            "proof": proof,
            "redemption_tag_hex": hex::encode(&self.redemption_tag),
        })
    }

    /// The inverse of [`Self::to_wire_json`].
    pub fn from_wire_json(v: &serde_json::Value) -> Result<Self> {
        fn str_field<'a>(v: &'a serde_json::Value, name: &str) -> Result<&'a str> {
            v.get(name)
                .and_then(|f| f.as_str())
                .ok_or_else(|| ZkTicketError::InvalidWireJson(format!("missing field: {name}")))
        }
        fn hex_field(v: &serde_json::Value, name: &str) -> Result<Vec<u8>> {
            hex::decode(str_field(v, name)?)
                .map_err(|e| ZkTicketError::InvalidWireJson(format!("{name}: {e}")))
        }
        fn hex_array<const N: usize>(v: &serde_json::Value, name: &str) -> Result<[u8; N]> {
            hex_field(v, name)?
                .try_into()
                .map_err(|_| ZkTicketError::InvalidWireJson(format!("{name} must be {N} bytes")))
        }
        fn u64_field(v: &serde_json::Value, name: &str) -> Result<u64> {
            v.get(name)
                .and_then(|f| f.as_u64())
                .ok_or_else(|| ZkTicketError::InvalidWireJson(format!("missing field: {name}")))
        }
        Ok(ZkTicket {
            ticket_id: hex_field(v, "ticket_id_hex")?,
            ticket_signing_key: hex_array(v, "ticket_signing_key_hex")?,
            network_id: str_field(v, "network_id")?.to_string(),
            ring_id: str_field(v, "ring_id")?.to_string(),
            config_revision: u64_field(v, "config_revision")?,
            redemption_deadline: u64_field(v, "redemption_deadline")?,
            nonce: hex_array(v, "nonce_hex")?,
            proof: serde_json::to_vec(
                v.get("proof")
                    .ok_or_else(|| ZkTicketError::InvalidWireJson("missing field: proof".into()))?,
            )
            .map_err(|e| ZkTicketError::InvalidWireJson(format!("proof: {e}")))?,
            redemption_tag: hex_field(v, "redemption_tag_hex")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zk_ticket_wire_json_round_trips() {
        let ticket = ZkTicket {
            ticket_id: vec![1, 2, 3, 4],
            ticket_signing_key: [9; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-1".to_string(),
            config_revision: 3,
            redemption_deadline: 1_900_000_000,
            nonce: [7; 16],
            proof: serde_json::json!({"pi_a": [1, 2, 3], "pi_b": "stub"})
                .to_string()
                .into_bytes(),
            redemption_tag: vec![5, 6, 7, 8],
        };
        let wire = ticket.to_wire_json();
        assert_eq!(wire["ticket_id_hex"], "01020304");
        assert_eq!(wire["network_id"], "9000");
        assert_eq!(wire["proof"]["pi_b"], "stub");

        let round_tripped = ZkTicket::from_wire_json(&wire).expect("valid wire JSON");
        assert_eq!(round_tripped.ticket_id, ticket.ticket_id);
        assert_eq!(round_tripped.ticket_signing_key, ticket.ticket_signing_key);
        assert_eq!(round_tripped.network_id, ticket.network_id);
        assert_eq!(round_tripped.ring_id, ticket.ring_id);
        assert_eq!(round_tripped.config_revision, ticket.config_revision);
        assert_eq!(
            round_tripped.redemption_deadline,
            ticket.redemption_deadline
        );
        assert_eq!(round_tripped.nonce, ticket.nonce);
        assert_eq!(round_tripped.redemption_tag, ticket.redemption_tag);
        // `proof` round-trips through JSON re-serialization, not
        // byte-for-byte -- confirm it parses back to the same value rather
        // than requiring identical whitespace/key order.
        let original_proof: serde_json::Value = serde_json::from_slice(&ticket.proof).unwrap();
        let round_tripped_proof: serde_json::Value =
            serde_json::from_slice(&round_tripped.proof).unwrap();
        assert_eq!(original_proof, round_tripped_proof);
    }

    #[test]
    fn zk_ticket_from_wire_json_rejects_missing_field() {
        let wire = serde_json::json!({"ticket_id_hex": "01020304"});
        let err = ZkTicket::from_wire_json(&wire).unwrap_err();
        assert!(matches!(err, ZkTicketError::InvalidWireJson(_)));
    }
}

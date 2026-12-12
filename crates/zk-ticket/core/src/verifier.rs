//! The seam a concrete proof-system backend implements. See the
//! crate-level doc comment for the overall design.

use crate::{GrantAuthorizationStatement, Result, ZkProof, ZkSuiteId, ZkVerifierConfig};

/// Verifies ZK ticket-authorization proofs for one suite. The initial
/// implementation, `Groth16Bls12381Verifier`, lives in the separate
/// `orbis-zk-groth16` crate — see the crate-level doc comment for why the
/// split exists.
pub trait ZkGrantVerifier: Send + Sync {
    /// The suite this verifier implements. Dispatch on this is explicit
    /// and closed — see [`ZkSuiteId`]'s own doc comment.
    fn suite_id(&self) -> ZkSuiteId;

    /// Structural validation of `config` for this suite: curve/field
    /// match, verifying-key size, and exact public-input arity for the
    /// declared `circuit_version`. Implementors should call
    /// [`ZkVerifierConfig::check_size_bounds`] first, then apply their own
    /// suite-specific checks. Does not (and cannot) prove the owner's
    /// setup ceremony was performed honestly — see
    /// `docs/zk-ticket-authorization.md`'s "Owner setup and artifact
    /// storage" for why that's not needed: a malicious owner setup can
    /// only forge things about objects that owner already controls.
    fn validate_config(&self, config: &ZkVerifierConfig) -> Result<()>;

    /// Verifies `proof` against `statement`, under `config`, the target's
    /// registered `owner_secret_commitment` (`ZkTicketAuth`'s own field of that
    /// name — the `C` the owner committed to at setup time), and
    /// `redemption_tag`.
    ///
    /// `owner_secret_commitment` is passed separately from `config` rather than
    /// folded into it because a [`ZkVerifierConfig`] describes the proof
    /// system/circuit, which an owner can reuse unchanged across objects
    /// with different commitments; both still change together under
    /// `ZkTicketAuth`'s own `revision`.
    ///
    /// `redemption_tag` is **not** reconstructed by the implementor the way
    /// every other public input is — it's supplied by the caller (echoed
    /// from the redemption request, alongside `proof`), because by
    /// construction it's a value only someone who knows the owner's secret
    /// can produce (a backend's circuit binds it to that secret and to
    /// `statement`, e.g. by hashing them together), so the verifier cannot
    /// derive it independently; that's what makes it safe to use as-is.
    /// A successful `verify()` is the caller's license to treat
    /// `redemption_tag` as that proof's own anti-replay key — e.g. as the
    /// `redemption_digest` a `Bulletin::reserve_ticket_spend` call records,
    /// so a second redemption presenting the same tag for the same ticket
    /// is rejected even though it would otherwise re-verify.
    fn verify(
        &self,
        config: &ZkVerifierConfig,
        owner_secret_commitment: &[u8],
        statement: &GrantAuthorizationStatement,
        redemption_tag: &[u8],
        proof: &ZkProof,
    ) -> Result<()>;
}

//! Poseidon-over-BLS12-381 permutation, mirroring
//! `crates/zk-ticket/circuits/poseidon_bls12381.circom` exactly (same
//! constants, same round schedule, same S-box placement) — this crate's
//! own copy, not a reimplementation of a different design. **NOT
//! reviewed** — see that circuit's own `README.md`: this hand-rolled
//! permutation is "the first security-relevant choice in this strawman
//! that most needs real review." Correctness here is checked only against
//! this workspace's own committed fixtures
//! (`crates/zk-ticket/circuits/fixtures/example_{input,public}.json`), which
//! were themselves produced by the real circom/snarkjs toolchain — see
//! this module's own tests.
//!
//! Lives in its own crate (not inlined into `zk-ticket-wasm` or an e2e
//! test) specifically so there is exactly one of these: both the browser
//! package (`crates/zk-ticket/wasm`, via a path dependency
//! crossing back into this crate from its own standalone `[workspace]`)
//! and native test code that needs to generate a real witness (e.g. the
//! `zk_ticket_sign_scenario` Docker e2e test) share this one
//! implementation rather than each carrying a drifting copy.
//!
//! `jubjub::Fq` (`== bls12_381::Scalar`) is the field, matching this
//! workspace's existing convention for BLS12-381 scalar-field arithmetic
//! (`crates/crypto/src/jubjub/poseidon.rs`, a *different* Poseidon
//! instance — different constants, different round count — used for an
//! unrelated transcript hash; the two must never be confused for each
//! other).

use ff::{Field, PrimeField};
use jubjub::Fq;

use crate::poseidon_constants::{T3_C, T3_M, T4_C, T4_M};

const N_ROUNDS_F: usize = 8;
const N_ROUNDS_P: usize = 56;
const HALF_F: usize = N_ROUNDS_F / 2;

fn parse_row<const N: usize>(row: &[&str; N]) -> [Fq; N] {
    row.map(|s| {
        Fq::from_str_vartime(s).expect("embedded Poseidon constant parses as a field element")
    })
}

fn is_full_round(r: usize) -> bool {
    !(HALF_F..HALF_F + N_ROUNDS_P).contains(&r)
}

/// `x^5` — this circuit's S-box, applied to every element in a full round
/// and only to element 0 in a partial round (`grant_binding.circom`'s own
/// `isFull || j == 0` condition).
fn sbox(x: Fq) -> Fq {
    x.square().square() * x
}

fn permute<const T: usize>(mut state: [Fq; T], c: &[[&str; T]; 64], m: &[[&str; T]; T]) -> [Fq; T] {
    let m: [[Fq; T]; T] = m.map(|row| parse_row(&row));
    for (r, c_row) in c.iter().enumerate() {
        let c_row = parse_row(c_row);
        let full = is_full_round(r);
        let mut sboxed = [Fq::ZERO; T];
        for j in 0..T {
            let ark = state[j] + c_row[j];
            sboxed[j] = if full || j == 0 { sbox(ark) } else { ark };
        }
        let mut next = [Fq::ZERO; T];
        for j in 0..T {
            let mut lc = Fq::ZERO;
            for k in 0..T {
                lc += m[k][j] * sboxed[k];
            }
            next[j] = lc;
        }
        state = next;
    }
    state
}

/// `PoseidonBls12381T3([a, b])` — two-input hash (state width 3: a leading
/// zero plus the two inputs).
pub fn poseidon_t3(inputs: [Fq; 2]) -> Fq {
    let state = [Fq::ZERO, inputs[0], inputs[1]];
    permute::<3>(state, &T3_C, &T3_M)[0]
}

/// `PoseidonBls12381T4([a, b, c])` — three-input hash (state width 4).
pub fn poseidon_t4(inputs: [Fq; 3]) -> Fq {
    let state = [Fq::ZERO, inputs[0], inputs[1], inputs[2]];
    permute::<4>(state, &T4_C, &T4_M)[0]
}

/// Reduces arbitrary-length big-endian bytes to a field element by Horner's
/// method (`acc = acc*256 + byte`, folded under field arithmetic) — the
/// same semantics as `ark_ff::PrimeField::from_be_bytes_mod_order`, which
/// `orbis-zk-groth16` (the server-side verifier) uses for exactly the same
/// four values this crate needs to agree with it on: `account_scope`,
/// `owner_secret_commitment`, the grant's SHA-256 digest, and
/// `redemption_tag`. Works for any byte length, unlike a fixed-width
/// little-endian trick, since `account_scope` in particular is an
/// arbitrary-length UTF-8 object id.
pub fn scalar_from_be_bytes_mod_order(bytes: &[u8]) -> Fq {
    let base = Fq::from(256u64);
    bytes
        .iter()
        .fold(Fq::ZERO, |acc, &b| acc * base + Fq::from(b as u64))
}

/// This crate's own copy of the circuit's hardcoded domain separator —
/// see `grant_binding.circom`'s own comment: "STRAWMAN placeholder -- not
/// a reviewed domain separator."
pub const DOMAIN: u64 = 424_242_424_242;

#[cfg(test)]
mod tests {
    use super::*;

    fn fq(s: &str) -> Fq {
        Fq::from_str_vartime(s).unwrap()
    }

    /// `crates/zk-ticket/circuits/fixtures/example_input.json`/`example_public.json`
    /// — a hand-chosen, full witness (`k`, `scope`, `grantHash` private/public
    /// inputs plus the `commitment`/`authTag` the real circom/snarkjs
    /// toolchain computed for them). Matching this exactly is what proves
    /// this permutation is a correct port, not just "runs without panicking."
    #[test]
    fn matches_the_real_toolchains_example_fixture() {
        let k = fq("123456789012345");
        let scope = fq("111222333444555");
        let grant_hash = fq("987654321098765");
        let expected_commitment =
            fq("33530220177921635784874998887785871043288328139278531847883260905468649631154");
        let expected_auth_tag =
            fq("15791715622678324779800240259986849846472127696710460373205465113923200149632");

        assert_eq!(poseidon_t4([DOMAIN.into(), scope, k]), expected_commitment);
        assert_eq!(poseidon_t3([k, grant_hash]), expected_auth_tag);
    }

    /// `crates/zk-ticket/circuits/fixtures/grant_example_public.json`'s
    /// `grantHash` entry — the real `SHA-256(canonical_bytes(statement))`
    /// of `orbis-zk-groth16`'s own `grounded_statement()` fixture
    /// (reproduced here verbatim; see that crate's test module), reduced
    /// mod the field order exactly the way `orbis-zk-groth16::grant_hash_scalar`
    /// does server-side. No secret `k` needed: this independently
    /// cross-validates `scalar_from_be_bytes_mod_order` (used here for
    /// `grant_hash`/`scope`/`commitment`/`redemption_tag` alike) against
    /// ground truth the real circom/snarkjs toolchain produced, not just
    /// this crate's own round-trip.
    #[test]
    fn scalar_from_be_bytes_mod_order_matches_the_real_toolchains_grant_hash() {
        use orbis_integration_core::CanonicalOperation;
        use orbis_zk_ticket_core::{
            ClaimConstraint, GrantAuthorizationStatement, SignTicketRestrictions, ZkTicketOperation,
        };
        use sha2::{Digest, Sha256};

        let statement = GrantAuthorizationStatement {
            ticket_id: vec![0xAA, 0xBB, 0xCC],
            ticket_pubkey: vec![0x11; 32],
            network_id: "9000".to_string(),
            ring_id: "ring-zk-groth16-fixture".to_string(),
            account_scope: 111_222_333_444_555u64.to_be_bytes().to_vec(),
            config_revision: 1,
            operation: ZkTicketOperation::Sign {
                derivation_id: "deriv-zk-groth16-fixture".to_string(),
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
            nonce: [0x42; 16],
        };
        let digest = Sha256::digest(statement.canonical_bytes());
        let expected_grant_hash =
            fq("31043840223351056635029432318839196404292471000112640151243871159563362595393");
        assert_eq!(scalar_from_be_bytes_mod_order(&digest), expected_grant_hash);

        let expected_scope = fq("111222333444555");
        assert_eq!(
            scalar_from_be_bytes_mod_order(&statement.account_scope),
            expected_scope
        );
    }
}

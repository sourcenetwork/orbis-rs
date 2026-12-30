//! BLS12-381-backend counterpart to `lean_conformance.rs`: checks the real
//! reshare code against `proofs/lean/ResharingTestVector.lean`'s proven
//! concrete example. A drift in either side fails here.
//!
//! The Lean file is the source of every number used below (both the input
//! polynomial coefficients and the expected outputs) — this test reads them
//! from its generated contract rather than hand-copying them, so the only
//! thing that could make this test pass for the wrong reason is the Lean
//! file itself (which `lake build -R` already checks).

#![cfg(feature = "bls12-381")]

use std::collections::HashMap;

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::Group;
use crypto::bls12_381::common::PolynomialCommitment;
use crypto::bls12_381::dkg::DKGNode;
use crypto::r#trait::{DistributedShare, Dkg, DkgRole};
use lean_conformance::{lean_contract::load_contract, lean_contract::ContractSnapshot};

/// The Lean contract generator builds via `lake`. Environments without a Lean
/// toolchain skip this test gracefully; `ORBIS_REQUIRE_LAKE=1` makes a
/// missing `lake` a failure (set by the Lean-conformance CI job).
fn lake_available() -> bool {
    let available = std::process::Command::new("lake")
        .current_dir(lean_conformance::lean_contract::lean_dir())
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(
        available || std::env::var("ORBIS_REQUIRE_LAKE").as_deref() != Ok("1"),
        "ORBIS_REQUIRE_LAKE=1 and lake is not runnable"
    );
    available
}

fn parse_u32_list(csv: &str) -> Vec<u32> {
    csv.split(',').map(|s| s.parse().unwrap()).collect()
}

fn parse_fr_coeffs(csv: &str) -> Vec<Fr> {
    csv.split(',')
        .map(|s| Fr::from(s.parse::<u64>().unwrap()))
        .collect()
}

/// Horner's method, mirroring `crypto::helpers::eval_poly_at` (crate-private,
/// so reimplemented here rather than exposed just for this test).
fn eval_scalar_poly(coeffs: &[Fr], x: Fr) -> Fr {
    let mut iter = coeffs.iter().copied();
    let mut result = iter.next().expect("non-empty coefficient list");
    let mut x_power = x;
    for coeff in iter {
        result += coeff * x_power;
        x_power *= x;
    }
    result
}

fn commitment_for(coeffs: &[Fr]) -> PolynomialCommitment {
    PolynomialCommitment {
        coefficients: coeffs
            .iter()
            .map(|&c| G1Affine::from(G1Projective::generator() * c))
            .collect(),
    }
}

#[test]
fn bls12_381_reshare_matches_lean_test_vector() {
    if !lake_available() {
        eprintln!("skipping bls12_381_reshare_matches_lean_test_vector: `lake` (Lean) not on PATH");
        return;
    }
    let snapshot: ContractSnapshot =
        load_contract().unwrap_or_else(|error| panic!("load Lean reshare contract: {error}"));
    let values: HashMap<&str, &str> = snapshot
        .as_map()
        .unwrap_or_else(|error| panic!("parse Lean reshare contract: {error}"));

    let old_threshold: usize = values["old_threshold"].parse().unwrap();
    let old_total: usize = values["old_total"].parse().unwrap();
    let selected = parse_u32_list(values["selected_dealers"]);
    let q1_coeffs = parse_fr_coeffs(values["q1_coeffs"]);
    let q3_coeffs = parse_fr_coeffs(values["q3_coeffs"]);
    let old_secret: u64 = values["old_secret"].parse().unwrap();
    let expected_shares: HashMap<u32, u64> = (1..=4)
        .map(|i| (i, values[&*format!("share_{i}")].parse().unwrap()))
        .collect();

    assert_eq!(selected, vec![1, 3], "Lean contract's selected dealer set");

    let commitment1 = commitment_for(&q1_coeffs);
    let commitment3 = commitment_for(&q3_coeffs);
    let session_id: u128 = 1;

    // Drive the real reshare-receiver path (`DKGNode::compute_secret_share`,
    // `compute_aggregate_public_key`), for one receiver per new-committee
    // index, exactly as `test_dkg_reshare_selected_subset` does but with this
    // fixed vector instead of a randomly generated one.
    for (&new_id, &expected_share) in &expected_shares {
        let mut receiver = *DKGNode::new(
            new_id,
            old_threshold,
            old_total,
            session_id,
            DkgRole::Receiver,
        )
        .expect("construct receiver node");

        receiver
            .receive_commitment(1, commitment1.clone())
            .expect("receive dealer 1's commitment");
        receiver
            .receive_commitment(3, commitment3.clone())
            .expect("receive dealer 3's commitment");
        receiver
            .select_reshare_participants(selected.clone())
            .expect("select the reshare participants");

        for (from_id, coeffs) in [(1u32, &q1_coeffs), (3u32, &q3_coeffs)] {
            let value = eval_scalar_poly(coeffs, Fr::from(new_id as u64));
            receiver
                .receive_share(DistributedShare {
                    from_id,
                    to_id: new_id,
                    value,
                    nonce: [0u8; 16],
                    session_id,
                })
                .unwrap_or_else(|error| panic!("receive share from dealer {from_id}: {error}"));
        }

        let share = receiver
            .compute_secret_share()
            .expect("compute the reshared secret share");
        assert_eq!(
            share.v,
            Fr::from(expected_share),
            "receiver {new_id}'s reshared share must match the Lean-proven value"
        );

        let aggregate_pk = receiver
            .compute_aggregate_public_key()
            .expect("compute the aggregate public key");
        assert_eq!(
            aggregate_pk,
            G1Affine::from(G1Projective::generator() * Fr::from(old_secret)),
            "receiver {new_id}'s aggregate public key must preserve the Lean-proven old secret"
        );
    }
}

#!/usr/bin/env bash
set -euo pipefail

# Regenerates crates/zk-ticket/circuits/e2e-setup/ from the circuit source
# as it stands right now, and only replaces the committed files if a fresh
# proof against the new setup actually verifies.
#
# Run this whenever grant_binding.circom, poseidon_bls12381.circom, or
# bls12381_poseidon_constants.circom changes. Without it, the committed
# e2e-setup/{circuit_final.zkey,verification_key.json,grant_binding.wasm,...}
# stay pinned to the OLD circuit, and
# bin/orbis-node/src/tests/e2e/zk_ticket_{sign,pre}_scenario.rs (the Docker
# e2e tests) silently keep exercising that old circuit, never your change --
# they only ever read whatever is already sitting in e2e-setup/.
#
# This setup is still throwaway/single-party, same as fixtures/ -- never a
# production trusted setup (see e2e-setup/'s own section of README.md).
#
# Needs circom (>=2.2.3) and node/npx on PATH; snarkjs itself is fetched
# on demand via npx.

CIRCUITS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$CIRCUITS_DIR"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> compiling circuit"
circom grant_binding.circom --r1cs --wasm --prime bls12381 -o "$WORK"

echo "==> powers of tau (session-local, throwaway -- not a real ceremony)"
npx --yes snarkjs powersoftau new bls12381 15 "$WORK/pot_0000.ptau" -v
npx --yes snarkjs powersoftau contribute "$WORK/pot_0000.ptau" "$WORK/pot_0001.ptau" \
    -n="regenerate-e2e-setup" -e="$(head -c64 /dev/urandom | base64)" -v
npx --yes snarkjs powersoftau prepare phase2 "$WORK/pot_0001.ptau" "$WORK/pot_final.ptau" -v

echo "==> circuit-specific setup"
npx --yes snarkjs groth16 setup "$WORK/grant_binding.r1cs" "$WORK/pot_final.ptau" "$WORK/circuit_0000.zkey"

echo "==> phase 2 contribution (required -- groth16 setup's own initial zkey has"
echo "    delta=1, so vk_gamma_2==vk_delta_2 until contributed to; snarkjs itself"
echo "    refuses to export a verification key from an uncontributed zkey)"
npx --yes snarkjs zkey contribute "$WORK/circuit_0000.zkey" "$WORK/circuit_final.zkey" \
    -n="regenerate-e2e-setup" -e="$(head -c64 /dev/urandom | base64)"
npx --yes snarkjs zkey export verificationkey "$WORK/circuit_final.zkey" "$WORK/verification_key.json"

echo "==> sanity check: prove+verify the new setup against fixtures/example_input.json"
node "$WORK/grant_binding_js/generate_witness.js" "$WORK/grant_binding_js/grant_binding.wasm" \
    fixtures/example_input.json "$WORK/witness.wtns"
npx --yes snarkjs groth16 prove "$WORK/circuit_final.zkey" "$WORK/witness.wtns" \
    "$WORK/proof.json" "$WORK/public.json"
npx --yes snarkjs groth16 verify "$WORK/verification_key.json" "$WORK/public.json" "$WORK/proof.json"

if diff -q "$WORK/public.json" fixtures/example_public.json > /dev/null; then
    echo "    public inputs match fixtures/example_public.json -- circuit's public-input relation is unchanged"
else
    echo "    WARNING: public inputs differ from fixtures/example_public.json"
    echo "    expected ONLY if you intentionally changed the circuit's public-input shape"
fi

echo "==> replacing committed e2e-setup/ files"
cp "$WORK/grant_binding.r1cs" e2e-setup/grant_binding.r1cs
cp "$WORK/grant_binding_js/grant_binding.wasm" e2e-setup/grant_binding.wasm
cp "$WORK/grant_binding_js/generate_witness.js" e2e-setup/generate_witness.js
cp "$WORK/grant_binding_js/witness_calculator.js" e2e-setup/witness_calculator.js
cp "$WORK/circuit_final.zkey" e2e-setup/circuit_final.zkey
cp "$WORK/verification_key.json" e2e-setup/verification_key.json

echo "==> done -- review 'git status e2e-setup/' / 'git diff --stat e2e-setup/' and commit if this is what you expect"

import Mathlib.Algebra.Module.Basic

/-!
# PET equality-check algebraic spec

Models `Pet::verify_pet_match`'s defining equation
(`crates/crypto/src/{jubjub,bls12_381}/pet.rs`): a tag
`T = F(owner) + r_tag * pet_pk` (constructed by Bankd, the tag producer,
outside this repo — see `crates/crypto/src/trait/pet.rs`'s module doc) is
checked against `T == F(target) + combined_check`, where `combined_check`
is this committee's correctly Lagrange-recovered `pet_sk * R` for
`R = tag.ephemeral_point = r_tag * G` (see `ThresholdPointRecovery.lean`'s
`combine_shares_recovers_secret_smul`, instantiated at that `R`) and
`pet_pk = pet_sk * G`.

The check is sound exactly because scalar multiplication over a field
commutes: `pet_sk * (r_tag * G) = r_tag * (pet_sk * G)`, i.e.
`combined_check` always equals `r_tag * pet_pk`, regardless of which secret
(`pet_sk`) or point (`R`) side it is computed from. So the equation reduces
to `F(owner) = F(target)` with the shared `r_tag * pet_pk` term cancelling
from both sides — the check can only ever succeed when the claimed owner's
fingerprint matches the audited target's, never otherwise (assuming the
construction equation for `T` itself, taken as a hypothesis here since it
is Bankd's, not Orbis's, code).

Property proved: `verify_pet_match_iff_fingerprint_eq`.
-/

namespace PetMatchSoundness

variable {F : Type*} [Field F] {M : Type*} [AddCommGroup M] [Module F M]

/-- `Pet::verify_pet_match`'s check succeeds iff the claimed owner's
fingerprint equals the audited target's — never otherwise — given the tag
was honestly constructed as `tag = fOwner + rTag • (sk • g)` and
`combinedCheck` is the threshold's correctly recovered `sk • (rTag • g)`. -/
theorem verify_pet_match_iff_fingerprint_eq
    (g : M) (sk rTag : F) (fOwner fTarget tag combinedCheck : M)
    (htag : tag = fOwner + rTag • (sk • g))
    (hcheck : combinedCheck = sk • (rTag • g)) :
    tag = fTarget + combinedCheck ↔ fOwner = fTarget := by
  subst htag hcheck
  rw [smul_smul, smul_smul, mul_comm sk rTag, add_left_inj]

end PetMatchSoundness

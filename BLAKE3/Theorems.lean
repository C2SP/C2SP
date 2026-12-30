import Blake3

/-!
# Structural tree theorems for `Blake3.lean`

Section 4.3.2 of `BLAKE3.md` specifies the binary Merkle tree's shape by rules; `Blake3.lean`
computes the split via `leftSubtreeChunks`, the largest power of two strictly less than `n`.
These theorems prove that `leftSubtreeChunks` satisfies every rule of §4.3.2 and is uniquely
determined by them, using only Lean's standard axioms.
-/

namespace Blake3

/-- Both subtrees of an `n ≥ 2` chunk tree are nonempty (§4.3.2). -/
theorem split_nonempty (n : Nat) (h : 1 < n) :
    0 < leftSubtreeChunks n h ∧ 0 < n - leftSubtreeChunks n h :=
  ⟨leftSubtreeChunks_pos h, by have := leftSubtreeChunks_lt h; omega⟩

/-- Every left subtree has a power-of-two number of chunks (§4.3.2). -/
theorem left_power_of_two (n : Nat) (h : 1 < n) : ∃ k, leftSubtreeChunks n h = 2 ^ k :=
  ⟨_, rfl⟩

/-- Every left subtree contains at least as many chunks as its sibling right subtree (§4.3.2). -/
theorem left_big (n : Nat) (h : 1 < n) : n - leftSubtreeChunks n h ≤ leftSubtreeChunks n h := by
  have := Nat.lt_log2_self (n := n - 1)
  rw [Nat.pow_succ] at this
  unfold leftSubtreeChunks
  omega

/-- The §4.3.2 rules uniquely determine the split: any power of two below `n` that is at least
the remaining right subtree equals `leftSubtreeChunks n h`. -/
theorem split_unique (n k : Nat) (h : 1 < n) (hlt : 2 ^ k < n) (hbig : n - 2 ^ k ≤ 2 ^ k) :
    2 ^ k = leftSubtreeChunks n h := by
  have lo : k ≤ (n - 1).log2 := (Nat.le_log2 (by omega)).2 (by omega)
  have hi : (n - 1).log2 < k + 1 := (Nat.log2_lt (by omega)).2 (by rw [Nat.pow_succ]; omega)
  unfold leftSubtreeChunks
  rw [show (n - 1).log2 = k by omega]

/-- A full power-of-two subtree of `2^(k+1)` chunks splits evenly into two subtrees of `2^k`
chunks, keeping every left subtree a complete binary tree (§4.3.2). -/
theorem full_splits_in_half (k : Nat) :
    leftSubtreeChunks (2 ^ (k + 1)) (by
      have := Nat.two_pow_pos k
      rw [Nat.pow_succ]
      omega) = 2 ^ k := by
  have hpos := Nat.two_pow_pos k
  have h1 : 1 < 2 ^ (k + 1) := by rw [Nat.pow_succ]; omega
  exact (split_unique (2 ^ (k + 1)) k h1 (by rw [Nat.pow_succ]; omega)
    (by rw [Nat.pow_succ]; omega)).symm

end Blake3

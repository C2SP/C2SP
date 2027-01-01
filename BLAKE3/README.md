# BLAKE3 in Lean

`Blake3.lean` is a standalone, zero-dependency, executable Lean 4 specification of
[`BLAKE3.md`](../BLAKE3.md) (`BLAKE3@v1.0.0`), incorporating the refinements merged into
[Wychelean PR #15](https://github.com/rozbb/wychelean/pull/15) by Michael Rosenberg (`@rozbb`)
and adding machine-checked structural tree proofs in `Theorems.lean`.

## Contents

- `Blake3.lean`: total executable specification covering constants (§2), quarter-round `g`,
  7-round `compress`, and `first8` (§3), chunks, parent nodes, incomplete binary Merkle tree
  with structural termination and type-level `2^64` length bounds (§4.1–§4.3), extendable output
  `RootState.squeeze` (§4.4), and all three modes (`hash`, `keyedHash`, `deriveKey`).
- `Theorems.lean`: machine-checked Lean 4 proofs (using only standard axioms) that
  `leftSubtreeChunks` satisfies every §4.3.2 tree-splitting rule and is uniquely determined by
  them.
- `Tests.lean` and `test_vectors.json`: known-answer tests verifying both Appendix traces in
  `BLAKE3.md` (every intermediate round state of `hash("IETF")` and both chunk chaining values +
  digest of the 2-chunk `keyed_hash` example) and all 35 `test_vectors.json` cases across
  `hash`, `keyedHash`, and `deriveKey` at both 131-byte XOF and 32-byte default output lengths.

## How to run

Install Lean (see [here](https://lean-lang.org/install/manual/)) — the only dependency — then:

```sh
cd BLAKE3
lake build                   # type-checks Blake3.lean and Theorems.lean
lake exe blake3Tests         # Appendix traces + test_vectors.json (inputs <= 10 KiB)
lake exe blake3Tests --full  # Appendix traces + all 35/35 test_vectors.json (up to 102,400 B)
```

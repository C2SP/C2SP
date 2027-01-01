/-!
# BLAKE3

Executable Lean 4 specification of the BLAKE3 hashing framework as defined in C2SP
`BLAKE3@v1.0.0` (<https://c2sp.org/BLAKE3@v1.0.0>).

Covers the compression function (§3), chunk and binary Merkle tree processing (§4.1–§4.3),
extendable output (§4.4), and all three modes (§1.1):
- `hash` (unkeyed hashing / XOF)
- `keyedHash` (32-byte keyed MAC / PRF)
- `deriveKey` (two-phase KDF)

This standalone specification incorporates the refinements merged into Wychelean PR #15
(<https://github.com/rozbb/wychelean/pull/15>) with zero external dependencies beyond Lean 4's
standard library.
-/

namespace Blake3

/-- A single byte. -/
abbrev Byte := UInt8
/-- A fixed-length byte vector. -/
abbrev ByteVec (n : Nat) := Vector Byte n

/-! ## Constants (§2) -/

/-- Size in bytes of a message block (§3.1). -/
abbrev blockLen : Nat := 64
/-- Size in bytes of a tree leaf chunk (§4.2). -/
abbrev chunkLen : Nat := 1024
/-- Size in bytes of a key / chaining value (§4.1). -/
abbrev keyLen : Nat := 32
/-- Default output length in bytes (§1.1). -/
abbrev defaultOutLen : Nat := 32
/-- Number of rounds in the compression function (§3.3). -/
abbrev numRounds : Nat := 7

/-- An 8-word (256-bit) chaining value or key (§3.1, §4.1). -/
abbrev ChainingValue := Vector UInt32 8
/-- A 16-word (512-bit) message block (§3.1). -/
abbrev BlockWords := Vector UInt32 16
/-- A 16-word (512-bit) internal compression state (`v` in §3.3). -/
abbrev State := Vector UInt32 16

/-- Initial value `IV[0..7]` (§2.2), identical to the SHA-256 IV. -/
def iv : ChainingValue :=
  #v[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

/-- Message word permutation applied after each round (§2.3). -/
def msgPermutation : Vector (Fin 16) 16 :=
  #v[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

/-! Domain-separation flags passed to the compression function (§2.4). -/
namespace Flags
/-- No flags set. -/
def none : UInt32 := 0x00
def chunkStart : UInt32 := 0x01
def chunkEnd : UInt32 := 0x02
def parent : UInt32 := 0x04
def root : UInt32 := 0x08
def keyedHash : UInt32 := 0x10
def deriveKeyContext : UInt32 := 0x20
def deriveKeyMaterial : UInt32 := 0x40
end Flags

/-! ## Word and byte encodings (§2.1) -/

/-- Rotate a 32-bit word right by `k` bits (`k < 32`). -/
def rotr32 (x : UInt32) (k : UInt32) : UInt32 :=
  (x >>> k) ||| (x <<< (32 - k))

/-- Read `4 * n` bytes as `n` little-endian 32-bit words (§2.1). -/
def wordsOfBytesLE {n : Nat} (v : ByteVec (4 * n)) : Vector UInt32 n :=
  Vector.ofFn fun i =>
    let b0 : UInt32 := (v[4 * i.val]'(by omega)).toUInt32
    let b1 : UInt32 := (v[4 * i.val + 1]'(by omega)).toUInt32
    let b2 : UInt32 := (v[4 * i.val + 2]'(by omega)).toUInt32
    let b3 : UInt32 := (v[4 * i.val + 3]'(by omega)).toUInt32
    b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24)

/-- Write `n` 32-bit words as `4 * n` bytes, each word little-endian (§2.1). -/
def wordsToBytesLE {n : Nat} (ws : Vector UInt32 n) : ByteVec (4 * n) :=
  Vector.ofFn fun i => (ws[i.val / 4]'(by omega) >>> (8 * (i.val % 4)).toUInt32).toUInt8

/-- Read the `blockIdx`-th `blockLen`-byte block of `input`, zero-padding any bytes past the end of
`input` and decoding as 16 little-endian 32-bit words (§3.1, §4.2). -/
def readPaddedBlock (input : Array Byte) (blockIdx : Nat) : BlockWords :=
  let block : ByteVec blockLen := Vector.ofFn fun j =>
    let idx := blockIdx * blockLen + j.val
    if h : idx < input.size then input[idx] else 0
  wordsOfBytesLE (n := 16) block

/-! ## Compression function (§3) -/

/-- Quarter-round mixing function `G(v, a, b, c, d, x, y)` (§3.2). -/
def g (v : State) (a b c d : Fin 16) (x y : UInt32) : State := Id.run do
  let mut v := v
  v := v.set a (v[a] + v[b] + x)
  v := v.set d (rotr32 (v[d] ^^^ v[a]) 16)
  v := v.set c (v[c] + v[d])
  v := v.set b (rotr32 (v[b] ^^^ v[c]) 12)
  v := v.set a (v[a] + v[b] + y)
  v := v.set d (rotr32 (v[d] ^^^ v[a]) 8)
  v := v.set c (v[c] + v[d])
  v := v.set b (rotr32 (v[b] ^^^ v[c]) 7)
  return v

/-- One round of `BLAKE3_COMPRESS`: four column quarter-rounds followed by four diagonal
quarter-rounds (§3.3). -/
def round (v : State) (m : BlockWords) : State := Id.run do
  let mut v := v
  v := g v 0 4  8 12 m[ 0] m[ 1]
  v := g v 1 5  9 13 m[ 2] m[ 3]
  v := g v 2 6 10 14 m[ 4] m[ 5]
  v := g v 3 7 11 15 m[ 6] m[ 7]
  v := g v 0 5 10 15 m[ 8] m[ 9]
  v := g v 1 6 11 12 m[10] m[11]
  v := g v 2 7  8 13 m[12] m[13]
  v := g v 3 4  9 14 m[14] m[15]
  return v

/-- Permute a 16-word message block according to `msgPermutation` (§2.3). -/
def permute (m : BlockWords) : BlockWords :=
  Vector.ofFn fun i => m[msgPermutation[i]]

/-- Initial 16-word state of `BLAKE3_COMPRESS` before the 7 rounds (§3.3). -/
def initCompressState (h : ChainingValue) (t : UInt64) (len : UInt32) (flags : UInt32) : State :=
  let tLo : UInt32 := t.toUInt32
  let tHi : UInt32 := (t >>> 32).toUInt32
  #v[h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
     iv[0], iv[1], iv[2], iv[3], tLo, tHi, len, flags]

/-- `BLAKE3_COMPRESS(h, m, t, len, flags)` returning the full 16-word output state (§3.3). -/
def compress (h : ChainingValue) (m : BlockWords) (t : UInt64) (len : UInt32) (flags : UInt32) :
    State := Id.run do
  let mut v := initCompressState h t len flags
  let mut m := m
  for _ in [0:numRounds] do
    v := round v m
    m := permute m
  for hi : i in [0:8] do
    have : i < 8 := Membership.get_elem_helper hi rfl
    v := v.set i (v[i] ^^^ v[i + 8])
    v := v.set (i + 8) (v[i + 8] ^^^ h[i])
  return v

/-- Truncate a 16-word compression output to its first 8 words `v[0..7]` (§3.3). -/
def first8 (s : State) : ChainingValue :=
  Vector.ofFn fun i => s[i.val]

/-! ## Tree mode of operation (§4) -/

/-! ### Chunks (§4.2) -/

/-- Index of the last block of a chunk. An empty chunk (which occurs only if the whole input is
empty) still has one block, which is all padding. -/
def lastBlockIdx (chunk : Array Byte) : Nat :=
  (max 1 ((chunk.size + blockLen - 1) / blockLen)) - 1

/-- Number of bytes in the last block of a chunk, not counting padding. -/
def lastBlockLen (chunk : Array Byte) : UInt32 :=
  (chunk.size - lastBlockIdx chunk * blockLen).toUInt32

/-- Flags for the `i`-th block of a chunk, except for `Flags.root`. -/
def blockFlags (chunk : Array Byte) (modeFlags : UInt32) (i : Nat) : UInt32 :=
  modeFlags
    ||| (if i = 0 then Flags.chunkStart else Flags.none)
    ||| (if i = lastBlockIdx chunk then Flags.chunkEnd else Flags.none)

/-- Compress every block of a chunk except the last, returning the chaining value to use for the
last block. If there is only one block, this is `key`. -/
def compressInitialBlocks (key : ChainingValue) (chunk : Array Byte) (chunkIdx : UInt64)
    (modeFlags : UInt32) : ChainingValue := Id.run do
  let mut h := key
  for i in [0:lastBlockIdx chunk] do
    let m := readPaddedBlock chunk i
    h := first8 (compress h m chunkIdx blockLen.toUInt32 (blockFlags chunk modeFlags i))
  return h

/-- Process a chunk that is not the root, at index `chunkIdx` in the input, returning its chaining
value (§4.2). -/
def processNormalChunk (key : ChainingValue) (chunk : Array Byte) (chunkIdx : UInt64)
    (modeFlags : UInt32) (_ : chunk.size ≤ chunkLen) : ChainingValue :=
  let h := compressInitialBlocks key chunk chunkIdx modeFlags
  let lastIdx := lastBlockIdx chunk
  let m := readPaddedBlock chunk lastIdx
  first8 (compress h m chunkIdx (lastBlockLen chunk) (blockFlags chunk modeFlags lastIdx))

/-! ### Root node (§4.4) -/

/-- The inputs to the last compression of the root node, except for the counter and `Flags.root`,
which are supplied by `RootState.squeeze`. -/
structure RootState where
  /-- Input chaining value. -/
  h : ChainingValue
  /-- Message block. -/
  m : BlockWords
  /-- Number of bytes in `m`, not counting padding. -/
  len : UInt32
  /-- All flags other than `Flags.root`. -/
  flags : UInt32

/-- The `i`-th 64-byte block of output: the root compression with counter `i` (§4.4). -/
def RootState.squeeze (root : RootState) (i : UInt64) : ByteVec blockLen :=
  wordsToBytesLE (compress root.h root.m i root.len (root.flags ||| Flags.root))

/-- Process a chunk that is the root, i.e., the only chunk of the input, up to its last compression
(§4.2). -/
def processRootChunk (key : ChainingValue) (chunk : Array Byte) (modeFlags : UInt32)
    (_ : chunk.size ≤ chunkLen) : RootState :=
  let lastIdx := lastBlockIdx chunk
  { h := compressInitialBlocks key chunk 0 modeFlags
    m := readPaddedBlock chunk lastIdx
    len := lastBlockLen chunk
    flags := blockFlags chunk modeFlags lastIdx }

/-! ### Parent nodes (§4.3) -/

/-- Process a parent node that is not the root, returning its chaining value (§4.3.1). -/
def processNormalParent (key leftCV rightCV : ChainingValue) (modeFlags : UInt32) : ChainingValue :=
  first8 (compress key (leftCV ++ rightCV) 0 blockLen.toUInt32 (modeFlags ||| Flags.parent))

/-- Process a parent node that is the root, up to its compression (§4.3.1). -/
def processRootParent (key leftCV rightCV : ChainingValue) (modeFlags : UInt32) : RootState :=
  { h := key
    m := leftCV ++ rightCV
    len := blockLen.toUInt32
    flags := modeFlags ||| Flags.parent }

/-- Number of chunks in the left subtree of a tree with `numChunks` chunks: the largest power of two
strictly less than `numChunks` (§4.3.2). A tree with only one chunk has no subtrees. -/
def leftSubtreeChunks (numChunks : Nat) (_ : 1 < numChunks) : Nat :=
  2 ^ Nat.log2 (numChunks - 1)

theorem leftSubtreeChunks_pos {n : Nat} (hn : 1 < n) : 0 < leftSubtreeChunks n hn :=
  Nat.two_pow_pos _

theorem leftSubtreeChunks_lt {n : Nat} (hn : 1 < n) : leftSubtreeChunks n hn < n := by
  unfold leftSubtreeChunks
  have h1 : n - 1 ≠ 0 := by omega
  have hle : 2 ^ Nat.log2 (n - 1) ≤ n - 1 := Nat.log2_self_le h1
  omega

/-- Chaining value of the non-root subtree covering `numChunks ≥ 1` consecutive chunks starting at
chunk index `firstChunk` (§4.3.2). -/
def subtreeCV (key : ChainingValue) (input : Array Byte) (modeFlags : UInt32)
    (firstChunk numChunks : Nat) (_ : 1 ≤ numChunks) : ChainingValue :=
  if h : numChunks = 1 then
    let start := firstChunk * chunkLen
    let chunk := input.extract start (start + chunkLen)
    processNormalChunk key chunk firstChunk.toUInt64 modeFlags (by
      simp only [chunk, Array.size_extract]; omega)
  else
    have hn : 1 < numChunks := by omega
    have hlt := leftSubtreeChunks_lt hn
    have hpos := leftSubtreeChunks_pos hn
    let leftN := leftSubtreeChunks numChunks hn
    let rightN := numChunks - leftN
    let leftCV := subtreeCV key input modeFlags firstChunk leftN (by omega)
    let rightCV := subtreeCV key input modeFlags (firstChunk + leftN) rightN (by omega)
    processNormalParent key leftCV rightCV modeFlags
termination_by numChunks

/-- Process the whole tree up to the last compression of its root (§4.3.2). If there is only one
chunk, it is the root. Otherwise, the root is the parent of the two topmost subtrees. -/
def processTree (key : ChainingValue) (input : Array Byte) (modeFlags : UInt32) : RootState :=
  if h : input.size ≤ chunkLen then
    processRootChunk key input modeFlags h
  else
    let numChunks := (input.size + chunkLen - 1) / chunkLen
    have hn : 1 < numChunks := by simp only [numChunks, chunkLen] at *; omega
    have hlt := leftSubtreeChunks_lt hn
    have hpos := leftSubtreeChunks_pos hn
    let leftN := leftSubtreeChunks numChunks hn
    let rightN := numChunks - leftN
    let leftCV := subtreeCV key input modeFlags 0 leftN (by omega)
    let rightCV := subtreeCV key input modeFlags leftN rightN (by omega)
    processRootParent key leftCV rightCV modeFlags

/-- Hash `input` in the mode given by `key` and `modeFlags`: process the tree, then squeeze output
blocks `0, 1, …` from the root, truncating to `len` bytes (§4.4). The size limits are imposed by
the spec (§1.1). They ensure that the 64-bit chunk and output counters do not wrap. -/
def rootHash (key : ChainingValue) (input : Array Byte) (modeFlags : UInt32) (len : Nat)
    (_ : input.size < 2 ^ 64) (_ : len < 2 ^ 64) : ByteVec len :=
  let root := processTree key input modeFlags
  let numBlocksOut := (len + blockLen - 1) / blockLen
  let blocks := (Vector.range numBlocksOut).flatMap fun i => root.squeeze i.toUInt64
  (blocks.take len).cast (by simp only [numBlocksOut, blockLen]; omega)

/-! ## Hashing modes (§1.1, §4.1, §4.4) -/

/-- Unkeyed BLAKE3 hashing (`hash`), returning `outputLen` bytes (default 32) (§1.1, §4.4). -/
def hash {n : Nat} (input : ByteVec n) (hn : n < 2 ^ 64) (outputLen : Nat := defaultOutLen)
    (hout : outputLen < 2 ^ 64 := by decide) : ByteVec outputLen :=
  rootHash iv input.toArray Flags.none outputLen (by simpa using hn) hout

/-- Keyed BLAKE3 hashing (`keyed_hash`) with a 32-byte key, returning `outputLen` bytes
(default 32) (§1.1, §4.1, §4.4). -/
def keyedHash {n : Nat} (key : ByteVec keyLen) (input : ByteVec n) (hn : n < 2 ^ 64)
    (outputLen : Nat := defaultOutLen) (hout : outputLen < 2 ^ 64 := by decide) :
    ByteVec outputLen :=
  let keyWords := wordsOfBytesLE (n := 8) key
  rootHash keyWords input.toArray Flags.keyedHash outputLen (by simpa using hn) hout

/-- BLAKE3 key derivation (`derive_key`) from a byte-vector context and key material, returning
`outputLen` bytes (default 32) (§1.1, §4.1, §4.4). -/
def deriveKey {c n : Nat} (context : ByteVec c) (keyMaterial : ByteVec n)
    (hc : c < 2 ^ 64) (hn : n < 2 ^ 64) (outputLen : Nat := defaultOutLen)
    (hout : outputLen < 2 ^ 64 := by decide) : ByteVec outputLen :=
  let contextKey :=
    wordsOfBytesLE (n := 8)
      (rootHash iv context.toArray Flags.deriveKeyContext keyLen (by simpa using hc) (by decide))
  rootHash contextKey keyMaterial.toArray Flags.deriveKeyMaterial outputLen (by simpa using hn) hout

end Blake3

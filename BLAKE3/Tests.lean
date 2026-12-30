import Blake3
import Lean.Data.Json

/-!
# BLAKE3 known-answer tests

Verifies `Blake3.lean` against:
1. Both execution traces in the C2SP `BLAKE3@v1.0.0` Appendix (`hash("IETF")` after each of the
   7 rounds + compression output + digest, and the 2-chunk `keyed_hash` chunk chaining values +
   digest).
2. All 35 cases in `test_vectors.json` across `hash`, `keyedHash`, and `deriveKey` at both
   131-byte extended output length and 32-byte default output length (inputs > 10 KiB enabled
   with `--full`).
-/

open Blake3

private def hexDigit (n : UInt32) : Char :=
  let d := (n &&& 0xF).toNat
  if d < 10 then Char.ofNat (48 + d) else Char.ofNat (87 + d)

private def byteToHex (b : UInt8) : String :=
  String.ofList [hexDigit (b.toUInt32 >>> 4), hexDigit b.toUInt32]

private def bytesToHex {n : Nat} (v : ByteVec n) : String :=
  String.join (v.toList.map byteToHex)

private def wordsToHex (ws : Array UInt32) : String :=
  String.intercalate " " (ws.toList.map fun (w : UInt32) =>
    String.ofList [
      hexDigit (w >>> 28), hexDigit (w >>> 24), hexDigit (w >>> 20), hexDigit (w >>> 16),
      hexDigit (w >>> 12), hexDigit (w >>> 8), hexDigit (w >>> 4), hexDigit w
    ])

private def assertEq (label expected actual : String) : IO Unit := do
  if expected != actual then
    throw (IO.userError s!"FAIL {label}:\n  expected: {expected}\n  actual:   {actual}")

private def testC2spAppendix : IO Nat := do
  let mut passed : Nat := 0
  -- Example 1: hash("IETF"), checking every intermediate round state, compress output, and digest.
  let ietf : Array UInt8 := "IETF".toUTF8.data
  let m0 := readPaddedBlock ietf 0
  let flags := Flags.chunkStart ||| Flags.chunkEnd ||| Flags.root
  let expectedRounds : List String := [
    "d7737c52 a0d29b6a d3b4f608 e20caed2 49091c17 b1abb189 961f03ba c3474f4e a7590324 9c110e95 f77c59cc b47c3370 9c1aed89 b7c28f82 bab6db43 e634ca3e",
    "4cce55f2 9cdfa58b 297f68b4 887fd036 4e620c26 321af343 b8e634b0 72737ae9 6f6ecf4a 628788fb df9428c1 a2c42d78 a51ddf7b 6cf97481 72dccb9c 1878acb8",
    "8e99a713 bd202a18 d70c8d18 603ba3ad f411ae76 88ff9580 03db2909 a12e939f 19b81233 69787f12 d2b0c5b7 52034613 21baaea8 84e5fe6d c8c96ae8 422a96d8",
    "eeb6ec2a 22f4289a 64900193 d9f751b3 216a610d f5aadf41 ddf5584d ae312167 c8f40fb3 97f06701 6eee4503 4827825d 3c59d243 473585da 90d24798 c5957f9d",
    "11876617 4a71dc87 23a5b774 185e51fa a1ed35c0 729a3348 6da19311 9716237c f66bbb71 f303cf35 585dd137 e5c9c363 8b2b32ed 6add0d37 12b87a10 f96fde3e",
    "02b010fc 345f4920 ce96e963 018a8afd c0e0faca 651d2baf 0b24a23d d1ffa8fc aa7de2ee d80796c0 ff96b6bd 7cfbf53a 292b8630 8d8e1a78 31c6cb9d b471de23",
    "a4839e1a 064b478f bb47c942 3f4a0350 efd0bb79 61167ed0 356b01f5 b40f5364 ba5d3c99 adadb369 9fcea12a f08a4ddf 7ba07e35 9e94d896 e3dfca24 568e0272"
  ]
  let mut v := initCompressState iv 0 4 flags
  let mut m := m0
  let mut rIdx := 0
  for exp in expectedRounds do
    v := round v m
    m := permute m
    assertEq s!"hash(\"IETF\") after round {rIdx}" exp (wordsToHex v.toArray)
    passed := passed + 1
    rIdx := rIdx + 1
  let compOut := first8 (compress iv m0 0 4 flags)
  assertEq "hash(\"IETF\") compress output"
    "1edea283 abe6f4e6 24896868 cfc04e8f 9470c54c ff82a646 d6b4cbd1 e2815116"
    (wordsToHex compOut.toArray)
  passed := passed + 1
  assertEq "hash(\"IETF\") digest"
    "83a2de1ee6f4e6ab686889248f4ec0cf4cc5709446a682ffd1cbb4d6165181e2"
    (bytesToHex (hash ietf.toVector (by decide)))
  passed := passed + 1

  -- Example 2: keyed_hash(0xaa^1024 || 0xbb^1024, key=0xcc^32).
  let keyCC : ByteVec keyLen := Vector.replicate keyLen (0xcc : UInt8)
  let chunkAA : ByteVec chunkLen := Vector.replicate chunkLen (0xaa : UInt8)
  let chunkBB : ByteVec chunkLen := Vector.replicate chunkLen (0xbb : UInt8)
  let chunkCV (chunk : ByteVec chunkLen) (chunkIdx : UInt64) : ChainingValue :=
    processNormalChunk (wordsOfBytesLE (n := 8) keyCC) chunk.toArray chunkIdx Flags.keyedHash
      (by simp)
  assertEq "keyed_hash chunk 0 chaining value"
    "29262c25 7bd34920 9f5c3d18 bf3fc32b 3a10e594 9837aef0 67216d78 7384dda8"
    (wordsToHex (chunkCV chunkAA 0).toArray)
  passed := passed + 1
  assertEq "keyed_hash chunk 1 chaining value"
    "a1df18f4 c3cd10d0 7a695bb0 35f28871 c2e85b18 bf08c8ea d99162be 51be2388"
    (wordsToHex (chunkCV chunkBB 1).toArray)
  passed := passed + 1
  assertEq "keyed_hash(0xaa^1024 || 0xbb^1024, key=0xcc^32)"
    "34afab3d37b3971642df4b84862c3dfa5c50d5351be79ce33bd924de559f8d05"
    (bytesToHex (keyedHash keyCC (chunkAA ++ chunkBB) (by decide)))
  passed := passed + 1
  return passed

private def testInput (n : Nat) : ByteVec n :=
  Vector.ofFn fun i => (i.val % 251).toUInt8

private def getStr (j : Lean.Json) (field : String) : IO String :=
  IO.ofExcept ((j.getObjVal? field).bind Lean.Json.getStr?)

private def getNat (j : Lean.Json) (field : String) : IO Nat :=
  IO.ofExcept ((j.getObjVal? field).bind Lean.Json.getNat?)

private def testVectors (path : System.FilePath) (full : Bool) : IO Nat := do
  let text ← IO.FS.readFile path
  let json ← IO.ofExcept (Lean.Json.parse text)
  let keyBytes := (← getStr json "key").toUTF8.data
  if hKey : keyBytes.size = keyLen then
    let keyVec : ByteVec keyLen := keyBytes.toVector.cast hKey
    let ctxBytes := (← getStr json "context_string").toUTF8.data
    let cases ← IO.ofExcept ((json.getObjVal? "cases").bind Lean.Json.getArr?)
    if cases.size != 35 then
      throw (IO.userError s!"{path}: expected 35 cases, found {cases.size}")
    let mut passed : Nat := 0
    for c in cases do
      let inputLen ← getNat c "input_len"
      if !full && inputLen > 10240 then
        continue
      let expHash ← getStr c "hash"
      let expKeyed ← getStr c "keyed_hash"
      let expDerive ← getStr c "derive_key"
      let extLen : Nat := 131
      if h : ctxBytes.size < 2 ^ 64 ∧ inputLen < 2 ^ 64 then
        let input := testInput inputLen
        let ctxVec := ctxBytes.toVector
        assertEq s!"hash(len={inputLen}, out={extLen})" expHash (bytesToHex (hash input h.2 extLen))
        assertEq s!"hash(len={inputLen}, out=32)" (expHash.take 64).toString (bytesToHex (hash input h.2))
        assertEq s!"keyedHash(len={inputLen}, out={extLen})" expKeyed (bytesToHex (keyedHash keyVec input h.2 extLen))
        assertEq s!"keyedHash(len={inputLen}, out=32)" (expKeyed.take 64).toString (bytesToHex (keyedHash keyVec input h.2))
        assertEq s!"deriveKey(len={inputLen}, out={extLen})" expDerive (bytesToHex (deriveKey ctxVec input h.1 h.2 extLen))
        assertEq s!"deriveKey(len={inputLen}, out=32)" (expDerive.take 64).toString (bytesToHex (deriveKey ctxVec input h.1 h.2))
        passed := passed + 6
      else
        throw (IO.userError s!"input_len {inputLen} exceeds 2^64 bound")
    return passed
  else
    throw (IO.userError s!"{path}: key must be {keyLen} bytes, got {keyBytes.size}")

def main (args : List String) : IO Unit := do
  let full := args.contains "--full"
  let vecPath : System.FilePath :=
    match args.filter (fun a => !a.startsWith "-") with
    | p :: _ => p
    | [] => "test_vectors.json"
  let nApp ← testC2spAppendix
  let nVec ← testVectors vecPath full
  IO.println s!"PASS: {nApp} C2SP Appendix checks + {nVec} test_vectors.json checks (full={full})"

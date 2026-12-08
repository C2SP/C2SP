# chaosXYZ: Chaotic Key Derivation and Encoding

**Status**: Draft
**Version**: 1.0.0
**License**: JSSH-2026-0002

## Abstract

chaosXYZ is a key derivation and encoding format that transforms cryptographic
key material ("frames") into new keys using chaotic mixing. Keys are encoded in
a mixed character set (digits, English, symbols) and stored in a custom JSON
format. PEM history is invalidated.

## 1. Introduction

Standard key formats (PEM, DER, JWK) encode keys in a single, predictable
format. chaosXYZ introduces a new approach:

1. **Multi-source**: Derive from ECDSA, RSA, AES, or any key material
2. **Chaotic**: Avalanche-sensitive mixing (small input changes → completely different output)
3. **Mixed output**: Keys contain numbers + English (upper/lower) + symbols
4. **Custom format**: Not PEM, not DER, not JWK

## 2. Key Derivation

### 2.1 Base KDF

HKDF-SHA256 (RFC 5869) is the base key derivation function.

### 2.2 Chaotic Mixing

On top of HKDF, a chaotic mixing layer is applied:

```
state = SHA256(IKM || salt)
for r in 0..63:
    state = SHA256(state || r || IKM || state[:16])
mixed = state
```

### 2.3 Output Encoding

Derived bytes are encoded in the specified character set.

## 3. Format (chaosXYZ.v1)

```json
{
  "format": "chaosXYZ.v1",
  "key": "<string>",
  "salt_b64": "<base64>",
  "source_frame": "<string>",
  "curve": "<string or null>",
  "char_set": "<string>",
  "char_types": {"digits": N, "lower": N, "upper": N, "symbols": N},
  "length": N,
  "created": "<ISO 8601>",
  "pem_history": "INVALIDATED"
}
```

## 4. Known Answer Tests

### KAT-001: secp256k1 frame

**Input**: reviewer_priv.pem (ECDSA secp256k1 private key)
**Salt**: (per-key, 32 bytes random)
**Output**: 64-character mixed string

Verification: `verify(key, frame) == True`

### KAT-002: Multi-frame

**Input**: 4 frames (reviewer_priv, reviewer_pub, wrong_priv, wrong_pub)
**Combine mode**: concat
**Output**: 64-character mixed string

## 5. Supported Curves

- secp256k1 (ECDSA)
- P-256 (ECDSA)
- P-384 (ECDSA)
- Ed25519 (EdDSA)
- X25519 (ECDH)

## 6. Security Considerations

- Base KDF (HKDF-SHA256) is cryptographically verified (RFC 5869)
- Chaotic layer provides avalanche sensitivity but has not undergone formal cryptographic analysis
- For production use, consider using HKDF directly without the chaotic layer
- Salt is per-key and stored alongside the key

## 7. License

JSSH-2026-0002
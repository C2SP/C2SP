---
description: Hybrid post-quantum keys on PIV tokens using a single slot
---

> [!WARNING]
> This is the editor's copy of this specification.
> For a stable rendered reference, use [c2sp.org/piv-hybrid](https://c2sp.org/piv-hybrid).

# PIV hybrid keys

This document specifies how to store a hybrid key in a single slot of a PIV
token (such as a YubiKey) that supports at least one of its components:

  * one component's private key is generated in the slot and used on the token,
  * the other component's public key is stored in the slot's certificate, and
  * the other component's private key is stored in a [piv-data][] entry.

If the token supports the post-quantum algorithm, the post-quantum component
SHOULD be in the slot.

Protocols using hybrid keys SHOULD select a single pair of traditional and
post-quantum algorithms, and a single way to combine them.

[piv-data]: https://c2sp.org/piv-data

## Private key

The private key of the component not in the slot is stored as a [piv-data][]
entry with name `c2sp.org/piv-hybrid` in the object associated with the slot.

The value of the entry is the DER encoding of a OneAsymmetricKey ([RFC 5958][],
see [RFC 9935][] for ML-KEM, [RFC 9881][] for ML-DSA, [RFC 8410][] for Ed25519
and X25519, and [RFC 5915][] for elliptic curve keys) with version `v1`.
The privateKey MUST use the seed form, if the algorithm defines one.
The attributes field MUST be omitted.

The entry MUST be sealed if the slot's PIN policy is "once" or "always", and
MUST be plaintext if it is "never".

[RFC 5958]: https://www.rfc-editor.org/rfc/rfc5958.html
[RFC 9935]: https://www.rfc-editor.org/rfc/rfc9935.html
[RFC 9881]: https://www.rfc-editor.org/rfc/rfc9881.html
[RFC 8410]: https://www.rfc-editor.org/rfc/rfc8410.html
[RFC 5915]: https://www.rfc-editor.org/rfc/rfc5915.html

## Certificate

The certificate in the slot is an X.509 v3 certificate where

  * the SubjectPublicKeyInfo is the slot's public key, and
  * a critical extension with OID `1.3.6.1.4.1.64829.3.1` holds the DER
    encoding of a SubjectPublicKeyInfo with the other component's public key.

The extension is critical so that software that doesn't implement this
specification doesn't use the slot's key on its own.

The certificate SHOULD be unsigned, as specified in [RFC 9925][].
Readers don't verify the signature.

[RFC 9925]: https://www.rfc-editor.org/rfc/rfc9925.html

When using the private key from [piv-data][], readers MUST check that the
derived public key matches the one in the certificate extension.

Writers SHOULD write the certificate after generating the slot's private key
and writing the [piv-data][] entry.

## Security considerations

Only the component in the slot is non-extractable and gated by touch. The
other component's private key is extractable as described in [piv-data][].
With PIN policy "never", it can be read by anyone with access to the token.

Against an attacker with a quantum computer, a hybrid key with the
traditional component in the slot is only as secure as its extractable
post-quantum private key.

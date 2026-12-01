---
description: Hybrid post-quantum keys on PIV tokens that support only the traditional component
---

> [!WARNING]
> This is the editor's copy of this specification.
> For a stable rendered reference, use [c2sp.org/piv-hybrid](https://c2sp.org/piv-hybrid).

# PIV hybrid keys

This document specifies how to store a hybrid key on a PIV token (such as a
YubiKey) that supports only its traditional component:

  * the traditional private key is generated and used on the token,
  * the post-quantum public key is stored in the slot's certificate, and
  * the post-quantum private key is stored in a [piv-data][] entry.

Protocols using hybrid keys SHOULD select a single pair of traditional and
post-quantum algorithms, and a single way to combine them.

[piv-data]: https://c2sp.org/piv-data

## Private key

The post-quantum private key is stored as a [piv-data][] entry with name
`c2sp.org/piv-hybrid` in the object associated with the traditional private
key's slot.

The value of the entry is the DER encoding of a OneAsymmetricKey ([RFC 5958][],
see [RFC 9935][] for ML-KEM, [RFC 9881][] for ML-DSA) with version `v1`.
The privateKey MUST use the seed form, if the algorithm defines one.
The attributes field MUST be omitted.

The entry MUST be sealed if the slot's PIN policy is "once" or "always", and
MUST be plaintext if it is "never".

[RFC 5958]: https://www.rfc-editor.org/rfc/rfc5958.html
[RFC 9935]: https://www.rfc-editor.org/rfc/rfc9935.html
[RFC 9881]: https://www.rfc-editor.org/rfc/rfc9881.html

## Certificate

The certificate in the traditional key's slot is an X.509 v3 certificate where

  * the SubjectPublicKeyInfo is the traditional public key, and
  * a critical extension with OID `1.3.6.1.4.1.64829.3.1` holds the DER
    encoding of a SubjectPublicKeyInfo with the post-quantum public key.

The extension is critical so that software that doesn't implement this
specification doesn't use the traditional key on its own.

The certificate SHOULD be unsigned, as specified in [RFC 9925][].
Readers don't verify the signature.

[RFC 9925]: https://www.rfc-editor.org/rfc/rfc9925.html

When using the post-quantum private key, readers MUST check that the derived
public key matches the one in the certificate.

Writers SHOULD write the certificate after generating the traditional private
key and writing the post-quantum private key entry.

## Security considerations

Against an attacker with a quantum computer, a hybrid key is only as secure as
its post-quantum private key, which is extractable as described in [piv-data][].
With PIN policy "never", it can be read by anyone with access to the token.

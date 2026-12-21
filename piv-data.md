---
description: Storing application data on PIV tokens, optionally protected by the PIN
---

> [!WARNING]
> This is the editor's copy of this specification.
> For a stable rendered reference, use [c2sp.org/piv-data](https://c2sp.org/piv-data).

# PIV application data objects

This document specifies a mechanism for applications to store data on a PIV
token (such as a YubiKey):

  * either associated with a key slot or not, and
  * optionally protected by the PIV PIN through a sealing key.

## Objects

Data is stored in PIV data objects with IDs in `0x5FA100`–`0x5FA1FF`, each
holding a list of named entries.

An object can be associated with a key slot or not.

  * The object with ID `0x5FA100 | S` is associated with the key in slot `S`,
    for slots `0x9A`, `0x9C`, `0x9D`, `0x9E`, and `0x82` to `0x95`. It holds
    data about that key, and is bound to the key's public key.
  * The objects with the other IDs in `0x5FA100`–`0x5FA1FF` are not associated
    with any slot.

An entry can be sealed or not. Plaintext entries can be read by anyone with
access to the token. Sealed entries are encrypted with the sealing key, which
is stored in a PIN-protected object, so they can be read only after verifying
the PIN.

## Object encoding

The content of an object is

    magic || [binding] || one or more entries

where `magic` is the 17-byte ASCII string `c2sp.org/piv-data`.

`binding` is present only in slot-associated objects. It is the 32-byte SHA-256
hash of the DER encoding of the SubjectPublicKeyInfo of the slot's public key.
The SubjectPublicKeyInfo is encoded as specified for X.509 certificates for the
key's algorithm, with EC public keys in uncompressed form and with namedCurve
parameters, which might differ from the encoding in the slot's certificate.
Readers MUST ignore objects whose binding doesn't match the slot's current
public key, and writers MAY overwrite them.

Each entry is encoded as

    name_len (1 byte) || name || type (1 byte) || value_len (2 bytes, big-endian) || value

`name` is between 1 and 255 bytes of printable ASCII (`0x21` to `0x7E`). It
SHOULD be the URL, without scheme, of the specification that defines the entry,
such as `c2sp.org/piv-hybrid`. A specification that defines more than one entry
SHOULD add a path suffix to distinguish them.

`type` is `0x00` for plaintext entries and `0x01` for sealed entries.
Other values are reserved.

An object MUST NOT contain two entries with the same name.

Readers MUST ignore entries with unknown names or reserved types.
Writers MUST preserve unrecognized entries.

## Sealed entries

The value of a sealed entry is

    nonce (12 bytes) || AES-256-GCM(key = sealing key, nonce, plaintext, ad)

where `nonce` is random, and `ad` is

    object_id (3 bytes, big-endian) || [binding] || name

where `binding` is present only for slot-associated objects.

## Sealing key storage

The sealing key is a random 32-byte key, stored in the Cardholder Iris Images
object (`0x5FC121`), which can be read only after verifying the PIN.

The content of the Iris object is BER-TLV encoded, in the style of the
PIN-protected management key that YubiKey tools store in the Printed Information
(`0x5FC109`) object.

    E1 len
       C1 20
          <32-byte sealing key>

`len` uses the BER definite form: a single byte for lengths up to 127, or `81`
or `82` followed by one or two big-endian length bytes.

Other tags inside `E1` are reserved, and writers MUST preserve them.
If the Iris object exists but has no `E1` tag, sealed entries can't be used.

If the sealing key doesn't exist, writers generate it.
The sealing key MUST NOT be replaced without resetting the whole PIV applet.

(Note that, depending on the PIV implementation, if using a key in a slot with
PIN policy "always", the private key operation might need to immediately follow
VERIFY. Reading the sealing key in between can cause the private key operation
to fail. Applications that need both MUST verify the PIN, perform the private
key operation, and then read the sealing key.)

## Security considerations

Sealed entries are PIN-protected against an attacker that obtains a cold token.
However, unlike private keys, they are extractable and are not gated by touch.

All entries can be replaced with knowledge of the management key.

Random 96-bit nonces are safe for up to 2³² encryptions, and tokens can't
sustain anywhere near 2³² writes.

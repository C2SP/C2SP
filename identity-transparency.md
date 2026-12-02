---
description: Leaf specification for identity usage
---

> [!WARNING]
> This is the editor's copy of this specification.
> For a stable rendered reference, use [c2sp.org/identity-transparency](https://c2sp.org/identity-transparency).

# Identity-based Transparency Logging Spec

This document specifies a leaf entry format for transparency logs that record
digests tied to an identity, such as a public key or an OpenID Connect (OIDC)
identity.

## Introduction

Projects such as [Sigstore][] and [Sigsum][] use transparency logs to record
signed digests so monitors can watch activity for a given key or identity. While
they already share C2SP specifications such as [tiled transparency logs][],
[checkpoints][], and [witnesses][], each defines its own leaf format and
submission rules. A common entry format lets ecosystems share monitoring tooling
and possibly share log and client tooling in the future.

Several parts of this design address issues specific to Sigstore, whose existing
leaf formats store signatures, public keys, or X.509 certificates directly in
each entry. Storing full credentials and signatures in entry bundles increases
storage and monitoring bandwidth, especially with larger post-quantum keys and
signatures such as ML-DSA ([FIPS 204][]). Because monitors and verifiers only
need digests in the leaf to match identities and verify inclusion, this
specification hashes keys and signatures, with signatures stored outside of the log.

Writing only log-computed digests into the leaf also prevents log poisoning,
where callers embed problematic bytes into entries that append-only
logs and must store and serve. Sigsum already handled this by
hashing submitted digests on the log, whereas Sigstore entries included unhashed
fields.

For Sigsum, the main motivation is a way to specify context, which its existing
leaf format lacked. Without certificates in the leaf, Sigstore needs a place to
record the OIDC claims it previously included in X.509 extensions. Entries
include hashed name-value pairs so ecosystems can attach and monitor context
such as signing scopes or OIDC claims while keeping leaves compact.

[Sigstore]: https://www.sigstore.dev/
[Sigsum]: https://www.sigsum.org/
[tiled transparency logs]: https://c2sp.org/tlog-tiles
[checkpoints]: https://c2sp.org/tlog-checkpoint
[witnesses]: https://c2sp.org/tlog-witness
[FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

## Leaf Entry Format

The leaf entry is a sequence of bytes. The leaf entry MUST start with a single
byte version identifier.

### Version 0x01

Example leaf entry, where `Hash` is `SHA-256`, `||` denotes concatenated values,
and `...` denotes repeated values:

```text
0x01 ||
ReceiptType || 
Hash(leaf owner) ||
Hash(message) ||
Hash(Hash(name1)) || Hash(Hash(value1)) ||
Hash(Hash(name2)) || Hash(Hash(value2)) ||
... ||
Hash(Hash(nameN)) || Hash(Hash(valueN)) ||
Hash(receipt)
```

The first byte MUST be the byte `0x01`. Future versions of this leaf format
MUST increment this byte value.

The next byte MUST be a receipt type identifier as defined
[below](#receipt-type).

The next 32 bytes MUST be the digest of the `leaf owner`. Depending on the
_credential_ submitted to the log, the `leaf owner` identifies a public key,
(such as a signer's public key) or an identity provider (such as an OIDC issuer).
Its encoding is defined for each credential type [below](#leaf-owner--receipt).

The next 32 bytes MUST be a digest of the `message` submitted to the log.
`message` SHOULD be the digest of the original data. `message` is hashed again
to prevent log poisoning where entries contain unwanted bytes, e.g. meaningful
content is split into byte arrays with each chunk uploaded as a message. Logs
MUST reject any messages that are not 32 bytes.

The following bytes are a name-value mapping of ecosystem-specific strings. A
32-byte digest of the digest of a name MUST be followed by the 32-byte
digest of the digest of a value. The name-value strings are double-hashed to
allow the log to accept either the name/value, or the digest of the name/value
if the name or value is large or should not be revealed to the log.
It is recommended to apply a restriction on the number of name-value pairs to
prevent large leaf entries.
Name/value pairs MUST be sorted lexicographically by the double-digest of the
name, `Hash(Hash(name))`.
Names MUST be distinct, and name-value pairs SHOULD be useful to the
decision-making of monitors.

The last 32 bytes MUST be the digest of a _receipt_. The receipt provides
non-repudiation for the log operator, proving the log received a valid
_credential_ to upload to the log. The receipt MUST be stored outside of the
entry bundle, due to its size. The log MAY set a time limit on how long a
receipt is retained. See [Receipt Type](#receipt-type) for possible receipts.

## Receipt Type

The `ReceiptType` byte in the leaf entry identifies the format of the _receipt_,
and the final 32 bytes of the leaf entry MUST be the SHA-256 digest of the
encoded receipt. Additional receipt types may be added in future revisions.

* `0x00`: NULL receipt. The receipt is the empty byte string (`""`), so
  `Hash(receipt)` is `SHA-256("")`. Used when a credential does not produce a
  third-party verifiable proof that can be kept as a receipt. Consumers rely on
  the log to have verified the credential before creating the entry.
* `0x01`: `Ed25519`. A 64-byte Ed25519 signature over the signed message defined
  in [Signature Format](#signature-format), encoded as in
  [RFC 8032, Section 5.1.2][RFC 8032].
* `0x02`: `ML-DSA-44`. A 2,420-byte ML-DSA-44 signature over the signed message
  defined in [Signature Format](#signature-format) with an empty context string,
  defined and encoded as in [FIPS 204][].
* `0x03`: `Hybrid-Ed25519-ML-DSA-44-sshsig` (reserved). Reserved for a
  2,484-byte `composite_mldsa44_ed25519_signature` over the signed message
  defined in [Signature Format](#signature-format), following
  [draft-ietf-lamps-pq-composite-sigs][] (`id-MLDSA44-Ed25519-SHA512`) and
  [draft-ietf-sshm-composite-sigs][], Section 4.2.2.1. Because these documents
  are still drafts, the final meaning of `0x03` depends on the outcome of their
  standardization process.

[RFC 8032]: https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.2
[draft-ietf-lamps-pq-composite-sigs]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs
[draft-ietf-sshm-composite-sigs]: https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs

### Signature Format

Receipts based on signatures compute the signature over the concatenation of the
specification identifier `c2sp.org/identity-transparency` (as a domain separator
demonstrating the intent to log signed data), the NUL byte `0x00`, and all
preceding bytes of the leaf entry before `Hash(receipt)`:

```text
"c2sp.org/identity-transparency" ||
0x00 ||
0x01 ||
ReceiptType ||
Hash(leaf owner) ||
Hash(message) ||
Hash(Hash(name1)) || Hash(Hash(value1)) ||
... ||
Hash(Hash(nameN)) || Hash(Hash(valueN))
```

## Leaf Owner & Receipt

The `leaf owner` and `receipt` depend on the _credential_ submitted to the log
to demonstrate ownership of an identity. Additional credentials may be added in
future revisions.

### Credential: Public Key

Public key credentials use one of the signature-based receipt types defined
above, with `leaf owner` set to the corresponding raw public key:

* `0x01` (`Ed25519`): A 32-byte Ed25519 public key encoded as in
  [RFC 8032, Section 5.1.2][RFC 8032].
* `0x02` (`ML-DSA-44`): A 1,312-byte ML-DSA-44 public key defined and encoded as
  in [FIPS 204][].
* `0x03` (`Hybrid-Ed25519-ML-DSA-44-sshsig`, reserved): A 1,344-byte
  `composite_mldsa44_ed25519_public_key` following
  [draft-ietf-lamps-pq-composite-sigs][] (`id-MLDSA44-Ed25519-SHA512`) and
  [draft-ietf-sshm-composite-sigs][], Section 4.1.1.1, subject to finalization
  of those specifications.

The `receipt` is the corresponding signature as defined in
[Receipt Type](#receipt-type).

When submitting an entry, the caller provides the public key, signature,
`message`, and any context name-value inputs to the log. The log MUST verify the
signature against the public key over the payload in
[Signature Format](#signature-format) before adding the entry, and constructs
the leaf using the digests of the public key and signature. Once verified, the
log can discard the public key, while retaining the signature as the receipt
(subject to its retention policy) and making it available to monitors.

### Credential: OpenID Connect Identity Token

The `leaf owner` is the issuer of the token, as a UTF-8 string. The value SHOULD
come from the `iss` JWT claim or MAY come from a specified claim populated by a
federated issuer.

OpenID Connect identity token credentials use `ReceiptType` `0x00` (NULL
receipt), so the final 32 bytes of the leaf entry are `SHA-256("")` as defined
in [Receipt Type](#receipt-type). A future revision may define a receipt type
for a zero-knowledge proof over the token signature, to also get the property of
non-repudiation for this credential.

When submitting an entry, the caller provides the identity token and `message`
to the log. The log MUST verify the token signature and validity claims (such as
expiration and audience) against a configured issuer before adding the entry.
The log then extracts the issuer and identity claims from the verified token to
populate `leaf owner` and the context name-value pairs, and discards the token.

## Verification

Leaf entries are hashed into the Merkle tree as `SHA-256(0x00 || leaf_entry)` per
[RFC 6962, Section 2.1][]. To verify an entry, a verifier reconstructs the
expected leaf from out-of-band inputs (`ReceiptType`, `leaf owner`, `message`,
context pairs, and `receipt`) and checks its inclusion proof against a verified
checkpoint, for example using [c2sp.org/tlog-proof][]. How these inputs and
proofs are distributed is defined by each ecosystem.

The verifier MUST check that the `leaf owner` and context pairs match the
signer identity it expects, such as a trusted public key or an expected OIDC
issuer and claims. For public key credentials, the verifier MUST also verify
the signature over the payload in [Signature Format](#signature-format) using
the `leaf owner` public key.

[RFC 6962, Section 2.1]: https://www.rfc-editor.org/rfc/rfc6962.html#section-2.1
[c2sp.org/tlog-proof]: https://c2sp.org/tlog-proof

## Monitoring

Monitors cannot recover plaintext identities or claims from hashed leaf fields.
Instead, a monitor knows the `leaf owner` values and context names relevant to
it ahead of time, precomputes their digests, and matches entries against
`Hash(leaf owner)`.

To look up a context value by name, a monitor computes `Hash(Hash(name))` and
searches the sorted 64-byte name-value pairs between `Hash(message)` and
`Hash(receipt)`. If the name digest is present and expected values come from a
known set, the monitor can compare the following 32-byte digest directly against
precomputed value digests. Otherwise, inspecting the value requires retrieving
its preimage out-of-band (for example, from application-specific
content-addressed storage).

## Appendix A: Examples of Name-Value Pairs

Context names and values are RECOMMENDED to be human-readable UTF-8 strings,
making them easy to specify in configuration files. Examples of name-value pairs
used in the Sigsum and Sigstore ecosystems are listed below.

### Sigsum

* `context`: Signing context scoping the signature to a specific purpose,
  project, or domain.

### Sigstore

The following context names correspond to the Subject Alternative Name and
extension claims mapped from OIDC tokens by Fulcio (see
[Sigstore OID information][Sigstore OIDs]):

* `identity`: Signer identity mapped from the OIDC token (such as an email
  address, URI, or username corresponding to Fulcio's Subject Alternative Name).
* `issuer`: OIDC token issuer URL (matching the `iss` claim, or the upstream
  issuer URL for a federated issuer).
* `build-signer-uri`: Reference to the specific build instructions responsible
  for signing.
* `build-signer-digest`: Immutable reference to the specific version of the
  build instructions responsible for signing.
* `runner-environment`: Whether the build ran on platform-hosted cloud
  infrastructure or customer/self-hosted infrastructure.
* `source-repository-uri`: Source repository URL that the build was based on.
* `source-repository-digest`: Immutable reference to the specific version of the
  source code that the build was based on.
* `source-repository-ref`: Source repository ref that the build run was based
  on.
* `source-repository-identifier`: Immutable identifier for the source repository
  that the workflow was based on.
* `source-repository-owner-uri`: URL of the owner of the source repository that
  the build was based on.
* `source-repository-owner-identifier`: Immutable identifier for the owner of
  the source repository that the workflow was based on.
* `build-config-uri`: URL to the top-level or initiating build instructions.
* `build-config-digest`: Immutable reference to the specific version of the
  top-level or initiating build instructions.
* `build-trigger`: Event or action that initiated the build.
* `run-invocation-uri`: URL uniquely identifying the build execution.
* `source-repository-visibility-at-signing`: Source repository visibility at the
  time of signing.
* `deployment-environment`: Deployment target for a workflow or job.
* `subject`: Raw OIDC token subject (`sub` claim).

[Sigstore OIDs]: https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md#directory

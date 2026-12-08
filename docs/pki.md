# Signing with a PKI

A key can sign with a certificate that an organization's own PKI issued
to it. The signature then names who signed, the way the certificate
does, and a verifier that trusts the PKI can check it without holding
the key.

This is neither sigstore nor SPIFFE. Nothing here talks to Fulcio or to
Rekor, and the certificate is whatever the organization's authority
issues: a code signing certificate from an internal CA, for example.

## Signing

The key backend signs. The certificate goes in the bundle with the
intermediates that lead to the root:

```sh
--signing-key release.key \
--signing-cert release.pem \
--signing-cert-chain issuing-ca.pem
```

or, from code:

```go
art, err := s.SignStatement(statement,
    options.WithKey(k),
    options.WithCertificateChain(leaf, issuingCA),
    options.WithTimestamp(true),
)
```

The result is a sigstore bundle whose verification material carries the
chain. The certificate must be the one of the signing key. The root is
left out of the bundle: a verifier trusts roots on its own terms, never
because a signature brought one.

### Timestamps

A certificate expires, and a signature made with it would stop
verifying that day. A timestamp fixes that: a timestamp authority signs
a statement that the signature existed at a given time, and the verifier
validates the certificate at that time and not at the current one.

| Signing with | Timestamp |
| --- | --- |
| the `SignerSet` flags | on by default (`--signing-timestamp`) |
| a signer configured with `Backend = BackendKey` | follows `Options.Timestamp` |
| a key given for one call with `options.WithKey` | only with `options.WithTimestamp(true)` |

Asking for a timestamp reaches the timestamp authority over the
network. If it cannot be obtained nothing is signed: a signature that
was to be timestamped is not handed out without its timestamp. A key
that signs without a certificate gets no timestamp, as it has no expiry
to outlive.

The authority asked is the one of the first entry of the roots file
that names any, the same that timestamps SPIFFE signatures. With the
embedded roots that is the public sigstore authority. An organization
that runs its own adds it to the roots file as an entry of its own,
ahead of the others: see [A timestamp authority of your own](#a-timestamp-authority-of-your-own).

A program that signs and verifies this way, with a PKI it builds in
memory, is in [`_examples/pki`](../_examples/pki).

## Verifying

The verifier is told which certificates to trust:

```sh
--pki-trusted-certs roots.pem
```

```go
v := signer.NewVerifier(func(o *options.Verifier) {
    o.TrustedCertificatesPath = "roots.pem"
})
res, err := v.VerifyStatement(art)
```

A bundle goes to the PKI verifier when its certificate is neither a
sigstore certificate (it has no Fulcio extension) nor a SPIFFE SVID (it
has no `spiffe://` URI). The verifier then:

1. validates the timestamps of the bundle, if it has any, and takes the
   time of the earliest;
2. builds a chain from the certificate up to one of the trusted
   certificates, through the intermediates of the bundle, with every
   certificate valid at that time;
3. checks the signature against the key of the certificate.

The bundle wraps a DSSE envelope, which is what this library signs, or
the signature of a message: the signature of an artifact that another
tool made with the key and its certificate. A message signature is
checked against the digest of the message that the bundle carries. The
message is not in the bundle, so what verifies is that the holder of the
key signed that digest: the caller compares it with the digest of the
artifact it has. The digest has to be made with the hash the key signs
with (SHA-256 for a P-256 or an RSA key). An Ed25519 key signs the
message itself, so its message signatures cannot be checked from the
bundle and are reported as unverifiable.

`VerifyStatement` reports the signer as X.509 identities.
`VerifyBundle` and `VerifyParsedBundle` return the result of the
sigstore API, which cannot describe such a signer, and return an error
that wraps `api.ErrUnverifiable` for these bundles.

### What is trusted

The trusted file holds certificates and nothing else. They may be
roots, or intermediates to trust as they are, without their root:
trusting one issuing authority and not everything under its root.

The signer is named under the key of every trusted certificate its
chain passes through:

```text
x509::sha256:<root key>::email:release@example.com
x509::sha256:<issuing CA key>::email:release@example.com
```

so a policy can pin the root, and accept what any authority under it
issued, or pin the issuing authority alone. A certificate that came
with the signature never names anyone. [Principals](principals.md#x509-principals)
describes the principal and [identity matching](identity-matching.md#x509-identities)
how a policy matches it.

### Time

| The bundle has | The certificate is validated |
| --- | --- |
| a timestamp that verifies | at the time of the timestamp |
| no timestamp | at the current time |
| no timestamp, and `--pki-require-timestamp` | not at all: the verification fails |
| timestamps that do not verify | not at all: the verification fails |
| timestamps, and the verifier cannot load the trust to validate them | not at all: the bundle is `UNVERIFIABLE` |

The last row is deliberate. A timestamp that cannot be validated is not
ignored: the bundle claims a signing time, and the certificate is not
assumed to be valid now in its place.

Timestamps are validated with the timestamp authorities of every entry
of the roots file, resolved the first time a bundle carries one. With
the embedded roots those are sigstore's and GitHub's.

## Requiring code signing

A PKI issues certificates for more than signing. By default the
verifier does not ask what a certificate was issued for: many internal
authorities issue signing certificates that say nothing about it.

A program can require it:

```go
v := signer.NewVerifier(func(o *options.Verifier) {
    o.TrustedCertificatesPath = "roots.pem"
    o.RequireCodeSigning = true
})
```

The certificate then has to name code signing among its extended key
usages, and every authority above it that names usages has to name it
too. A certificate that names no usage is refused, and so is one that
names only "any": the requirement is that the certificate says it is for
code signing. There is no command-line flag for this; it is an option
of the library (`options.WithPKIRequireCodeSigning`).

## A timestamp authority of your own

The roots file (`--sigstore-roots`) says which timestamp authorities are
asked and trusted. An authority of the organization is an entry of kind
`tsa`, with the URL to ask and the certificates to trust:

```json
{
  "roots": [
    {
      "id": "example-tsa",
      "kind": "tsa",
      "signing-config": {
        "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
        "tsaUrls": [
          {
            "url": "https://tsa.example.com/api/v1/timestamp",
            "majorApiVersion": 1,
            "validFor": { "start": "2025-01-01T00:00:00Z" },
            "operator": "example.com"
          }
        ],
        "tsaConfig": { "selector": "ANY" }
      },
      "trusted-root": {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "timestampAuthorities": [
          {
            "subject": { "organization": "Example Corp", "commonName": "Example TSA" },
            "uri": "https://tsa.example.com/api/v1/timestamp",
            "certChain": {
              "certificates": [
                { "rawBytes": "<base64 DER of the certificate that signs the timestamps>" },
                { "rawBytes": "<base64 DER of its root>" }
              ]
            },
            "validFor": { "start": "2025-01-01T00:00:00Z" }
          }
        ]
      }
    }
  ]
}
```

The chain goes from the certificate that signs the timestamps to its
root, which comes last. Give the whole chain: with the root alone, a
timestamp only verifies if the authority put its signing certificate in
it, which not every authority does.

A file with this entry alone asks and trusts that authority and no
other, and has no sigstore instance at all: the installation deals with
the PKI and its timestamp authority, and nothing of sigstore's. Keeping
the sigstore entries after it trusts their authorities too, and still
asks the organization's, which comes first.
[The roots file](roots-file.md) has the rules.

## What is not checked

- **Revocation.** Neither CRLs nor OCSP are consulted. A certificate
  that was revoked verifies until it expires, and with a timestamp from
  before it expired, afterwards too.
- **Key usage, unless asked.** Any extended key usage is accepted by
  default, so a certificate issued for TLS verifies the same as one
  issued for code signing. See [Requiring code signing](#requiring-code-signing).

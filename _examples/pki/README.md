# PKI Signing Example

This directory contains a program that signs an in-toto attestation with a
key and a certificate issued by an organization's own PKI, wraps it into a
sigstore bundle, and then verifies it trusting the root of that PKI.

It builds a throwaway PKI in memory (a root, an issuing CA and a code
signing certificate), so it needs nothing set up and no network:

```sh
go run ./_examples/pki
```

```
Signed: the bundle carries the certificate and its issuing CA
Verified. The signer is:
  x509::sha256:69c4ec86…a939b9::email:release@example.com
The signer is the one the policy expects: x509::sha256:69c4ec86…a939b9::email:release@example.com
A verifier that trusts another PKI refuses it: FAILED
```

The fingerprint is that of the root's key, and changes on every run as
the PKI is new each time.

The example signs without a timestamp, so that it runs offline. A real
signer adds `options.WithTimestamp(true)` for its signatures to outlive
the certificate. See the [PKI guide](../../docs/pki.md).

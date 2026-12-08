// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Sign an in-toto attestation with a key and a certificate issued by an
// organization's own PKI, then verify it trusting the root of that PKI
// and check who signed.
//
// The example builds a throwaway PKI in memory (a root, an issuing CA
// and a code signing certificate), so it runs with nothing set up and
// without network access:
//
//	go run ./_examples/pki
//
// A real program reads the key, the certificates and the trusted roots
// from files instead; see docs/pki.md.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/policylabs/signer"
	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
)

// Sample in-toto statement to sign.
const attData = `{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "example",
      "digest": { "sha256": "0000000000000000000000000000000000000000000000000000000000000000" }
    }
  ],
  "predicateType": "https://example.com/my-predicate/v1",
  "predicate": {
    "something": "cool"
  }
}
`

// The name the PKI gives the signer in its certificate.
const signerEmail = "release@example.com"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	// The signing key. In real life it already exists, and the PKI
	// issued a certificate to it.
	signingKey, err := key.NewGenerator().GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generating key: %w", err)
	}
	public, err := signingKey.PublicKey()
	if err != nil {
		return fmt.Errorf("reading public key: %w", err)
	}

	// The organization's PKI: a root, an issuing CA under it and the
	// certificate of the signing key.
	org, err := newPKI("Example Corp", public.Key)
	if err != nil {
		return fmt.Errorf("building the PKI: %w", err)
	}

	// Sign. The certificate goes in the bundle with the intermediates
	// that lead to the root; the root itself is never sent. Add
	// options.WithTimestamp(true) for the signature to outlive the
	// certificate: it asks a timestamp authority over the network.
	art, err := signer.NewSigner().SignStatement(
		[]byte(attData),
		options.WithKey(signingKey),
		options.WithCertificateChain(org.leaf, org.issuing),
	)
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	fmt.Println("Signed: the bundle carries the certificate and its issuing CA")

	// Verify, trusting the root of the PKI. The verifier holds no key
	// of the signer: the certificate in the bundle brings it, and the
	// chain to the trusted root is what makes it believable.
	verifier := signer.NewVerifier(func(o *options.Verifier) {
		o.TrustedCertificatesPEM = toPEM(org.root)
		// Refuse certificates that were not issued for code signing.
		o.RequireCodeSigning = true
	})
	result, err := verifier.VerifyStatement(art)
	if err != nil {
		return fmt.Errorf("verifying: %w", err)
	}
	sig := result.GetSignature()
	if !sig.GetVerified() {
		return fmt.Errorf("signature did not verify: %s", sig.GetError())
	}

	fmt.Println("Verified. The signer is:")
	for _, id := range sig.GetIdentities() {
		fmt.Println("  " + id.Principal())
	}

	// A policy names who it expects: the key of the trusted certificate
	// and a name from the signer's certificate. Naming the root's key
	// is what keeps another authority from standing in for it.
	rootKey, err := key.NewParser().ParsePublicKey(publicKeyPEM(org.root))
	if err != nil {
		return fmt.Errorf("parsing the root's key: %w", err)
	}
	expected, err := api.NewIdentityFromPrincipal(
		"x509::" + rootKey.Fingerprint() + "::email:" + signerEmail,
	)
	if err != nil {
		return fmt.Errorf("building the expected identity: %w", err)
	}
	if !sig.MatchesIdentity(expected) {
		return fmt.Errorf("the signer is not %s", signerEmail)
	}
	fmt.Println("The signer is the one the policy expects: " + expected.Principal())

	// A verifier that trusts another PKI does not accept the signature,
	// however good the chain in the bundle looks.
	other, err := newPKI("Someone Else", public.Key)
	if err != nil {
		return fmt.Errorf("building the other PKI: %w", err)
	}
	stranger := signer.NewVerifier(func(o *options.Verifier) {
		o.TrustedCertificatesPEM = toPEM(other.root)
	})
	result, err = stranger.VerifyStatement(art)
	if err != nil {
		return fmt.Errorf("verifying with the other PKI: %w", err)
	}
	if result.GetSignature().GetVerified() {
		return fmt.Errorf("a verifier trusting another PKI accepted the signature")
	}
	fmt.Println("A verifier that trusts another PKI refuses it: " + result.GetSignature().GetStatus().String())
	return nil
}

// pki is a root, an issuing CA under it and a certificate for a signer.
type pki struct {
	root, issuing, leaf *x509.Certificate
}

// newPKI builds a PKI that issues a code signing certificate to the key.
func newPKI(org string, signerKey crypto.PublicKey) (*pki, error) {
	root, rootKey, err := newAuthority(org+" Root CA", nil, nil)
	if err != nil {
		return nil, err
	}
	issuing, issuingKey, err := newAuthority(org+" Issuing CA", root, rootKey)
	if err != nil {
		return nil, err
	}
	leaf, err := issue(&x509.Certificate{
		Subject:        pkix.Name{CommonName: "Release signing", Organization: []string{org}},
		EmailAddresses: []string{signerEmail},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, signerKey, issuing, issuingKey)
	if err != nil {
		return nil, err
	}
	return &pki{root: root, issuing: issuing, leaf: leaf}, nil
}

// newAuthority creates a certificate authority under the parent, or a
// self-signed root when there is none.
func newAuthority(name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, parentKey = tmpl, priv
	}
	cert, err := issue(tmpl, &priv.PublicKey, parent, parentKey)
	if err != nil {
		return nil, nil, err
	}
	return cert, priv, nil
}

// issue signs the certificate for the key with the parent's key.
func issue(tmpl *x509.Certificate, pub crypto.PublicKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Minute)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func toPEM(certs ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, c := range certs {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return out.Bytes()
}

// publicKeyPEM returns the public key of the certificate in PEM.
func publicKeyPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: cert.RawSubjectPublicKeyInfo})
}

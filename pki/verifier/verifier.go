// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package verifier verifies bundles signed with a key that a certificate
// from an organization's own PKI certifies: neither a sigstore
// certificate nor a SPIFFE SVID. It validates the chain the bundle
// carries against the certificates it is configured to trust, checks
// the signature against the key of the leaf, and reports the signer as
// X.509 identities.
package verifier

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"

	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/dsse"
	"github.com/policylabs/signer/internal/certchain"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
)

// Options configures a Verifier.
type Options struct {
	// TrustedCertificates are the certificates a chain may be validated
	// to: the roots of the PKI, or intermediates trusted as they are.
	// They are the trust the verifier places and never come from a
	// bundle. At least one is required.
	TrustedCertificates []*x509.Certificate

	// TSAMaterialLoader, when set, returns the trusted material the
	// RFC 3161 timestamps of a bundle are validated with. It is called
	// once, the first time a bundle carries timestamps.
	//
	// A bundle that carries timestamps cannot be verified without it:
	// the time it claims to have been signed at cannot be told, and the
	// certificate is not assumed to be valid now in its place.
	TSAMaterialLoader func() (root.TrustedMaterial, error)

	// RequireTimestamp refuses a signature that carries no trusted
	// timestamp. Without it such a signature verifies for as long as
	// the certificate is valid, with nothing to say when in that time
	// it was made.
	RequireTimestamp bool
}

// Result is what a verified bundle tells about its signer.
type Result struct {
	// Identities are the X.509 identities of the signer: one for each
	// name of its certificate, under each trusted certificate its chain
	// passes through.
	Identities []*api.Identity

	// Certificate is the certificate of the signer.
	Certificate *x509.Certificate

	// Time is the time the chain was validated at: that of the earliest
	// trusted timestamp of the bundle. It is the zero time when the
	// bundle has none and the chain was validated at the current time.
	Time time.Time

	// Timestamps are the timestamps of the bundle that verified against
	// the trusted material.
	Timestamps []*root.Timestamp
}

// Verifier verifies bundles signed under an organization's PKI.
type Verifier struct {
	opts Options

	// The trusted material is loaded once, the first time it is needed,
	// and a failure to load it is kept: it is reported every time.
	tsaOnce sync.Once
	tsa     root.TrustedMaterial
	tsaErr  error
}

// New returns a Verifier that trusts the certificates in the options.
func New(opts Options) (*Verifier, error) {
	if len(opts.TrustedCertificates) == 0 {
		return nil, errors.New("pki verifier requires at least one trusted certificate")
	}
	for i, c := range opts.TrustedCertificates {
		if c == nil {
			return nil, fmt.Errorf("pki verifier: trusted certificate %d is nil", i)
		}
	}
	return &Verifier{opts: opts}, nil
}

// NewFromOptions returns a Verifier that trusts the certificates the
// options name, inline and in the file, with the loader for the trusted
// material of timestamps. Anything in the PEM that is not a certificate
// is an error, and so is naming none.
func NewFromOptions(opts *options.PKIVerification, loader func() (root.TrustedMaterial, error)) (*Verifier, error) {
	if opts == nil {
		return nil, errors.New("pki verifier: no options")
	}
	trusted, err := parseCertificates(opts.TrustedCertificatesPEM)
	if err != nil {
		return nil, fmt.Errorf("pki verifier: reading trusted certificates: %w", err)
	}
	if opts.TrustedCertificatesPath != "" {
		data, err := os.ReadFile(opts.TrustedCertificatesPath)
		if err != nil {
			return nil, fmt.Errorf("pki verifier: reading trusted certificates: %w", err)
		}
		fromFile, err := parseCertificates(data)
		if err != nil {
			return nil, fmt.Errorf("pki verifier: reading trusted certificates from %q: %w", opts.TrustedCertificatesPath, err)
		}
		if len(fromFile) == 0 {
			return nil, fmt.Errorf("pki verifier: %q holds no certificate", opts.TrustedCertificatesPath)
		}
		trusted = append(trusted, fromFile...)
	}
	return New(Options{
		TrustedCertificates: trusted,
		TSAMaterialLoader:   loader,
		RequireTimestamp:    opts.RequireTimestamp,
	})
}

// parseCertificates reads the certificates of a PEM document. A block
// that is not a certificate is refused: a file of trusted certificates
// that holds something else is not what its owner thinks it is.
func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(data)) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("data is not PEM")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected %q block: only certificates are expected", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// fulcioExtensions is the arc of the certificate extensions Fulcio
// writes. A certificate that has one is a sigstore certificate.
var fulcioExtensions = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1}

// Handles reports whether the bundle is one for this verifier: it
// carries a certificate that is neither a sigstore certificate (it has
// no Fulcio extension) nor a SPIFFE SVID (it has no spiffe:// URI).
// Those have verifiers of their own, which also check what makes them
// what they are.
func Handles(bndl *sbundle.Bundle) bool {
	if bndl == nil || bndl.Bundle == nil {
		return false
	}
	chain, err := certchain.FromBundle(bndl)
	if err != nil {
		return false
	}
	leaf := chain[0]
	for _, uri := range leaf.URIs {
		if strings.EqualFold(uri.Scheme, "spiffe") {
			return false
		}
	}
	for _, ext := range leaf.Extensions {
		if len(ext.Id) > len(fulcioExtensions) && ext.Id[:len(fulcioExtensions)].Equal(fulcioExtensions) {
			return false
		}
	}
	return true
}

// tsaMaterial returns the trusted material for timestamps, loading it
// the first time. It returns nil material when no loader is set.
func (v *Verifier) tsaMaterial() (root.TrustedMaterial, error) {
	if v.opts.TSAMaterialLoader == nil {
		return nil, nil //nolint:nilnil // no material configured is what a loader reports this way
	}
	v.tsaOnce.Do(func() {
		v.tsa, v.tsaErr = v.opts.TSAMaterialLoader()
	})
	return v.tsa, v.tsaErr
}

// Verify validates the certificate chain of the bundle against the
// trusted certificates, checks that its DSSE envelope was signed with
// the key of the leaf, and returns the identities of the signer.
//
// The chain is validated at the time of the earliest trusted timestamp
// of the bundle, so a signature made while its certificate was valid
// still verifies after the certificate expires. A bundle with no
// timestamp is validated at the current time, unless the verifier
// requires one.
//
// A negative conclusion (the bundle has no usable certificate, the chain
// does not validate, the timestamps do not verify or a required one is
// missing, the certificate names nobody, no signature verifies against
// the leaf key) is returned wrapped in api.ErrVerificationFailed. A
// bundle that carries timestamps when no trusted material for them is
// configured is api.ErrUnverifiable. An error that wraps neither means
// verification could not run.
func (v *Verifier) Verify(bndl *sbundle.Bundle) (*Result, error) {
	if bndl == nil || bndl.Bundle == nil {
		return nil, errors.New("no bundle to verify")
	}
	chain, err := certchain.FromBundle(bndl)
	if err != nil {
		return nil, api.VerificationFailedError("extracting x509 chain from bundle", err)
	}
	leaf := chain[0]

	at, timestamps, err := v.validationTime(bndl)
	if err != nil {
		return nil, err
	}

	x509IDs, err := certchain.X509Identities(
		v.opts.TrustedCertificates, leaf,
		certchain.WithIntermediates(chain[1:]...), certchain.WithTime(at),
	)
	if err != nil {
		return nil, api.VerificationFailedError("chain verification failed", err)
	}

	if err := verifySignature(bndl, leaf); err != nil {
		return nil, err
	}

	ids := make([]*api.Identity, 0, len(x509IDs))
	for _, id := range x509IDs {
		ids = append(ids, &api.Identity{X509: id})
	}
	return &Result{
		Identities:  ids,
		Certificate: leaf,
		Time:        at,
		Timestamps:  timestamps,
	}, nil
}

// validationTime returns the time to validate the chain at and the
// timestamps that say so. The zero time is the current time.
func (v *Verifier) validationTime(bndl *sbundle.Bundle) (time.Time, []*root.Timestamp, error) {
	at, timestamps, err := certchain.ValidationTime(bndl, v.tsaMaterial)
	if err != nil {
		return time.Time{}, nil, err
	}
	if len(timestamps) > 0 {
		return at, timestamps, nil
	}

	// No timestamp verified, and none failed to: the bundle has none, or
	// there is nothing to validate them with.
	carried, err := bndl.Timestamps()
	if err != nil {
		return time.Time{}, nil, api.VerificationFailedError("reading bundle timestamps", err)
	}
	if len(carried) > 0 {
		return time.Time{}, nil, api.UnverifiableError(
			"bundle carries timestamps but no trusted material is configured to validate them", nil,
		)
	}
	if v.opts.RequireTimestamp {
		return time.Time{}, nil, api.VerificationFailedError("bundle carries no timestamp and one is required", nil)
	}
	return time.Time{}, nil, nil
}

// verifySignature checks that a signature of the DSSE envelope of the
// bundle verifies against the key of the leaf, the way the key was to
// sign: with the hash that goes with its kind and size.
func verifySignature(bndl *sbundle.Bundle, leaf *x509.Certificate) error {
	env := bndl.GetDsseEnvelope()
	if env == nil {
		return api.VerificationFailedError("bundle has no DSSE envelope", nil)
	}
	if len(env.GetSignatures()) == 0 {
		return api.VerificationFailedError("DSSE envelope has no signatures", nil)
	}

	der, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return api.VerificationFailedError("certificate carries a public key that cannot be used", err)
	}
	pub, err := key.NewParser().ParsePublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		return api.VerificationFailedError("certificate carries a public key that cannot be used", err)
	}

	res, err := (&dsse.DefaultVerifier{}).RunVerification(
		&options.Verifier{}, key.NewVerifier(), env, []key.PublicKeyProvider{pub},
	)
	if err != nil {
		return api.VerificationFailedError("verifying dsse signature", err)
	}
	if !res.Verified {
		return api.VerificationFailedError("no signature verified against the key of the certificate", nil)
	}
	return nil
}

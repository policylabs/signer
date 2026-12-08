// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package certchain validates the X.509 certificate chain a bundle
// carries: reading it out of the verification material, choosing the
// time to validate it at from the bundle's RFC 3161 timestamps, and
// building it up to a set of trust roots. It knows nothing about what
// the leaf certifies; the callers that give a certificate its meaning
// (an X.509-SVID, a certificate from an organization's PKI) match the
// identity themselves.
package certchain

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
)

// TSAMaterialLoader returns the trusted material used to validate the
// RFC 3161 timestamps of a bundle. A loader that returns nil material
// and no error says no material is configured.
type TSAMaterialLoader func() (root.TrustedMaterial, error)

// FromBundle reads the X.509 chain out of the bundle's verification
// material, leaf first. It accepts either an X509CertificateChain (leaf
// and intermediates) or a single Certificate (leaf only).
func FromBundle(bndl *sbundle.Bundle) ([]*x509.Certificate, error) {
	vm := bndl.GetVerificationMaterial()
	if vm == nil {
		return nil, errors.New("bundle has no verification material")
	}
	if chain := vm.GetX509CertificateChain(); chain != nil && len(chain.GetCertificates()) > 0 {
		out := make([]*x509.Certificate, 0, len(chain.GetCertificates()))
		for i, c := range chain.GetCertificates() {
			cert, err := x509.ParseCertificate(c.GetRawBytes())
			if err != nil {
				return nil, fmt.Errorf("parsing certificate %d: %w", i, err)
			}
			out = append(out, cert)
		}
		return out, nil
	}
	if leaf := vm.GetCertificate(); leaf != nil {
		cert, err := x509.ParseCertificate(leaf.GetRawBytes())
		if err != nil {
			return nil, fmt.Errorf("parsing leaf certificate: %w", err)
		}
		return []*x509.Certificate{cert}, nil
	}
	return nil, errors.New("bundle verification material has no certificate")
}

// ValidationTime returns the time to validate the bundle's chain at,
// along with the RFC 3161 timestamps that verified against the trusted
// material: the time of the earliest of them. The loader is only called
// when the bundle carries timestamps, so a network-bound loader costs
// nothing on a bundle that has none.
//
// A bundle without timestamps yields the zero time, which Verify reads
// as the current time; so does a bundle with timestamps when the loader
// is nil or reports no material. A loader that fails is an error that
// does not wrap api.ErrVerificationFailed: verification could not run.
// Timestamps that cannot be read, or none of which verifies against the
// material, fail closed with an error wrapping api.ErrVerificationFailed.
func ValidationTime(bndl *sbundle.Bundle, loader TSAMaterialLoader) (time.Time, []*root.Timestamp, error) {
	signedTimestamps, err := bndl.Timestamps()
	if err != nil {
		return time.Time{}, nil, api.VerificationFailedError("reading bundle timestamps", err)
	}
	if len(signedTimestamps) == 0 || loader == nil {
		return time.Time{}, nil, nil
	}
	tm, err := loader()
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("loading TSA trust material: %w", err)
	}
	if tm == nil {
		return time.Time{}, nil, nil
	}
	verified, _, err := verify.VerifySignedTimestamp(bndl, tm)
	if err != nil {
		return time.Time{}, nil, api.VerificationFailedError("validating bundle timestamps", err)
	}
	if len(verified) == 0 {
		return time.Time{}, nil, api.VerificationFailedError("bundle has timestamps but none verified against the TSA trust material", nil)
	}
	earliest := verified[0].Time
	for _, ts := range verified[1:] {
		if ts.Time.Before(earliest) {
			earliest = ts.Time
		}
	}
	return earliest, verified, nil
}

// Option adjusts how a chain is validated.
type Option func(*verifyOptions)

type verifyOptions struct {
	intermediates []*x509.Certificate
	at            time.Time
	usage         *x509.ExtKeyUsage
}

// WithIntermediates adds certificates the chain may be built through,
// between the leaf and a root. They are not trusted: a chain still has
// to end at one of the roots.
func WithIntermediates(certs ...*x509.Certificate) Option {
	return func(o *verifyOptions) {
		o.intermediates = append(o.intermediates, certs...)
	}
}

// WithTime sets the time every certificate of the chain has to be valid
// at. Without it, or with the zero time, that is the current time.
func WithTime(at time.Time) Option {
	return func(o *verifyOptions) {
		o.at = at
	}
}

// WithExtKeyUsage requires the leaf to be a certificate for the usage.
// The leaf has to name the usage itself among its extended key usages: a
// certificate that names none, which is one for any usage, does not
// pass, and neither does one that names only "any". The certificates
// above it have to allow the usage too, the way crypto/x509 checks it:
// an intermediate that names usages has to name this one.
func WithExtKeyUsage(usage x509.ExtKeyUsage) Option {
	return func(o *verifyOptions) {
		o.usage = &usage
	}
}

// Verify builds a chain up to one of the roots from the leaf, through
// the intermediates given, with every certificate in it valid at the
// time asked for. Any extended key usage is accepted unless one is
// required with WithExtKeyUsage: what a leaf may be used for is the
// caller's to judge.
func Verify(roots *x509.CertPool, leaf *x509.Certificate, opts ...Option) error {
	_, err := verifiedChains(roots, leaf, opts)
	return err
}

// X509Identities validates the leaf against the trusted certificates and
// returns the X.509 identities of the signer it certifies: one for each
// name of the leaf, under the fingerprint of the key of each trusted
// certificate its chain passes through.
//
// The trusted certificates are the ones the verifier is configured with.
// They need not be self-signed: an intermediate among them is trusted as
// it is, without its root. When the chain of the leaf passes through
// more than one of them (a root and an intermediate it issued, or the
// two roots behind a cross-signed intermediate), the signer is named
// under each, so that what it is called does not depend on which of them
// the chain reaches first. A policy that pins the root accepts what any
// authority under it issued; one that pins the intermediate, only what
// that one issued.
//
// The identities only come out of a chain this call validated, and they
// never name a certificate that is not among the trusted ones, such as
// the intermediates or the root a signature brings with it.
//
// A leaf that does not validate is an error, and so is one that carries
// no name or a trusted certificate whose key has no fingerprint.
func X509Identities(trusted []*x509.Certificate, leaf *x509.Certificate, opts ...Option) ([]*api.IdentityX509, error) {
	roots := x509.NewCertPool()
	for _, c := range trusted {
		roots.AddCert(c)
	}
	// A chain stops at the first trusted certificate it reaches. Offering
	// the trusted certificates as intermediates too lets it go on through
	// them to the others above.
	verified, err := verifiedChains(roots, leaf, append(slices.Clone(opts), WithIntermediates(trusted...)))
	if err != nil {
		return nil, err
	}
	names := api.X509Names(leaf)
	if len(names) == 0 {
		return nil, errors.New("certificate carries no name: no subject alternative name and no common name")
	}

	var fingerprints []string
	for _, c := range verified {
		anchor := c[len(c)-1]
		fingerprint := (&key.Public{Key: anchor.PublicKey}).Fingerprint()
		if fingerprint == "" {
			return nil, fmt.Errorf("trusted certificate has a public key that cannot be fingerprinted (%T)", anchor.PublicKey)
		}
		if !slices.Contains(fingerprints, fingerprint) {
			fingerprints = append(fingerprints, fingerprint)
		}
	}

	ids := make([]*api.IdentityX509, 0, len(fingerprints)*len(names))
	for _, fingerprint := range fingerprints {
		for _, name := range names {
			ids = append(ids, &api.IdentityX509{Root: fingerprint, Name: name})
		}
	}
	return ids, nil
}

// verifiedChains returns every way the leaf chains up to one of the
// roots: each from the leaf to the root.
func verifiedChains(roots *x509.CertPool, leaf *x509.Certificate, opts []Option) ([][]*x509.Certificate, error) {
	if leaf == nil {
		return nil, errors.New("no certificate to validate")
	}
	var o verifyOptions
	for _, opt := range opts {
		opt(&o)
	}
	intermediates := x509.NewCertPool()
	for _, c := range o.intermediates {
		intermediates.AddCert(c)
	}
	usages := []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if o.usage != nil {
		// crypto/x509 takes a leaf that names no usage for one that has
		// them all. A usage that is required has to be there.
		if !slices.Contains(leaf.ExtKeyUsage, *o.usage) {
			return nil, errors.New("certificate does not name the extended key usage required of it")
		}
		usages = []x509.ExtKeyUsage{*o.usage}
	}
	return leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     usages,
		CurrentTime:   o.at,
	})
}

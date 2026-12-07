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
	"time"

	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	api "github.com/policylabs/signer/api/v1"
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

// Verify builds the chain, leaf first, up to one of the roots, with
// every certificate in it valid at the given time. The zero time means
// the current time. Any extended key usage is accepted: what a leaf may
// be used for is the caller's to judge.
func Verify(chain []*x509.Certificate, roots *x509.CertPool, at time.Time) error {
	if len(chain) == 0 {
		return errors.New("certificate chain is empty")
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   at,
	})
	return err
}

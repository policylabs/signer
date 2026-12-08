// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"errors"
	"fmt"
	"os"

	sdsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sirupsen/logrus"

	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/bundle"
	"github.com/policylabs/signer/dsse"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
	pkiverifier "github.com/policylabs/signer/pki/verifier"
	"github.com/policylabs/signer/sigstore"
	spiffeverifier "github.com/policylabs/signer/spiffe/verifier"
)

// NewVerifierFromSet builds a *Verifier from a VerifierSet. Equivalent
// to BuildVerifier + NewVerifier with the resolved options applied,
// in one call. Lives in this package (not options/) because options/
// cannot import signer/.
func NewVerifierFromSet(set *options.VerifierSet) (*Verifier, error) {
	if set == nil {
		return nil, errors.New("NewVerifierFromSet: set is nil")
	}
	opts, err := set.BuildVerifier()
	if err != nil {
		return nil, err
	}
	return NewVerifier(func(o *options.Verifier) { *o = *opts }), nil
}

// NewVerifier creates a new verifier with default options and verifiers
func NewVerifier(fnOpts ...options.VerifierOptFunc) *Verifier {
	opts := options.DefaultVerifier
	for _, f := range fnOpts {
		f(&opts)
	}

	rootsData := opts.SigstoreRootsData
	if opts.SigstoreRootsPath != "" {
		loaded, err := os.ReadFile(opts.SigstoreRootsPath)
		if err != nil {
			// Match the bundle.New contract for trust-material init:
			// log and fall through to the embedded default rather than
			// blow up the verifier at construction time.
			logrus.Errorf("reading sigstore roots from %q: %v", opts.SigstoreRootsPath, err)
		} else {
			rootsData = loaded
		}
	}

	bundleOpts := []bundle.BundleOptsFunc{bundle.WithSigstoreRootsData(rootsData)}
	// Wire the SPIFFE verifier whenever there's *some* source of trust
	// material available — explicit (TrustRootsPath / TrustRootsPEM) or
	// ambient via the SPIFFE Workload API ($SPIFFE_ENDPOINT_SOCKET).
	// The third source is what lets workloads attested by a local SPIRE
	// agent verify SVID-signed bundles without operator-side mounts —
	// the same socket that issues SVIDs serves the trust bundle.
	if opts.TrustRootsPEM != nil || opts.TrustRootsPath != "" || os.Getenv("SPIFFE_ENDPOINT_SOCKET") != "" {
		sv, err := spiffeverifier.NewVerifierFromOptions(&opts.SpiffeVerification)
		if err != nil {
			// Initialization errors are logged but not fatal, matching the
			// bundle.New contract for the sigstore-roots option.
			logrus.Errorf("building spiffe verifier: %v", err)
		} else {
			// Wire a lazy TSA-material loader so SVID-signed bundles
			// carrying an RFC 3161 timestamp can be validated past the
			// SVID's TTL. The loader is only invoked when a bundle
			// actually has timestamps — verifying SPIFFE bundles without
			// stamps stays purely local. The loader fetches the trusted
			// root via TUF (cached after first call), matching how the
			// sigstore verify path resolves it.
			sv.SetTSAMaterialLoader(tsaMaterialLoader(rootsData))
			bundleOpts = append(bundleOpts, bundle.WithSpiffeVerifier(sv))
		}
	}

	// Wire the PKI verifier when certificates of a PKI are trusted. It
	// validates timestamps with the same trusted material, loaded only
	// when a bundle carries one.
	var pv *pkiverifier.Verifier
	if len(opts.TrustedCertificatesPEM) > 0 || opts.TrustedCertificatesPath != "" {
		built, err := pkiverifier.NewFromOptions(&opts.PKIVerification, tsaMaterialLoader(rootsData))
		if err != nil {
			// Not fatal, as with the other trust material. Without the
			// verifier, bundles signed under the PKI do not verify.
			logrus.Errorf("building pki verifier: %v", err)
		} else {
			pv = built
		}
	}

	bv := bundle.New(bundleOpts...)
	return &Verifier{
		Options:        opts,
		bundleVerifier: bv,
		dsseVerifier:   &dsse.DefaultVerifier{},
		pkiVerifier:    pv,
	}
}

type Verifier struct {
	Options        options.Verifier
	bundleVerifier bundle.Verifier
	dsseVerifier   dsse.Verifier

	// pkiVerifier, when set, verifies the bundles signed with a
	// certificate that is neither sigstore's nor a SPIFFE SVID.
	pkiVerifier *pkiverifier.Verifier
}

// VerifyBundle verifies a signed bundle containing a dsse envelope
func (v *Verifier) VerifyBundle(bundlePath string, fnOpts ...options.VerificationOptFunc) (*verify.VerificationResult, error) {
	bndl, err := v.bundleVerifier.OpenBundle(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("opening bundle: %w", err)
	}

	return v.VerifyParsedBundle(bndl, fnOpts...)
}

// VerifyBundle verifies a signed bundle containing a dsse envelope
func (v *Verifier) VerifyInlineBundle(bundleContents []byte, fnOpts ...options.VerificationOptFunc) (*verify.VerificationResult, error) {
	bndl, err := bundle.ParseJSON(bundleContents)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling JSON: %w", err)
	}
	return v.VerifyParsedBundle(bndl, fnOpts...)
}

// VerifyParsedBundle verifies a sigstore bundle with the provided options.
//
// Its result describes a sigstore or SPIFFE signer. A bundle signed
// under a PKI the verifier trusts has X.509 identities, which the result
// cannot carry: such a bundle is an error here, wrapping
// api.ErrUnverifiable, and verifies with VerifyStatement.
func (v *Verifier) VerifyParsedBundle(bndl *sbundle.Bundle, fnOpts ...options.VerificationOptFunc) (*verify.VerificationResult, error) {
	opts := v.Options.Verification
	for _, fn := range fnOpts {
		if err := fn(&opts); err != nil {
			return nil, err
		}
	}

	if v.pkiVerifier != nil && pkiverifier.Handles(bndl) {
		return nil, api.UnverifiableError(
			"bundle is signed with a PKI certificate, whose signer this result cannot describe: verify it with VerifyStatement", nil,
		)
	}

	// This needs to change to a single verify call
	result, err := v.bundleVerifier.Verify(&opts, bndl)
	if err != nil {
		return nil, fmt.Errorf("verifying bundle: %w", err)
	}
	return result, nil
}

// VerifyDSSE parses a DSSE envelope from a file and returns it
func (v *Verifier) VerifyDSSE(path string, keys []key.PublicKeyProvider, fnOpts ...options.VerificationOptFunc) (*key.VerificationResult, error) {
	env, err := v.dsseVerifier.OpenEnvelope(path)
	if err != nil {
		return nil, fmt.Errorf("parsing DSSE envelope: %w", err)
	}

	return v.VerifyParsedDSSE(env, keys, fnOpts...)
}

// VerifyParsedDSSE verifies an already parsed DSSE envelope
func (v *Verifier) VerifyParsedDSSE(env *sdsse.Envelope, keys []key.PublicKeyProvider, fnOpts ...options.VerificationOptFunc) (*key.VerificationResult, error) {
	opts := v.Options.Verification
	for _, fn := range fnOpts {
		if err := fn(&opts); err != nil {
			return nil, err
		}
	}

	if len(keys) == 0 {
		keys = opts.PubKeys
	}

	// Build the key verifier to check the envelope signatures
	keyVerifier, err := v.dsseVerifier.BuildKeyVerifier(&v.Options)
	if err != nil {
		return nil, fmt.Errorf("building key verifier: %w", err)
	}

	// Verify and return the results
	return v.dsseVerifier.RunVerification(&v.Options, keyVerifier, env, keys)
}

// tsaMaterialLoader returns a closure the SPIFFE verifier can call
// lazily to obtain the TrustedMaterial used for RFC 3161 timestamp
// validation: the timestamp authorities of every entry of the roots
// file, sigstore instances and timestamp authorities alone. See
// sigstore.SigstoreRoots.TimestampTrust.
//
// Each trusted root is resolved the way the sigstore path resolves it
// (embedded when fresh, TUF otherwise, cached by the process), so
// behavior and caching are consistent. An entry that carries its
// trusted root needs no network at all.
//
// The closure is invoked at most once per Verifier and only when a
// bundle that actually carries timestamps is presented, so verifiers
// that never see TSA-stamped bundles never pay the TUF fetch cost.
func tsaMaterialLoader(rootsData []byte) func() (root.TrustedMaterial, error) {
	return func() (root.TrustedMaterial, error) {
		parsed, err := sigstore.ParseRoots(rootsData)
		if err != nil {
			return nil, fmt.Errorf("parsing sigstore roots: %w", err)
		}
		if len(parsed.Roots) == 0 {
			return nil, errors.New("no sigstore instances in roots configuration")
		}
		return parsed.TimestampTrust()
	}
}

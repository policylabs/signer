// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/signer/bundle"
	"github.com/policylabs/signer/dsse"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
	pkiverifier "github.com/policylabs/signer/pki/verifier"
	"github.com/policylabs/signer/sigstore"
)

// testTSA is a timestamp authority that stamps the signatures it is
// given and remembers them.
type testTSA struct {
	root.BaseTrustedMaterial
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	asked [][]byte
}

func newTestTSA(t *testing.T) *testTSA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Example TSA"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testTSA{cert: cert, key: k}
}

func (a *testTSA) TimestampingAuthorities() []root.TimestampingAuthority {
	return []root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{
		Root:                a.cert,
		Leaf:                a.cert,
		ValidityPeriodStart: a.cert.NotBefore,
		ValidityPeriodEnd:   a.cert.NotAfter,
	}}
}

// stamp is the timestamper of the authority.
func (a *testTSA) stamp(_ context.Context, signature []byte) ([][]byte, error) {
	a.asked = append(a.asked, signature)
	tsq, err := timestamp.CreateRequest(bytes.NewReader(signature), &timestamp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	req, err := timestamp.ParseRequest(tsq)
	if err != nil {
		return nil, err
	}
	resp, err := (&timestamp.Timestamp{
		HashAlgorithm: req.HashAlgorithm,
		HashedMessage: req.HashedMessage,
		Time:          time.Now(),
		Policy:        asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
	}).CreateResponseWithOpts(a.cert, a.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return [][]byte{resp}, nil
}

// timestampedBackend returns a key backend that timestamps by default,
// or not, with the test authority.
func timestampedBackend(k *key.Private, chain []*x509.Certificate, byDefault bool, authority *testTSA) *keyBackend {
	b := newKeyBackend(dsse.NewSigner(), []key.PrivateKeyProvider{k}, chain).withTimestamps(byDefault, nil)
	b.timestamper = authority.stamp
	return b
}

// A key that signs with its certificate gets a timestamp of the
// signature in the bundle, and the bundle verifies with a verifier that
// requires one.
func TestKeyBackendTimestamp(t *testing.T) {
	t.Parallel()
	k := generateKey(t, elliptic.P256())
	pub, err := k.PublicKey()
	require.NoError(t, err)
	pki := newTestPKI(t, pub.Key)
	chain := []*x509.Certificate{pki.leaf, pki.intermediate}
	authority := newTestTSA(t)

	art, err := timestampedBackend(k, chain, true, authority).SignStatement([]byte(keyBundleStatement))
	require.NoError(t, err)
	bndl := roundTrip(t, art)

	stamps := bndl.GetVerificationMaterial().GetTimestampVerificationData().GetRfc3161Timestamps()
	require.Len(t, stamps, 1)
	require.Len(t, authority.asked, 1)
	require.Equal(t, bndl.GetDsseEnvelope().GetSignatures()[0].GetSig(), authority.asked[0])

	v, err := pkiverifier.New(pkiverifier.Options{
		TrustedCertificates: []*x509.Certificate{pki.root},
		RequireTimestamp:    true,
		TSAMaterialLoader:   func() (root.TrustedMaterial, error) { return authority, nil },
	})
	require.NoError(t, err)
	res, err := v.Verify(bndl)
	require.NoError(t, err)
	require.Len(t, res.Timestamps, 1)
	require.WithinDuration(t, time.Now(), res.Time, time.Minute)
}

// The timestamp goes with the certificate, and the call has the last
// word on it.
func TestKeyBackendTimestampWhen(t *testing.T) {
	t.Parallel()
	k := generateKey(t, elliptic.P256())
	pub, err := k.PublicKey()
	require.NoError(t, err)
	pki := newTestPKI(t, pub.Key)
	chain := []*x509.Certificate{pki.leaf, pki.intermediate}
	withChain := options.WithCertificateChain(pki.leaf, pki.intermediate)

	for name, tc := range map[string]struct {
		byDefault  bool
		configured []*x509.Certificate
		opts       []options.SignOptFn
		stamped    bool
	}{
		"on by default, with a certificate":          {byDefault: true, configured: chain, stamped: true},
		"on by default, a bare envelope":             {byDefault: true},
		"on by default, a bundle that names a key":   {byDefault: true, opts: []options.SignOptFn{options.WithBundle()}},
		"on by default, the call brings the chain":   {byDefault: true, opts: []options.SignOptFn{withChain}, stamped: true},
		"on by default, the call turns it off":       {byDefault: true, configured: chain, opts: []options.SignOptFn{options.WithTimestamp(false)}},
		"off by default, with a certificate":         {configured: chain},
		"off by default, the call asks for it":       {configured: chain, opts: []options.SignOptFn{options.WithTimestamp(true)}, stamped: true},
		"off by default, the call brings it all":     {opts: []options.SignOptFn{withChain, options.WithTimestamp(true)}, stamped: true},
		"off by default, the call says off, no cert": {opts: []options.SignOptFn{options.WithTimestamp(false)}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			authority := newTestTSA(t)
			art, err := timestampedBackend(k, tc.configured, tc.byDefault, authority).
				SignStatement([]byte(keyBundleStatement), tc.opts...)
			require.NoError(t, err)
			if !tc.stamped {
				require.Empty(t, authority.asked)
				if ba, ok := art.(*BundleArtifact); ok {
					require.Nil(t, ba.Bundle.GetVerificationMaterial().GetTimestampVerificationData())
				}
				return
			}
			require.Len(t, authority.asked, 1)
			ba, ok := art.(*BundleArtifact)
			require.True(t, ok)
			require.Len(t, ba.Bundle.GetVerificationMaterial().GetTimestampVerificationData().GetRfc3161Timestamps(), 1)
		})
	}
}

// A signature that was to be timestamped is not handed out without its
// timestamp.
func TestKeyBackendTimestampErrors(t *testing.T) {
	t.Parallel()
	k := generateKey(t, elliptic.P256())
	pub, err := k.PublicKey()
	require.NoError(t, err)
	pki := newTestPKI(t, pub.Key)
	chain := []*x509.Certificate{pki.leaf, pki.intermediate}

	// Asking for a timestamp with no certificate for it to go with.
	b := timestampedBackend(k, nil, false, newTestTSA(t))
	_, err = b.SignStatement([]byte(keyBundleStatement), options.WithTimestamp(true))
	require.ErrorContains(t, err, "no certificate chain")
	_, err = b.SignStatement([]byte(keyBundleStatement), options.WithBundle(), options.WithTimestamp(true))
	require.ErrorContains(t, err, "no certificate chain")

	unreachable := errors.New("authority unreachable")
	b = newKeyBackend(dsse.NewSigner(), []key.PrivateKeyProvider{k}, chain).withTimestamps(true, nil)
	b.timestamper = func(context.Context, []byte) ([][]byte, error) { return nil, unreachable }
	art, err := b.SignStatement([]byte(keyBundleStatement))
	require.ErrorIs(t, err, unreachable)
	require.Nil(t, art)

	b.timestamper = func(context.Context, []byte) ([][]byte, error) { return nil, nil }
	art, err = b.SignStatement([]byte(keyBundleStatement))
	require.ErrorContains(t, err, "no timestamp")
	require.Nil(t, art)

	// Without authorities to ask, nothing is signed either.
	b.timestamper = nil
	_, err = b.SignStatement([]byte(keyBundleStatement))
	require.ErrorContains(t, err, "timestamping signature")
}

// The Timestamp option of the signer speaks for the key backend it is
// configured for, not for a key given for one call.
func TestSignerKeyBackendTimestampOption(t *testing.T) {
	t.Parallel()
	k := generateKey(t, elliptic.P256())

	s := keySigner()
	s.Options.Backend = options.BackendKey
	s.Options.Keys = []key.PrivateKeyProvider{k}
	s.Options.Timestamp = true
	s.Options.SigstoreRootsData = sigstore.DefaultRoots

	persistent, err := s.resolveBackend(nil)
	require.NoError(t, err)
	kb, ok := persistent.(*keyBackend)
	require.True(t, ok)
	require.True(t, kb.timestamp)
	require.NotEmpty(t, kb.rootsData)

	transient, err := s.resolveBackend([]options.SignOptFn{options.WithKey(generateKey(t, elliptic.P256()))})
	require.NoError(t, err)
	kb, ok = transient.(*keyBackend)
	require.True(t, ok)
	require.False(t, kb.timestamp)
	require.NotEmpty(t, kb.rootsData)

	// The authorities to ask are those of the sigstore roots.
	authorities, err := bundle.TimestampAuthorities(nil, sigstore.DefaultRoots)
	require.NoError(t, err)
	require.NotEmpty(t, authorities)
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package verifier_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/signer"
	"github.com/policylabs/signer/options"
	"github.com/policylabs/signer/pki/verifier"
)

func toPEM(certs ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, c := range certs {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return out.Bytes()
}

func TestNewFromOptions(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t)
	bndl := sign(t, k, p.leaf(t, k))

	file := filepath.Join(t.TempDir(), "trusted.pem")
	require.NoError(t, os.WriteFile(file, toPEM(p.issuing), 0o600))
	empty := filepath.Join(t.TempDir(), "empty.pem")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))

	// The root comes inline and the issuing authority from the file:
	// the signer is named under both.
	v, err := verifier.NewFromOptions(&options.PKIVerification{
		TrustedCertificatesPEM:  toPEM(p.root),
		TrustedCertificatesPath: file,
	}, nil)
	require.NoError(t, err)
	res, err := v.Verify(bndl)
	require.NoError(t, err)
	require.Len(t, res.Identities, 2)

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p.root.RawSubjectPublicKeyInfo})
	for name, opts := range map[string]*options.PKIVerification{
		"nil":                       nil,
		"no certificates":           {},
		"not pem":                   {TrustedCertificatesPEM: []byte("not pem")},
		"a block of something else": {TrustedCertificatesPEM: append(toPEM(p.root), keyPEM...)},
		"a broken certificate": {TrustedCertificatesPEM: pem.EncodeToMemory(
			&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")},
		)},
		"a file that is not there": {TrustedCertificatesPath: filepath.Join(t.TempDir(), "none.pem")},
		"an empty file":            {TrustedCertificatesPEM: toPEM(p.root), TrustedCertificatesPath: empty},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := verifier.NewFromOptions(opts, nil)
			require.Error(t, err)
		})
	}
}

// Sigstore certificates and SPIFFE SVIDs go to their own verifiers, and
// so does anything that carries no certificate.
func TestHandles(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t)
	pub, err := k.PublicKey()
	require.NoError(t, err)
	bndl := sign(t, k, p.leaf(t, k), p.issuing)

	spiffeID, err := url.Parse("spiffe://example.org/workload")
	require.NoError(t, err)
	svid := certify(t, &x509.Certificate{URIs: []*url.URL{spiffeID}}, pub.Key, p.issuing, p.issuingKey)

	issuer, err := asn1.Marshal("https://token.actions.githubusercontent.com")
	require.NoError(t, err)
	fulcio := certify(t, &x509.Certificate{
		EmailAddresses: []string{"release@example.com"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, Value: issuer},
		},
	}, pub.Key, p.issuing, p.issuingKey)

	art, err := signer.NewSigner().SignStatement([]byte(statement), options.WithKey(k), options.WithBundle())
	require.NoError(t, err)
	keyOnly, ok := art.(*signer.BundleArtifact)
	require.True(t, ok)

	require.True(t, verifier.Handles(bndl))
	require.False(t, verifier.Handles(withChain(t, bndl, svid, p.issuing)))
	require.False(t, verifier.Handles(withChain(t, bndl, fulcio, p.issuing)))
	require.False(t, verifier.Handles(keyOnly.Bundle))
	require.False(t, verifier.Handles(nil))
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/options"
)

func certPEM(certs ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, c := range certs {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return out.Bytes()
}

func trustingPKI(certs ...*x509.Certificate) *Verifier {
	return NewVerifier(func(o *options.Verifier) {
		o.TrustedCertificatesPEM = certPEM(certs...)
	})
}

func keyFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// A statement signed with a key and its certificate verifies when the
// PKI of the certificate is trusted, and the signer is the one the
// certificate names.
func TestVerifyStatementPKI(t *testing.T) {
	t.Parallel()
	k := generateKey(t, elliptic.P256())
	pub, err := k.PublicKey()
	require.NoError(t, err)
	pki := newTestPKI(t, pub.Key)
	other := newTestPKI(t, pub.Key)

	art, err := keySigner().SignStatement(
		[]byte(keyBundleStatement),
		options.WithKey(k), options.WithCertificateChain(pki.leaf, pki.intermediate),
	)
	require.NoError(t, err)
	bndl := roundTrip(t, art)
	principal := "x509::" + keyFingerprint(pki.root) + "::cn:leaf"

	t.Run("the root is trusted", func(t *testing.T) {
		t.Parallel()
		res, err := trustingPKI(pki.root).VerifyStatement(&BundleArtifact{Bundle: bndl})
		require.NoError(t, err)
		sv := res.GetSignature()
		require.Equal(t, api.VerificationStatus_VERIFIED, sv.GetStatus(), sv.GetError())
		require.True(t, sv.GetVerified())
		require.Len(t, sv.GetIdentities(), 1)
		require.Equal(t, principal, sv.GetIdentities()[0].Principal())
		require.Nil(t, sv.GetIdentities()[0].GetSigstore(), "the signer is not a sigstore identity")

		expected, err := api.NewIdentityFromPrincipal(principal)
		require.NoError(t, err)
		require.True(t, sv.MatchesIdentity(expected))

		elsewhere, err := api.NewIdentityFromPrincipal("x509::" + keyFingerprint(other.root) + "::cn:leaf")
		require.NoError(t, err)
		require.False(t, sv.MatchesIdentity(elsewhere))
	})

	t.Run("the root and the intermediate are trusted", func(t *testing.T) {
		t.Parallel()
		res, err := trustingPKI(pki.intermediate, pki.root).VerifyStatement(&BundleArtifact{Bundle: bndl})
		require.NoError(t, err)
		got := make([]string, 0, 2)
		for _, id := range res.GetSignature().GetIdentities() {
			got = append(got, id.Principal())
		}
		require.ElementsMatch(t, []string{
			principal,
			"x509::" + keyFingerprint(pki.intermediate) + "::cn:leaf",
		}, got)
	})

	t.Run("another pki is trusted", func(t *testing.T) {
		t.Parallel()
		res, err := trustingPKI(other.root).VerifyStatement(&BundleArtifact{Bundle: bndl})
		require.NoError(t, err)
		require.Equal(t, api.VerificationStatus_FAILED, res.GetSignature().GetStatus())
		require.False(t, res.GetSignature().GetVerified())
		require.Empty(t, res.GetSignature().GetIdentities())
	})

	t.Run("a timestamp is required", func(t *testing.T) {
		t.Parallel()
		v := NewVerifier(func(o *options.Verifier) {
			o.TrustedCertificatesPEM = certPEM(pki.root)
			o.RequireTimestamp = true
		})
		res, err := v.VerifyStatement(&BundleArtifact{Bundle: bndl})
		require.NoError(t, err)
		require.Equal(t, api.VerificationStatus_FAILED, res.GetSignature().GetStatus())
	})

	// The result of the sigstore API has nowhere to name the signer, so
	// it does not report one that would read as a sigstore identity.
	t.Run("the bundle api does not describe the signer", func(t *testing.T) {
		t.Parallel()
		res, err := trustingPKI(pki.root).VerifyParsedBundle(bndl)
		require.ErrorIs(t, err, api.ErrUnverifiable)
		require.Nil(t, res)
	})

	t.Run("the trust comes from the flags", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(t.TempDir(), "roots.pem")
		require.NoError(t, os.WriteFile(file, certPEM(pki.root), 0o600))
		set := options.DefaultVerifierSet()
		set.PKI.TrustedCertificatePaths = []string{file}
		require.NoError(t, set.Validate())
		v, err := NewVerifierFromSet(set)
		require.NoError(t, err)
		res, err := v.VerifyStatement(&BundleArtifact{Bundle: bndl})
		require.NoError(t, err)
		require.Equal(t, api.VerificationStatus_VERIFIED, res.GetSignature().GetStatus(), res.GetSignature().GetError())
		require.Equal(t, principal, res.GetSignature().GetIdentities()[0].Principal())
	})

	t.Run("trusted certificates that cannot be read trust nothing", func(t *testing.T) {
		t.Parallel()
		v := NewVerifier(func(o *options.Verifier) {
			o.TrustedCertificatesPEM = []byte("not pem")
		})
		require.Nil(t, v.pkiVerifier)
	})
}

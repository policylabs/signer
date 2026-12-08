// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package certchain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	sdsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/signer/dsse"
)

// selfSigned returns a certificate for the public half of the signer.
func selfSigned(t *testing.T, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, signer.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// signedBundle returns a bundle whose envelope carries the payload and
// the given signatures.
func signedBundle(t *testing.T, env *sdsse.Envelope, leaf *x509.Certificate) *sbundle.Bundle {
	t.Helper()
	b, err := sbundle.NewBundle(&protobundle.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle+json;version=0.2",
		VerificationMaterial: chainMaterial(leaf.Raw),
		Content:              &protobundle.Bundle_DsseEnvelope{DsseEnvelope: env},
	})
	require.NoError(t, err)
	return b
}

func newEnvelope() *sdsse.Envelope {
	return &sdsse.Envelope{
		PayloadType: "application/vnd.in-toto+json",
		Payload:     []byte(`{"_type":"https://in-toto.io/Statement/v1"}`),
	}
}

// sign signs the envelope the way a signer of its key type does: over
// the SHA-256 digest of the PAE, or over the PAE itself for Ed25519.
func sign(t *testing.T, env *sdsse.Envelope, signer crypto.Signer) []byte {
	t.Helper()
	pae := dsse.PAEEncode(env)
	if _, ok := signer.(ed25519.PrivateKey); ok {
		sig, err := signer.Sign(rand.Reader, pae, crypto.Hash(0))
		require.NoError(t, err)
		return sig
	}
	digest := sha256.Sum256(pae)
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	return sig
}

func TestVerifySignature(t *testing.T) {
	t.Parallel()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		signer crypto.Signer
	}{
		{"ecdsa", ecKey},
		{"rsa", rsaKey},
		{"ed25519", edKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			leaf := selfSigned(t, tc.signer)
			env := newEnvelope()
			env.Signatures = []*sdsse.Signature{{Sig: sign(t, env, tc.signer)}}
			require.NoError(t, VerifySignature(signedBundle(t, env, leaf), leaf))

			// The same signature does not verify once the payload changes.
			env.Payload = []byte(`{"_type":"tampered"}`)
			require.ErrorContains(t, VerifySignature(signedBundle(t, env, leaf), leaf), "no signature verified")
		})
	}

	t.Run("one good signature among several is enough", func(t *testing.T) {
		t.Parallel()
		leaf := selfSigned(t, ecKey)
		env := newEnvelope()
		env.Signatures = []*sdsse.Signature{
			{Sig: []byte("not a signature")},
			{Sig: sign(t, env, ecKey)},
		}
		require.NoError(t, VerifySignature(signedBundle(t, env, leaf), leaf))
	})

	t.Run("signature by another key", func(t *testing.T) {
		t.Parallel()
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		leaf := selfSigned(t, ecKey)
		env := newEnvelope()
		env.Signatures = []*sdsse.Signature{{Sig: sign(t, env, other)}}
		require.ErrorContains(t, VerifySignature(signedBundle(t, env, leaf), leaf), "no signature verified")
	})
}

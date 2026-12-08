// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package key

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The key ID of an ECDSA key is a public identifier pinned in policies.
// It must not change.
func TestPublicIDStable(t *testing.T) {
	t.Parallel()
	const pemKey = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXkyL5IFxz/Hg6DwUy0HBumXcMxt9\nnQSECAK6r262hPwIzjd6LpE7IPlUbwgheE87vU8EUE9tsS02MShFZGo1gg==\n-----END PUBLIC KEY-----\n"
	pub, err := NewParser().ParsePublicKey([]byte(pemKey))
	require.NoError(t, err)
	require.Equal(t, "5be34774cae03891", pub.ID())
}

// The fingerprint of a key is the SHA-256 of its standard encoding, the
// value openssl computes for the same key, and its short form the first
// 32 characters of it. Neither is the legacy id.
func TestPublicFingerprint(t *testing.T) {
	t.Parallel()
	// The public key of testdata/ssh-ed25519.pub, as a PEM public key.
	const pemKey = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAIchz9DGDLaE5Yyk/ipR0RmlzXVzUqkR1rwRWdeJFAmA=\n-----END PUBLIC KEY-----\n"
	pub, err := NewParser().ParsePublicKey([]byte(pemKey))
	require.NoError(t, err)
	require.Equal(t, "sha256:15d13a8e584c16142377ce611c33d6ffa1acda7989b3a18c5e9df96dc055f363", pub.Fingerprint())
	require.Equal(t, "15d13a8e584c16142377ce611c33d6ff", pub.ShortFingerprint())
	require.Equal(t, "d3461e2c09bc2553", pub.ID())
}

// Every kind of key the parser reads has a fingerprint of the same shape.
func TestPublicFingerprintShape(t *testing.T) {
	t.Parallel()
	for _, kt := range []Type{RSA, ECDSA, ED25519} {
		t.Run(string(kt), func(t *testing.T) {
			t.Parallel()
			priv, err := NewGenerator().GenerateKeyPair(WithKeyType(kt))
			require.NoError(t, err)
			pub, err := priv.PublicKey()
			require.NoError(t, err)

			fp := pub.Fingerprint()
			require.Regexp(t, "^sha256:[0-9a-f]{64}$", fp)
			require.Equal(t, fp[len("sha256:"):][:32], pub.ShortFingerprint())
		})
	}
}

// A key named by the fingerprint of its format keeps it, and has no
// short form.
func TestPublicFingerprintNative(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"ssh-ed25519.pub", "gpg-ecdsa-public.asc"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			prov, err := NewParser().ParsePublicKeyProvider(readTestdata(t, file))
			require.NoError(t, err)
			pub, err := prov.PublicKey()
			require.NoError(t, err)
			require.NotEmpty(t, pub.ID())
			require.Equal(t, pub.ID(), pub.Fingerprint())
			require.Empty(t, pub.ShortFingerprint())
		})
	}
}

// A key that cannot be encoded has no fingerprint.
func TestPublicFingerprintUnsupported(t *testing.T) {
	t.Parallel()
	for _, pub := range []*Public{
		{},
		{Key: &ecdsa.PublicKey{Curve: &elliptic.CurveParams{Name: "bogus", BitSize: 256}}},
	} {
		require.Empty(t, pub.Fingerprint())
		require.Empty(t, pub.ShortFingerprint())
	}
}

// ecdsaKeyIDBytes must reproduce the historical encoding of the coordinates:
// X.Bytes() || Y.Bytes(), where big.Int.Bytes() strips leading zero bytes.
func TestECDSAKeyIDBytes(t *testing.T) {
	t.Parallel()
	for _, curve := range []elliptic.Curve{
		elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521(),
	} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			t.Parallel()
			byteLen := (curve.Params().BitSize + 7) / 8

			// Keep generating keys until a coordinate with a leading zero byte
			// shows up, so the stripping path is exercised. Each coordinate has
			// a 1/256 chance, so this finishes almost immediately.
			shortSeen := false
			for i := 0; i < 4096 && !shortSeen; i++ {
				priv, err := ecdsa.GenerateKey(curve, rand.Reader)
				require.NoError(t, err)

				point, err := priv.PublicKey.Bytes()
				require.NoError(t, err)
				require.Len(t, point, 1+2*byteLen)
				fixedX := point[1 : 1+byteLen]
				fixedY := point[1+byteLen:]

				expected := append(
					new(big.Int).SetBytes(fixedX).Bytes(),
					new(big.Int).SetBytes(fixedY).Bytes()...,
				)

				got, err := ecdsaKeyIDBytes(&priv.PublicKey)
				require.NoError(t, err)
				require.Equal(t, expected, got)

				if len(got) < 2*byteLen {
					shortSeen = true
				}
			}
			require.True(t, shortSeen, "no coordinate with a leading zero byte was generated")
		})
	}
}

// A key on a curve the standard library cannot encode has no ID.
func TestPublicIDUnsupportedCurve(t *testing.T) {
	t.Parallel()
	pub := &Public{Key: &ecdsa.PublicKey{Curve: &elliptic.CurveParams{Name: "bogus", BitSize: 256}}}
	require.Empty(t, pub.ID())
}

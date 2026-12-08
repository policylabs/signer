// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package certchain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	sdsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"

	api "github.com/policylabs/signer/api/v1"
)

// testChain is a root, an intermediate it issued and a leaf the
// intermediate issued.
type testChain struct {
	root         *x509.Certificate
	intermediate *x509.Certificate
	leaf         *x509.Certificate
}

// issue creates a certificate signed by the parent, or self-signed when
// the parent is nil, and returns it with its key.
func issue(
	t *testing.T, name string, isCA bool, notBefore, notAfter time.Time,
	parent *x509.Certificate, parentKey *ecdsa.PrivateKey,
) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// newTestChain mints a chain whose authorities are valid for a day
// around now and whose leaf is valid between the given times.
func newTestChain(t *testing.T, leafNotBefore, leafNotAfter time.Time) *testChain {
	t.Helper()
	from, to := time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour)
	rt, rootKey := issue(t, "root", true, from, to, nil, nil)
	inter, interKey := issue(t, "intermediate", true, from, to, rt, rootKey)
	leaf, _ := issue(t, "leaf", false, leafNotBefore, leafNotAfter, inter, interKey)
	return &testChain{root: rt, intermediate: inter, leaf: leaf}
}

func (c *testChain) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.root)
	return pool
}

// newBundle wraps the verification material in a bundle with an empty
// envelope. The v0.2 media type is the one that admits a chain.
func newBundle(t *testing.T, vm *protobundle.VerificationMaterial) *sbundle.Bundle {
	t.Helper()
	b, err := sbundle.NewBundle(&protobundle.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle+json;version=0.2",
		VerificationMaterial: vm,
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &sdsse.Envelope{
			PayloadType: "application/vnd.in-toto+json",
			Payload:     []byte("{}"),
			Signatures:  []*sdsse.Signature{{Sig: []byte("sig")}},
		}},
	})
	require.NoError(t, err)
	return b
}

func chainMaterial(certs ...[]byte) *protobundle.VerificationMaterial {
	chain := &protocommon.X509CertificateChain{}
	for _, raw := range certs {
		chain.Certificates = append(chain.Certificates, &protocommon.X509Certificate{RawBytes: raw})
	}
	return &protobundle.VerificationMaterial{
		Content: &protobundle.VerificationMaterial_X509CertificateChain{X509CertificateChain: chain},
	}
}

func TestFromBundle(t *testing.T) {
	t.Parallel()
	c := newTestChain(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))

	t.Run("chain", func(t *testing.T) {
		t.Parallel()
		got, err := FromBundle(newBundle(t, chainMaterial(c.leaf.Raw, c.intermediate.Raw)))
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.True(t, got[0].Equal(c.leaf))
		require.True(t, got[1].Equal(c.intermediate))
	})

	t.Run("single certificate", func(t *testing.T) {
		t.Parallel()
		got, err := FromBundle(newBundle(t, &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: c.leaf.Raw},
			},
		}))
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.True(t, got[0].Equal(c.leaf))
	})

	t.Run("certificate that does not parse", func(t *testing.T) {
		t.Parallel()
		_, err := FromBundle(newBundle(t, chainMaterial(c.leaf.Raw, []byte("not a certificate"))))
		require.ErrorContains(t, err, "parsing certificate 1")
	})

	t.Run("no certificate", func(t *testing.T) {
		t.Parallel()
		_, err := FromBundle(newBundle(t, &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{
				PublicKey: &protocommon.PublicKeyIdentifier{Hint: "key"},
			},
		}))
		require.ErrorContains(t, err, "no certificate")
	})
}

func TestVerify(t *testing.T) {
	t.Parallel()
	c := newTestChain(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	expired := newTestChain(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	other := newTestChain(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))

	for _, tc := range []struct {
		name    string
		chain   []*x509.Certificate
		roots   *x509.CertPool
		at      time.Time
		wantErr bool
	}{
		{
			name:  "valid now",
			chain: []*x509.Certificate{c.leaf, c.intermediate},
			roots: c.roots(),
		},
		{
			name:    "intermediate missing",
			chain:   []*x509.Certificate{c.leaf},
			roots:   c.roots(),
			wantErr: true,
		},
		{
			name:    "untrusted root",
			chain:   []*x509.Certificate{c.leaf, c.intermediate},
			roots:   other.roots(),
			wantErr: true,
		},
		{
			name:    "expired leaf now",
			chain:   []*x509.Certificate{expired.leaf, expired.intermediate},
			roots:   expired.roots(),
			wantErr: true,
		},
		{
			name:  "expired leaf at a time it was valid",
			chain: []*x509.Certificate{expired.leaf, expired.intermediate},
			roots: expired.roots(),
			at:    time.Now().Add(-90 * time.Minute),
		},
		{
			name:    "valid leaf at a time before it was issued",
			chain:   []*x509.Certificate{c.leaf, c.intermediate},
			roots:   c.roots(),
			at:      time.Now().Add(-time.Hour),
			wantErr: true,
		},
		{
			name:    "no certificate",
			roots:   c.roots(),
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var leaf *x509.Certificate
			var opts []Option
			if len(tc.chain) > 0 {
				leaf = tc.chain[0]
				opts = append(opts, WithIntermediates(tc.chain[1:]...))
			}
			err := Verify(tc.roots, leaf, append(opts, WithTime(tc.at))...)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// A bundle without timestamps is validated at the current time, and its
// TSA material is never loaded.
func TestValidationTimeWithoutTimestamps(t *testing.T) {
	t.Parallel()
	c := newTestChain(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	bndl := newBundle(t, chainMaterial(c.leaf.Raw))

	at, verified, err := ValidationTime(bndl, func() (root.TrustedMaterial, error) {
		t.Error("the loader was called for a bundle without timestamps")
		return nil, errors.New("unexpected")
	})
	require.NoError(t, err)
	require.True(t, at.IsZero())
	require.Empty(t, verified)

	at, verified, err = ValidationTime(bndl, nil)
	require.NoError(t, err)
	require.True(t, at.IsZero())
	require.Empty(t, verified)
}

func TestValidationTimeWithTimestamps(t *testing.T) {
	t.Parallel()
	c := newTestChain(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	vm := chainMaterial(c.leaf.Raw)
	vm.TimestampVerificationData = &protobundle.TimestampVerificationData{
		Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{
			{SignedTimestamp: []byte("not a timestamp token")},
		},
	}
	bndl := newBundle(t, vm)

	t.Run("no loader falls back to the current time", func(t *testing.T) {
		t.Parallel()
		at, verified, err := ValidationTime(bndl, nil)
		require.NoError(t, err)
		require.True(t, at.IsZero())
		require.Empty(t, verified)
	})

	t.Run("no material falls back to the current time", func(t *testing.T) {
		t.Parallel()
		at, verified, err := ValidationTime(bndl, func() (root.TrustedMaterial, error) {
			return nil, nil //nolint:nilnil // no material configured is what the loader reports this way
		})
		require.NoError(t, err)
		require.True(t, at.IsZero())
		require.Empty(t, verified)
	})

	t.Run("a loader that fails is not a negative conclusion", func(t *testing.T) {
		t.Parallel()
		loadErr := errors.New("tuf unreachable")
		_, _, err := ValidationTime(bndl, func() (root.TrustedMaterial, error) {
			return nil, loadErr
		})
		require.ErrorIs(t, err, loadErr)
		require.NotErrorIs(t, err, api.ErrVerificationFailed)
	})

	t.Run("timestamps that do not verify fail closed", func(t *testing.T) {
		t.Parallel()
		_, _, err := ValidationTime(bndl, func() (root.TrustedMaterial, error) {
			return &root.BaseTrustedMaterial{}, nil
		})
		require.ErrorIs(t, err, api.ErrVerificationFailed)
	})
}

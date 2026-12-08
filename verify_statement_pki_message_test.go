// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"crypto/elliptic"
	"crypto/sha256"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
)

// A bundle that carries the signature of an artifact, made with a key
// and a certificate of a PKI, verifies when the PKI is trusted: the
// signature is checked against the digest the bundle carries, and the
// signer is the one the certificate names.
func TestVerifyStatementPKIMessageSignature(t *testing.T) {
	t.Parallel()
	k := generateKey(t, elliptic.P256())
	pub, err := k.PublicKey()
	require.NoError(t, err)
	pki := newTestPKI(t, pub.Key)

	// The signer makes bundles with envelopes. One with the signature
	// of a message, as other tools make them, is built from one.
	art, err := keySigner().SignStatement(
		[]byte(keyBundleStatement),
		options.WithKey(k), options.WithCertificateChain(pki.leaf, pki.intermediate),
	)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("an artifact"))
	sig, err := key.NewSigner().SignDigest(k, digest[:])
	require.NoError(t, err)
	pb, ok := proto.Clone(roundTrip(t, art).Bundle).(*protobundle.Bundle)
	require.True(t, ok)
	pb.Content = &protobundle.Bundle_MessageSignature{
		MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest[:]},
			Signature:     sig,
		},
	}
	bndl, err := sbundle.NewBundle(pb, sbundle.AllowCertificateChain())
	require.NoError(t, err)

	res, err := trustingPKI(pki.root).VerifyStatement(&BundleArtifact{Bundle: bndl})
	require.NoError(t, err)
	sv := res.GetSignature()
	require.Equal(t, api.VerificationStatus_VERIFIED, sv.GetStatus(), sv.GetError())
	require.Len(t, sv.GetIdentities(), 1)
	require.Equal(t, "x509::"+keyFingerprint(pki.root)+"::cn:leaf", sv.GetIdentities()[0].Principal())

	// Another PKI does not make it good.
	other := newTestPKI(t, pub.Key)
	res, err = trustingPKI(other.root).VerifyStatement(&BundleArtifact{Bundle: bndl})
	require.NoError(t, err)
	require.Equal(t, api.VerificationStatus_FAILED, res.GetSignature().GetStatus())
	require.Empty(t, res.GetSignature().GetIdentities())
}

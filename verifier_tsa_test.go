// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/signer/sigstore"
)

// The timestamps of a bundle are validated with the authorities of
// every entry of the roots file the verifier was given.
func TestTSAMaterialLoaderUsesEveryEntry(t *testing.T) {
	t.Parallel()

	first, err := tsaMaterialLoader(sigstore.DefaultRoots)()
	require.NoError(t, err)
	defaults := len(first.TimestampingAuthorities())
	require.Positive(t, defaults)
	require.Empty(t, first.FulcioCertificateAuthorities())

	// With a timestamp authority of one's own ahead of them.
	data, err := os.ReadFile("sigstore/testdata/roots-tsa-first.json")
	require.NoError(t, err)
	all, err := tsaMaterialLoader(data)()
	require.NoError(t, err)
	require.Greater(t, len(all.TimestampingAuthorities()), defaults)

	// And with nothing but it: sigstore's and GitHub's are gone.
	data, err = os.ReadFile("sigstore/testdata/roots-tsa-only.json")
	require.NoError(t, err)
	only, err := tsaMaterialLoader(data)()
	require.NoError(t, err)
	require.Len(t, only.TimestampingAuthorities(), len(all.TimestampingAuthorities())-defaults)

	_, err = tsaMaterialLoader([]byte(`{"roots":[]}`))()
	require.Error(t, err)
	_, err = tsaMaterialLoader([]byte("not json"))()
	require.Error(t, err)
}

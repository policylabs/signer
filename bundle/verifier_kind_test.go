// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"os"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/stretchr/testify/require"

	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/options"
)

// An entry of the roots file that is a timestamp authority alone is not
// a sigstore instance: no bundle is verified against it.
func TestTSAEntriesAreNotSigstoreVerifiers(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../sigstore/testdata/roots-tsa-first.json")
	require.NoError(t, err)
	v, err := NewWithError(WithSigstoreRootsData(data))
	require.NoError(t, err)
	dv, ok := v.(*DefaultVerifier)
	require.True(t, ok)

	ids := make([]string, 0, len(dv.Verifiers))
	for _, verifier := range dv.Verifiers {
		lazy, ok := verifier.(*lazyVerifier)
		require.True(t, ok)
		require.True(t, lazy.conf.IsSigstore())
		ids = append(ids, lazy.conf.ID)
	}
	require.Equal(t, []string{"sigstore", "github"}, ids)

	// With nothing but timestamp authorities there is no sigstore
	// instance to verify with.
	data, err = os.ReadFile("../sigstore/testdata/roots-tsa-only.json")
	require.NoError(t, err)
	v, err = NewWithError(WithSigstoreRootsData(data))
	require.NoError(t, err)
	dv, ok = v.(*DefaultVerifier)
	require.True(t, ok)
	require.Empty(t, dv.Verifiers)

	_, err = v.Verify(&options.Verification{}, &sbundle.Bundle{Bundle: &protobundle.Bundle{}})
	require.ErrorIs(t, err, api.ErrUnverifiable)
}

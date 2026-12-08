// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package bundle_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/signer/bundle"
	"github.com/policylabs/signer/bundle/bundlefakes"
	"github.com/policylabs/signer/options"
	"github.com/policylabs/signer/sigstore"
)

// A signer with no sigstore instance of its own asks the timestamp
// authority of the first entry of the roots file that names one, which
// may be an authority of one's own.
func TestBuildBundleOptionsTSAEntry(t *testing.T) {
	t.Parallel()

	cp := &bundlefakes.FakeCredentialProvider{}
	cp.CertificateProviderReturns(nil, nil)
	bs := &bundle.DefaultSigner{}

	build := func(t *testing.T, rootsData []byte) (int, error) {
		t.Helper()
		bo, err := bs.BuildBundleOptions(&options.Signer{
			SigstoreRootsData: rootsData,
			Sigstore:          options.Sigstore{Instance: sigstore.Instance{Timestamp: true}},
		}, cp)
		if err != nil {
			return 0, err
		}
		require.Empty(t, bo.TransparencyLogs)
		return len(bo.TimestampAuthorities), nil
	}

	for _, file := range []string{"roots-tsa-first.json", "roots-tsa-only.json"} {
		data, err := os.ReadFile("../sigstore/testdata/" + file)
		require.NoError(t, err)
		n, err := build(t, data)
		require.NoError(t, err, file)
		require.Equal(t, 1, n, file)
	}

	// No entry names an authority to ask: nothing is signed without the
	// timestamp that was asked for.
	_, err := build(t, []byte(`{"roots":[]}`))
	require.ErrorContains(t, err, "names a timestamp authority")
}

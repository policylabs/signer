// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	rootsTSAFirst = "../sigstore/testdata/roots-tsa-first.json"
	rootsTSAOnly  = "../sigstore/testdata/roots-tsa-only.json"
)

// A timestamp authority in the roots file is never the instance to sign
// with: not by default, though it comes first, and not by name.
func TestSigstoreSetsSkipTSAEntries(t *testing.T) {
	t.Parallel()

	set := DefaultSigstoreSignSet("sigstore")
	set.Common.RootsPath = rootsTSAFirst
	require.NoError(t, set.Validate())

	first, err := set.Common.Instance("")
	require.NoError(t, err)
	require.Equal(t, "sigstore", first.ID)

	instances := set.Common.Instances()
	require.Len(t, instances, 2)
	require.Equal(t, "sigstore", instances[0].ID)
	require.Equal(t, "github", instances[1].ID)

	resolved, err := set.Sign.ResolveInstance()
	require.NoError(t, err)
	require.Equal(t, "sigstore", resolved.ID)

	named := DefaultSigstoreSignSet("sigstore")
	named.Common.RootsPath = rootsTSAFirst
	named.Sign.InstanceName = "example-tsa"
	require.ErrorContains(t, named.Validate(), "is not a sigstore instance")

	only := DefaultSigstoreSignSet("sigstore")
	only.Common.RootsPath = rootsTSAOnly
	require.ErrorContains(t, only.Validate(), "no sigstore instance")
}

func TestSignerParseRootsSkipsTSAEntries(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(rootsTSAFirst)
	require.NoError(t, err)
	so := DefaultSigner
	so.SigstoreRootsData = data
	require.NoError(t, so.ParseRoots())
	require.Equal(t, "sigstore", so.ID)
	require.True(t, so.IsSigstore())

	data, err = os.ReadFile(rootsTSAOnly)
	require.NoError(t, err)
	so = DefaultSigner
	so.SigstoreRootsData = data
	require.ErrorContains(t, so.ParseRoots(), "no sigstore instance")
}

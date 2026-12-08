// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package sigstore

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"
)

func parseRootsFile(t *testing.T, path string) *SigstoreRoots {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	roots, err := ParseRoots(data)
	require.NoError(t, err)
	return roots
}

// countAuthorities returns how many timestamp authorities the entry
// trusts.
func countAuthorities(t *testing.T, entry *InstanceConfig) int {
	t.Helper()
	tr, err := entry.TrustedRoot()
	require.NoError(t, err)
	return len(tr.TimestampingAuthorities())
}

// Timestamps are validated with the authorities of every entry, not of
// the first alone, and with nothing but timestamp authorities.
func TestTimestampTrust(t *testing.T) {
	t.Parallel()
	roots := parseRootsFile(t, "testdata/roots-tsa-first.json")

	want := 0
	for i := range roots.Roots {
		n := countAuthorities(t, &roots.Roots[i])
		require.Positive(t, n, roots.Roots[i].ID)
		want += n
	}

	trust, err := roots.TimestampTrust()
	require.NoError(t, err)
	require.Len(t, trust.TimestampingAuthorities(), want)
	require.Greater(t, want, countAuthorities(t, &roots.Roots[0]), "more than the first entry's")

	// What validates timestamps issues no certificate and holds no log.
	require.Empty(t, trust.FulcioCertificateAuthorities())
	require.Empty(t, trust.RekorLogs())
	require.Empty(t, trust.CTLogs())

	// The embedded roots: sigstore's authorities and GitHub's.
	defaults, err := ParseRoots(DefaultRoots)
	require.NoError(t, err)
	trust, err = defaults.TimestampTrust()
	require.NoError(t, err)
	require.Len(t, trust.TimestampingAuthorities(),
		countAuthorities(t, &defaults.Roots[0])+countAuthorities(t, &defaults.Roots[1]))
}

// Taking an entry out of the file is what stops trusting its authority.
func TestTimestampTrustFollowsTheFile(t *testing.T) {
	t.Parallel()
	only := parseRootsFile(t, "testdata/roots-tsa-only.json")
	trust, err := only.TimestampTrust()
	require.NoError(t, err)
	require.Len(t, trust.TimestampingAuthorities(), countAuthorities(t, &only.Roots[0]))

	// No authority anywhere: no material, which is not an error.
	none, err := ParseRoots(rootsWith(t, map[string]any{
		"id": "private", "trusted-root": trustedRootWith(t, "certificateAuthorities"),
	}))
	require.NoError(t, err)
	trust, err = none.TimestampTrust()
	require.NoError(t, err)
	require.Nil(t, trust)

	var nilRoots *SigstoreRoots
	trust, err = nilRoots.TimestampTrust()
	require.NoError(t, err)
	require.Nil(t, trust)
}

// An entry whose trusted root cannot be resolved yields no material: a
// timestamp of its authority must not be taken for one that fails.
func TestTimestampTrustUnresolvedEntry(t *testing.T) {
	t.Parallel()
	roots := parseRootsFile(t, "testdata/roots-tsa-first.json")
	trust, err := roots.TimestampTrust(WithTrustedRootJSON([]byte("not a trusted root")))
	require.Error(t, err)
	require.ErrorContains(t, err, roots.Roots[0].ID)
	require.Nil(t, trust)
}

var _ root.TrustedMaterial = (*timestampTrust)(nil)

// The authority asked for a timestamp is the one of the first entry
// that names any, and the config names nothing but it.
func TestTimestampSigningConfig(t *testing.T) {
	t.Parallel()

	// The embedded roots: the public sigstore authority, as before.
	defaults, err := ParseRoots(DefaultRoots)
	require.NoError(t, err)
	sc, err := defaults.TimestampSigningConfig()
	require.NoError(t, err)
	require.Equal(t, defaults.Roots[0].SigningConfig.TimestampAuthorityURLs(), sc.TimestampAuthorityURLs())

	// An authority of one's own ahead of them is the one asked.
	first := parseRootsFile(t, "testdata/roots-tsa-first.json")
	sc, err = first.TimestampSigningConfig()
	require.NoError(t, err)
	urls := sc.TimestampAuthorityURLs()
	require.Len(t, urls, 1)
	require.Equal(t, "https://tsa.example.com/api/v1/timestamp", urls[0].URL)
	require.Empty(t, sc.FulcioCertificateAuthorityURLs())
	require.Empty(t, sc.OIDCProviderURLs())
	require.Empty(t, sc.RekorLogURLs())

	// Behind them it is not: the order of the file decides.
	first.Roots[0], first.Roots[1] = first.Roots[1], first.Roots[0]
	sc, err = first.TimestampSigningConfig()
	require.NoError(t, err)
	require.Equal(t, defaults.Roots[0].SigningConfig.TimestampAuthorityURLs(), sc.TimestampAuthorityURLs())
	require.Empty(t, sc.FulcioCertificateAuthorityURLs(), "the endpoints of the sigstore instance are left out")
	require.Empty(t, sc.OIDCProviderURLs())
	require.Empty(t, sc.RekorLogURLs())

	// An entry that is trusted but names no authority to ask is passed
	// over.
	trustedOnly, err := ParseRoots(rootsWith(t,
		map[string]any{"id": "trusted", "kind": "tsa", "trusted-root": trustedRootWith(t, "timestampAuthorities")},
		map[string]any{
			"id": "asked", "kind": "tsa", "trusted-root": trustedRootWith(t, "timestampAuthorities"),
			"signing-config": json.RawMessage(tsaSigningConfig),
		},
	))
	require.NoError(t, err)
	sc, err = trustedOnly.TimestampSigningConfig()
	require.NoError(t, err)
	require.Equal(t, "https://tsa.example.com/api/v1/timestamp", sc.TimestampAuthorityURLs()[0].URL)

	// With none to ask there is no config.
	none, err := ParseRoots(rootsWith(t,
		map[string]any{"id": "trusted", "kind": "tsa", "trusted-root": trustedRootWith(t, "timestampAuthorities")},
	))
	require.NoError(t, err)
	_, err = none.TimestampSigningConfig()
	require.ErrorContains(t, err, "names a timestamp authority")

	var nilRoots *SigstoreRoots
	_, err = nilRoots.TimestampSigningConfig()
	require.Error(t, err)
}

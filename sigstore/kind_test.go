// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package sigstore

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	tsaSigningConfig = `{
		"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
		"tsaUrls": [{"url": "https://tsa.example.com/api/v1/timestamp", "majorApiVersion": 1,
			"validFor": {"start": "2025-01-01T00:00:00Z"}, "operator": "example.com"}],
		"tsaConfig": {"selector": "ANY"}
	}`
	fulcioSigningConfig = `{
		"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
		"caUrls": [{"url": "https://fulcio.example.com", "majorApiVersion": 1,
			"validFor": {"start": "2025-01-01T00:00:00Z"}, "operator": "example.com"}]
	}`
)

// trustedRootWith returns a trusted root made of the named parts of the
// embedded sigstore one.
func trustedRootWith(t *testing.T, parts ...string) json.RawMessage {
	t.Helper()
	data, err := readEmbeddedTrustedRoot("sigstore")
	require.NoError(t, err)
	var full map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &full))

	out := map[string]json.RawMessage{"mediaType": full["mediaType"]}
	for _, part := range parts {
		require.Contains(t, full, part)
		out[part] = full[part]
	}
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	return raw
}

// rootsWith returns a roots file made of the entries.
func rootsWith(t *testing.T, entries ...map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"roots": entries})
	require.NoError(t, err)
	return data
}

// The roots the package ships are two sigstore instances that get their
// trusted root from TUF. The tool that refreshes them relies on it.
func TestDefaultRootsKinds(t *testing.T) {
	t.Parallel()
	roots, err := ParseRoots(DefaultRoots)
	require.NoError(t, err)
	require.NotEmpty(t, roots.Roots)
	for i := range roots.Roots {
		entry := &roots.Roots[i]
		require.Empty(t, entry.Kind, entry.ID)
		require.True(t, entry.IsSigstore(), entry.ID)
		require.False(t, entry.IsTSAOnly(), entry.ID)
		require.Nil(t, entry.InlineTrustedRoot, entry.ID)
		require.NotEmpty(t, entry.TufRootURL, entry.ID)
		require.NotEmpty(t, entry.RootData, entry.ID)
	}
}

func TestParseRootsTSAEntry(t *testing.T) {
	t.Parallel()
	tsaRoot := trustedRootWith(t, "timestampAuthorities")

	roots, err := ParseRoots(rootsWith(t, map[string]any{
		"id":             "example-tsa",
		"kind":           "tsa",
		"signing-config": json.RawMessage(tsaSigningConfig),
		"trusted-root":   tsaRoot,
	}))
	require.NoError(t, err)
	require.Len(t, roots.Roots, 1)
	entry := &roots.Roots[0]
	require.True(t, entry.IsTSAOnly())
	require.False(t, entry.IsSigstore())
	require.Empty(t, entry.RootData, "there is no TUF repository to bootstrap")
	require.Len(t, entry.SigningConfig.TimestampAuthorityURLs(), 1)

	// The trusted root is the one of the entry, with no TUF involved.
	tr, err := entry.TrustedRoot()
	require.NoError(t, err)
	require.Same(t, entry.InlineTrustedRoot, tr)
	require.NotEmpty(t, tr.TimestampingAuthorities())
	require.Empty(t, tr.FulcioCertificateAuthorities())

	// A signing config is not required: an authority may be trusted
	// without being asked.
	_, err = ParseRoots(rootsWith(t, map[string]any{
		"id": "example-tsa", "kind": "tsa", "trusted-root": tsaRoot,
	}))
	require.NoError(t, err)
}

func TestParseRootsTSAEntryRules(t *testing.T) {
	t.Parallel()
	tsaRoot := trustedRootWith(t, "timestampAuthorities")

	for name, tc := range map[string]struct {
		change func(entry map[string]any)
		want   string
	}{
		"no trusted root": {
			change: func(e map[string]any) { delete(e, "trusted-root") },
			want:   "must carry its trusted root",
		},
		"a trusted root with no timestamp authority": {
			change: func(e map[string]any) { e["trusted-root"] = trustedRootWith(t) },
			want:   "holds no timestamp authority",
		},
		"a trusted root with a certificate authority": {
			change: func(e map[string]any) {
				e["trusted-root"] = trustedRootWith(t, "timestampAuthorities", "certificateAuthorities")
			},
			want: "must not hold certificate authorities",
		},
		"a trusted root with transparency logs": {
			change: func(e map[string]any) { e["trusted-root"] = trustedRootWith(t, "timestampAuthorities", "tlogs") },
			want:   "must not hold transparency logs",
		},
		"a trusted root with certificate transparency logs": {
			change: func(e map[string]any) { e["trusted-root"] = trustedRootWith(t, "timestampAuthorities", "ctlogs") },
			want:   "must not hold transparency logs",
		},
		"a tuf repository": {
			change: func(e map[string]any) { e["tuf-root-url"] = "https://tuf.example.com" },
			want:   "has no TUF repository",
		},
		"an oidc configuration": {
			change: func(e map[string]any) { e["oidc-config"] = map[string]any{"client-id": "sigstore"} },
			want:   "has no OIDC configuration",
		},
		"a verifier configuration": {
			change: func(e map[string]any) { e["verifier-config"] = map[string]any{"require-tlog": true} },
			want:   "has no verifier configuration",
		},
		"rekor": {
			change: func(e map[string]any) { e["rekor-append"] = true },
			want:   "does not append to Rekor",
		},
		"a signing config that names a certificate authority": {
			change: func(e map[string]any) { e["signing-config"] = json.RawMessage(fulcioSigningConfig) },
			want:   "must name timestamp authorities only",
		},
		"a trusted root that does not parse": {
			change: func(e map[string]any) { e["trusted-root"] = map[string]any{"mediaType": "nope"} },
			want:   "parsing trusted root",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			entry := map[string]any{
				"id":             "example-tsa",
				"kind":           "tsa",
				"signing-config": json.RawMessage(tsaSigningConfig),
				"trusted-root":   tsaRoot,
			}
			tc.change(entry)
			_, err := ParseRoots(rootsWith(t, entry))
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "example-tsa")
		})
	}
}

// A sigstore instance may carry its trusted root too, and then needs no
// TUF repository. A root with no certificate authority does not make a
// sigstore instance.
func TestParseRootsSigstoreInlineTrustedRoot(t *testing.T) {
	t.Parallel()
	entry := func(kind string, trustedRoot json.RawMessage) map[string]any {
		e := map[string]any{"id": "private", "trusted-root": trustedRoot}
		if kind != "" {
			e["kind"] = kind
		}
		return e
	}
	full := trustedRootWith(t, "certificateAuthorities", "tlogs", "ctlogs", "timestampAuthorities")

	for _, kind := range []string{"", "sigstore"} {
		roots, err := ParseRoots(rootsWith(t, entry(kind, full)))
		require.NoError(t, err)
		require.True(t, roots.Roots[0].IsSigstore())
		require.Empty(t, roots.Roots[0].RootData)
		tr, err := roots.Roots[0].TrustedRoot()
		require.NoError(t, err)
		require.Same(t, roots.Roots[0].InlineTrustedRoot, tr)

		_, err = ParseRoots(rootsWith(t, entry(kind, trustedRootWith(t, "timestampAuthorities"))))
		require.ErrorContains(t, err, "must hold a certificate authority")
	}

	_, err := ParseRoots(rootsWith(t, entry("fulcio", full)))
	require.ErrorContains(t, err, `unknown kind "fulcio"`)

	// An entry with neither an embedded TUF root nor a trusted root of
	// its own has nowhere to get one, as before.
	_, err = ParseRoots(rootsWith(t, map[string]any{"id": "private"}))
	require.Error(t, err)
}

// A timestamp authority is not a sigstore instance, wherever it is in
// the file: it is never the default and cannot be asked for as one.
func TestSigstoreInstances(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/roots-tsa-first.json")
	require.NoError(t, err)
	roots, err := ParseRoots(data)
	require.NoError(t, err)
	require.Len(t, roots.Roots, 3)
	require.True(t, roots.Roots[0].IsTSAOnly())

	instances := roots.SigstoreInstances()
	require.Len(t, instances, 2)
	require.Equal(t, "sigstore", instances[0].ID)
	require.Equal(t, "github", instances[1].ID)
	require.Same(t, &roots.Roots[1], instances[0], "the instances are the entries, not copies")

	first, err := roots.SigstoreInstance("")
	require.NoError(t, err)
	require.Equal(t, "sigstore", first.ID)

	github, err := roots.SigstoreInstance("github")
	require.NoError(t, err)
	require.Equal(t, "github", github.ID)

	_, err = roots.SigstoreInstance("example-tsa")
	require.ErrorContains(t, err, `"example-tsa" is not a sigstore instance`)
	_, err = roots.SigstoreInstance("nope")
	require.ErrorContains(t, err, "not found")

	// The trusted root resolved by default is the one of the first
	// sigstore instance.
	tr, err := TrustedRoot(WithRoots(roots))
	require.NoError(t, err)
	require.NotEmpty(t, tr.FulcioCertificateAuthorities())

	// A file of timestamp authorities has no sigstore instance.
	data, err = os.ReadFile("testdata/roots-tsa-only.json")
	require.NoError(t, err)
	only, err := ParseRoots(data)
	require.NoError(t, err)
	require.Empty(t, only.SigstoreInstances())
	_, err = only.SigstoreInstance("")
	require.ErrorContains(t, err, "no sigstore instance")
	_, err = TrustedRoot(WithRoots(only))
	require.ErrorContains(t, err, "no sigstore instance")

	var none *SigstoreRoots
	require.Empty(t, none.SigstoreInstances())
	_, err = none.SigstoreInstance("sigstore")
	require.Error(t, err)
}

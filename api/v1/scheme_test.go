// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFoldScheme(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		in   string
		want string
	}{
		{"opaque", "serviceAccount:releaser@acme.example.com", "serviceaccount:releaser@acme.example.com"},
		{"authority", "HTTPS://Example.com/Path", "https://Example.com/Path"},
		{"rest-keeps-case", "repository:acme/github/Acme-GH/Widgets", "repository:acme/github/Acme-GH/Widgets"},
		{"scheme-chars", "Git+SSH.v2-x:host", "git+ssh.v2-x:host"},
		{"email", "Joe@Example.com", "Joe@Example.com"},
		{"no-colon", "serviceAccount", "serviceAccount"},
		{"starts-with-digit", "1Abc:rest", "1Abc:rest"},
		{"starts-with-colon", ":Abc", ":Abc"},
		{"not-a-scheme", "Some Thing:rest", "Some Thing:rest"},
		{"slash-first", "Path/To:thing", "Path/To:thing"},
		{"empty", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, foldScheme(tt.in))
		})
	}
}

// TestSigstoreIdentitySchemeCase checks that an identity is matched
// whatever the case of its scheme, and that nothing after the scheme is
// matched any looser for it.
func TestSigstoreIdentitySchemeCase(t *testing.T) {
	t.Parallel()
	const (
		issuer = "https://acme.auth.example.com"
		// As Fulcio writes it in the certificate.
		inCert = "serviceaccount:releaser@acme.auth.example.com"
		// As a policy is to read.
		written = "serviceAccount:releaser@acme.auth.example.com"
	)
	signer := &SignatureVerification{
		Identities: []*Identity{{Sigstore: &IdentitySigstore{Issuer: issuer, Identity: inCert}}},
	}
	exactIssuer := &StringMatcher{Kind: &StringMatcher_Exact{Exact: issuer}}
	outer := func(field string, m *StringMatcher) *Identity {
		return &Identity{
			Sigstore: &IdentitySigstore{IssuerMatch: exactIssuer},
			Matchers: []*Matcher{{Field: field, Kind: &Matcher_String_{String_: m}}},
		}
	}
	regexpMode := SigstoreModeRegexp
	sigstore := func(id *IdentitySigstore) *Identity { return &Identity{Sigstore: id} }

	for _, tt := range []struct {
		name     string
		expected *Identity
		matches  bool
	}{
		{"exact", sigstore(&IdentitySigstore{Issuer: issuer, Identity: written}), true},
		{"exact-as-in-the-certificate", sigstore(&IdentitySigstore{Issuer: issuer, Identity: inCert}), true},
		{
			"exact-name-keeps-its-case",
			sigstore(&IdentitySigstore{Issuer: issuer, Identity: "serviceAccount:Releaser@acme.auth.example.com"}),
			false,
		},
		{
			"exact-issuer-keeps-its-case",
			sigstore(&IdentitySigstore{Issuer: "https://Acme.auth.example.com", Identity: written}),
			false,
		},
		{
			"legacy-regexp",
			sigstore(&IdentitySigstore{
				Mode: &regexpMode, Issuer: `https://acme\.auth\.example\.com`,
				Identity: `serviceAccount:[a-z]+@acme\.auth\.example\.com`,
			}),
			true,
		},
		{
			"matcher-exact",
			sigstore(&IdentitySigstore{
				IssuerMatch:   exactIssuer,
				IdentityMatch: &StringMatcher{Kind: &StringMatcher_Exact{Exact: written}},
			}),
			true,
		},
		{
			"matcher-prefix",
			sigstore(&IdentitySigstore{
				IssuerMatch:   exactIssuer,
				IdentityMatch: &StringMatcher{Kind: &StringMatcher_Prefix{Prefix: "serviceAccount:releaser@"}},
			}),
			true,
		},
		{
			"matcher-glob",
			sigstore(&IdentitySigstore{
				IssuerMatch:   exactIssuer,
				IdentityMatch: &StringMatcher{Kind: &StringMatcher_Glob{Glob: "serviceAccount:*@acme.auth.example.com"}},
			}),
			true,
		},
		{
			"matcher-regex",
			sigstore(&IdentitySigstore{
				IssuerMatch:   exactIssuer,
				IdentityMatch: &StringMatcher{Kind: &StringMatcher_Regex{Regex: `serviceAccount:.+@acme\.auth\.example\.com`}},
			}),
			true,
		},
		{
			// A pattern that does not start with a whole scheme is
			// read as written.
			"matcher-regex-alternation-is-not-folded",
			sigstore(&IdentitySigstore{
				IssuerMatch:   exactIssuer,
				IdentityMatch: &StringMatcher{Kind: &StringMatcher_Regex{Regex: `(serviceAccount|user):.+`}},
			}),
			false,
		},
		{
			"outer-identity",
			outer("sigstore.identity", &StringMatcher{Kind: &StringMatcher_Exact{Exact: written}}),
			true,
		},
		{
			"outer-principal",
			outer("principal", &StringMatcher{Kind: &StringMatcher_Exact{Exact: "sigstore::" + issuer + "::" + written}}),
			true,
		},
		{
			"outer-principal-name-keeps-its-case",
			outer("principal", &StringMatcher{
				Kind: &StringMatcher_Exact{Exact: "sigstore::" + issuer + "::serviceAccount:Releaser@acme.auth.example.com"},
			}),
			false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.matches, signer.MatchesIdentity(tt.expected))
		})
	}

	t.Run("from-a-principal", func(t *testing.T) {
		t.Parallel()
		id, err := NewIdentityFromSlug("sigstore::" + issuer + "::" + written)
		require.NoError(t, err)
		require.True(t, signer.MatchesIdentity(id))
		// A principal prints as it was written.
		require.Equal(t, "sigstore::"+issuer+"::"+written, id.Principal())
	})

	t.Run("the-matcher-is-not-modified", func(t *testing.T) {
		t.Parallel()
		m := &StringMatcher{Kind: &StringMatcher_Exact{Exact: written}}
		require.True(t, signer.MatchesIdentity(sigstore(&IdentitySigstore{IssuerMatch: exactIssuer, IdentityMatch: m})))
		require.Equal(t, written, m.GetExact())
	})
}

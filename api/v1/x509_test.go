// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The fingerprint of the key of a root, in its long and short forms, and
// that of another.
const (
	x509TestRoot      = "sha256:b0b56335468561f5bb9fa12d801784a633a572705d34f32b643445dfa8b005d1"
	x509TestRootShort = "b0b56335468561f5bb9fa12d801784a6"
	x509OtherRoot     = "sha256:6526a0bc3ce396d2e47b05c406e0f1233a56fdda55c3526ebef99dd21864cdd6"
)

func TestX509Principal(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		principal string
		root      string
		name      string
	}{
		"dns":   {"x509::" + x509TestRoot + "::dns:github.com", x509TestRoot, "dns:github.com"},
		"email": {"x509::" + x509TestRoot + "::email:alice@example.com", x509TestRoot, "email:alice@example.com"},
		"uri":   {"x509::" + x509TestRoot + "::uri:https://ci.example.com/release", x509TestRoot, "uri:https://ci.example.com/release"},
		"cn":    {"x509::" + x509TestRoot + "::cn:Example Corp Release Signing", x509TestRoot, "cn:Example Corp Release Signing"},
		"short": {"x509::" + x509TestRootShort + "::dns:github.com", x509TestRootShort, "dns:github.com"},
		// Everything after the root is the name, separators included.
		"name with a separator": {"x509::" + x509TestRoot + "::uri:urn:a::b", x509TestRoot, "uri:urn:a::b"},
		"name with parentheses": {"x509::" + x509TestRoot + "::cn:Example (Release)", x509TestRoot, "cn:Example (Release)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id, err := NewIdentityFromPrincipal(tc.principal)
			require.NoError(t, err)
			require.Equal(t, tc.root, id.GetX509().GetRoot())
			require.Equal(t, tc.name, id.GetX509().GetName())
			require.NoError(t, id.Validate())
			require.Equal(t, tc.principal, id.Principal())

			// With no matchers to carry, the spec is the principal.
			require.Equal(t, tc.principal, id.Spec())
			fromSpec, err := NewIdentityFromSpec(tc.principal)
			require.NoError(t, err)
			require.Equal(t, tc.principal, fromSpec.Principal())
		})
	}
}

func TestX509PrincipalErrors(t *testing.T) {
	t.Parallel()
	_, err := NewIdentityFromPrincipal("x509::" + x509TestRoot)
	require.Error(t, err)

	_, err = NewIdentityFromSpec("x509(nameMatch=glob)::" + x509TestRoot + "::dns:*.example.com")
	require.ErrorContains(t, err, "no matcher annotations")
}

func TestX509Validate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		id      *IdentityX509
		wantErr string
	}{
		"long root":       {&IdentityX509{Root: x509TestRoot, Name: "dns:github.com"}, ""},
		"short root":      {&IdentityX509{Root: x509TestRootShort, Name: "dns:github.com"}, ""},
		"uppercase label": {&IdentityX509{Root: strings.ToUpper(x509TestRoot), Name: "dns:github.com"}, ""},
		"ip":              {&IdentityX509{Root: x509TestRoot, Name: "ip:192.0.2.1"}, ""},
		"no root":         {&IdentityX509{Name: "dns:github.com"}, "requires root"},
		"no name":         {&IdentityX509{Root: x509TestRoot}, "requires name"},
		"empty":           {&IdentityX509{}, "requires root"},
		// A root is not named by the legacy id of its key, nor by the
		// fingerprint of another format.
		"legacy root":        {&IdentityX509{Root: "73dc72ff6fc2e7c9", Name: "dns:github.com"}, "is not a fingerprint"},
		"ssh root":           {&IdentityX509{Root: sshTestFingerprint, Name: "dns:github.com"}, "is not a fingerprint"},
		"gpg root":           {&IdentityX509{Root: gpgTestFingerprint, Name: "dns:github.com"}, "is not a fingerprint"},
		"malformed root":     {&IdentityX509{Root: "sha256:abc", Name: "dns:github.com"}, "is not a fingerprint"},
		"hash without label": {&IdentityX509{Root: strings.TrimPrefix(x509TestRoot, "sha256:"), Name: "dns:github.com"}, "is not a fingerprint"},
		"name without kind":  {&IdentityX509{Root: x509TestRoot, Name: "github.com"}, "is not <kind>:<value>"},
		"unknown kind":       {&IdentityX509{Root: x509TestRoot, Name: "host:github.com"}, "is not <kind>:<value>"},
		"uppercase kind":     {&IdentityX509{Root: x509TestRoot, Name: "DNS:github.com"}, "is not <kind>:<value>"},
		"kind without name":  {&IdentityX509{Root: x509TestRoot, Name: "dns:"}, "is not <kind>:<value>"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := (&Identity{X509: tc.id}).Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	// It is one variant like the others: it cannot be set with another.
	err := (&Identity{
		X509:   &IdentityX509{Root: x509TestRoot, Name: "dns:github.com"},
		Spiffe: &IdentitySpiffe{Svid: "spiffe://example.org/workload"},
	}).Validate()
	require.ErrorContains(t, err, "only one type of identity")
}

func TestMatchesX509Identity(t *testing.T) {
	t.Parallel()
	// A certificate with two names yields two identities.
	sv := &SignatureVerification{Identities: []*Identity{
		{X509: &IdentityX509{Root: x509TestRoot, Name: "dns:github.com"}},
		{X509: &IdentityX509{Root: x509TestRoot, Name: "dns:www.github.com"}},
	}}

	for name, tc := range map[string]struct {
		id      *IdentityX509
		matches bool
	}{
		"long root":            {&IdentityX509{Root: x509TestRoot, Name: "dns:github.com"}, true},
		"second name":          {&IdentityX509{Root: x509TestRoot, Name: "dns:www.github.com"}, true},
		"short root":           {&IdentityX509{Root: x509TestRootShort, Name: "dns:github.com"}, true},
		"root in uppercase":    {&IdentityX509{Root: strings.ToUpper(x509TestRoot), Name: "dns:github.com"}, true},
		"another root":         {&IdentityX509{Root: x509OtherRoot, Name: "dns:github.com"}, false},
		"another name":         {&IdentityX509{Root: x509TestRoot, Name: "dns:example.com"}, false},
		"another kind":         {&IdentityX509{Root: x509TestRoot, Name: "cn:github.com"}, false},
		"name in another case": {&IdentityX509{Root: x509TestRoot, Name: "dns:GitHub.com"}, false},
		"no root":              {&IdentityX509{Name: "dns:github.com"}, false},
		"no name":              {&IdentityX509{Root: x509TestRoot}, false},
		"legacy root":          {&IdentityX509{Root: "73dc72ff6fc2e7c9", Name: "dns:github.com"}, false},
		"malformed name":       {&IdentityX509{Root: x509TestRoot, Name: "github.com"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.matches, sv.MatchesX509Identity(tc.id))
			require.Equal(t, tc.matches, sv.MatchesIdentity(&Identity{X509: tc.id}))
		})
	}
}

// A signer certified by an organization's PKI is its own kind of
// identity: it satisfies no sigstore, SPIFFE or key expectation that
// names the same things, and none of them satisfies an X.509 one.
func TestX509IdentityIsItsOwnVariant(t *testing.T) {
	t.Parallel()
	x509SV := &SignatureVerification{Identities: []*Identity{
		{X509: &IdentityX509{Root: x509TestRoot, Name: "email:alice@example.com"}},
		{X509: &IdentityX509{Root: x509TestRoot, Name: "uri:spiffe://example.org/workload"}},
	}}
	exact := func(s string) *StringMatcher { return &StringMatcher{Kind: &StringMatcher_Exact{Exact: s}} }

	require.False(t, x509SV.MatchesIdentity(&Identity{Sigstore: &IdentitySigstore{
		IdentityMatch: exact("alice@example.com"),
	}}))
	require.False(t, x509SV.MatchesIdentity(&Identity{Spiffe: &IdentitySpiffe{
		Svid: "spiffe://example.org/workload",
	}}))
	require.False(t, x509SV.MatchesIdentity(&Identity{Key: &IdentityKey{Id: x509TestRoot}}))

	want := &Identity{X509: &IdentityX509{Root: x509TestRoot, Name: "email:alice@example.com"}}
	for name, sv := range map[string]*SignatureVerification{
		"sigstore": {Identities: []*Identity{{Sigstore: &IdentitySigstore{Identity: "alice@example.com"}}}},
		"spiffe":   {Identities: []*Identity{{Spiffe: &IdentitySpiffe{Svid: "spiffe://example.org/workload"}}}},
		"key":      {Identities: []*Identity{{Key: &IdentityKey{Id: x509TestRoot}}}},
	} {
		require.False(t, sv.MatchesIdentity(want), name)
	}
}

// The outer matchers reach the two fields of an X.509 signer, and its
// principal.
func TestX509OuterMatchers(t *testing.T) {
	t.Parallel()
	sv := &SignatureVerification{Identities: []*Identity{
		{X509: &IdentityX509{Root: x509TestRoot, Name: "email:alice@example.com"}},
	}}
	glob := func(field, pattern string) *Matcher {
		return &Matcher{Field: field, Kind: &Matcher_String_{
			String_: &StringMatcher{Kind: &StringMatcher_Glob{Glob: pattern}},
		}}
	}
	expected := func(matchers ...*Matcher) *Identity {
		return &Identity{
			X509:     &IdentityX509{Root: x509TestRoot, Name: "email:alice@example.com"},
			Matchers: matchers,
		}
	}

	require.True(t, sv.MatchesIdentity(expected(glob("x509.name", "email:*@example.com"))))
	require.True(t, sv.MatchesIdentity(expected(glob("x509.root", "sha256:b0b5*"))))
	require.True(t, sv.MatchesIdentity(expected(glob("principal", "x509::sha256:*::email:alice@example.com"))))
	require.False(t, sv.MatchesIdentity(expected(glob("x509.name", "dns:*"))))
	require.False(t, sv.MatchesIdentity(expected(glob("x509.subject", "*"))))
	require.False(t, sv.MatchesIdentity(expected(glob("spiffe.svid", "*"))))
}

// issueX509 creates a certificate from the template, signed by the
// parent or by itself when there is none, and returns it with its key.
func issueX509(t *testing.T, tpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tpl.NotBefore = time.Now().Add(-time.Minute)
	tpl.NotAfter = time.Now().Add(time.Hour)
	if parent == nil {
		parent, parentKey = tpl, priv
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &priv.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, priv
}

func TestX509Names(t *testing.T) {
	t.Parallel()
	uri, err := url.Parse("https://ci.example.com/release")
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		leaf  *x509.Certificate
		names []string
	}{
		"every kind of name, in the order of the kinds": {
			leaf: &x509.Certificate{
				Subject:        pkix.Name{CommonName: "ignored when there are names"},
				IPAddresses:    []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
				URIs:           []*url.URL{uri},
				EmailAddresses: []string{"alice@example.com"},
				DNSNames:       []string{"example.com", "www.example.com"},
			},
			names: []string{
				"dns:example.com", "dns:www.example.com",
				"email:alice@example.com",
				"uri:https://ci.example.com/release",
				"ip:192.0.2.1", "ip:2001:db8::1",
			},
		},
		"dns names in lowercase, without repeats": {
			leaf:  &x509.Certificate{DNSNames: []string{"Example.COM", "example.com"}},
			names: []string{"dns:example.com"},
		},
		"an email address as the certificate has it": {
			leaf:  &x509.Certificate{EmailAddresses: []string{"Alice@Example.com"}},
			names: []string{"email:Alice@Example.com"},
		},
		"the common name when there is no other": {
			leaf:  &x509.Certificate{Subject: pkix.Name{CommonName: "Example Corp Release Signing", Organization: []string{"Example Corp"}}},
			names: []string{"cn:Example Corp Release Signing"},
		},
		"no name": {
			leaf: &x509.Certificate{Subject: pkix.Name{Organization: []string{"Example Corp"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			leaf, _ := issueX509(t, tc.leaf, nil, nil)
			names := X509Names(leaf)
			require.Equal(t, tc.names, names)
			for _, n := range names {
				require.True(t, isX509Name(n), n)
			}
		})
	}
	require.Empty(t, X509Names(nil))
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/signer/key"
)

// The fingerprints of the ed25519 SSH key fixture of the key package,
// read as a PEM public key. See docs/principals.md.
const (
	longTestFingerprint   = "sha256:15d13a8e584c16142377ce611c33d6ffa1acda7989b3a18c5e9df96dc055f363"
	shortTestFingerprint  = "15d13a8e584c16142377ce611c33d6ff"
	legacyTestFingerprint = "d3461e2c09bc2553"
	gpgTestFingerprint    = "C4DA273F92740E20146741F06F64FADA953783D1"
)

func TestClassifyKeyID(t *testing.T) {
	t.Parallel()
	hash := strings.TrimPrefix(longTestFingerprint, "sha256:")
	sshHash := strings.TrimPrefix(sshTestFingerprint, sshFingerprintPrefix)

	for _, tc := range []struct {
		id   string
		kind keyIDKind
	}{
		{longTestFingerprint, keyIDLong},
		{"SHA256:" + hash, keyIDLong},
		{"Sha256:" + strings.ToUpper(hash), keyIDLong},
		{sshTestFingerprint, keyIDSSH},
		{"sha256:" + sshHash, keyIDSSH},
		{gpgTestFingerprint, keyIDGPG},
		{strings.ToLower(gpgTestFingerprint), keyIDGPG},
		{shortTestFingerprint, keyIDShort},
		{legacyTestFingerprint, keyIDLegacy},

		// A label followed by something of another length, or that is
		// written in neither alphabet, is malformed.
		{"sha256:", keyIDMalformed},
		{"sha256:abc", keyIDMalformed},
		{"sha256:" + hash[:63], keyIDMalformed},
		{"sha256:" + hash + "0", keyIDMalformed},
		{"sha256:" + hash[:63] + "g", keyIDMalformed},
		{"SHA256:" + sshHash[:42], keyIDMalformed},
		{"SHA256:" + sshHash[:42] + "=", keyIDMalformed},
		{"SHA256:" + sshHash[:42] + "-", keyIDMalformed},

		// Without a label, anything but the three known lengths of
		// hexadecimal is an id like any other.
		{"", keyIDOther},
		{"1234abcdef", keyIDOther},
		{hash, keyIDOther},
		{sshHash, keyIDOther},
		{"sha256", keyIDOther},
		{"sha512:" + hash, keyIDOther},
		{shortTestFingerprint[:31] + "g", keyIDOther},
	} {
		require.Equal(t, tc.kind, classifyKeyID(tc.id), "%q", tc.id)
	}
}

// An expected key identity whose id is labeled and not a fingerprint is
// reported, as it can match nothing.
func TestValidateKeyMalformedID(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		key     *IdentityKey
		wantErr string
	}{
		"long":                   {&IdentityKey{Id: longTestFingerprint}, ""},
		"ssh":                    {&IdentityKey{Id: sshTestFingerprint}, ""},
		"short":                  {&IdentityKey{Id: shortTestFingerprint}, ""},
		"legacy":                 {&IdentityKey{Id: legacyTestFingerprint}, ""},
		"other":                  {&IdentityKey{Id: "1234abcdef"}, ""},
		"malformed id":           {&IdentityKey{Id: "sha256:abc"}, `id "sha256:abc" is not a sha256 fingerprint`},
		"malformed signing fp":   {&IdentityKey{Id: gpgTestFingerprint, SigningFingerprint: "SHA256:abc"}, `signing_fingerprint "SHA256:abc" is not a sha256 fingerprint`},
		"well formed signing fp": {&IdentityKey{Id: gpgTestFingerprint, SigningFingerprint: gpgTestFingerprint}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := (&Identity{Key: tc.key}).Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// plainTestKey is the key the test fingerprints are of: the public key
// of the ed25519 SSH key fixture, as a PEM public key.
const plainTestKey = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAIchz9DGDLaE5Yyk/ipR0RmlzXVzUqkR1rwRWdeJFAmA=\n-----END PUBLIC KEY-----\n"

// otherPlainTestKey is another key.
const otherPlainTestKey = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXkyL5IFxz/Hg6DwUy0HBumXcMxt9\nnQSECAK6r262hPwIzjd6LpE7IPlUbwgheE87vU8EUE9tsS02MShFZGo1gg==\n-----END PUBLIC KEY-----\n"

func exactID(id string) *IdentityKey {
	return &IdentityKey{IdMatch: &StringMatcher{Kind: &StringMatcher_Exact{Exact: id}}}
}

// A signer whose key has no fingerprint of its format answers to every
// form of its fingerprint, whichever one it is reported with.
func TestMatchesKeyIdentityFingerprintForms(t *testing.T) {
	t.Parallel()
	hash := strings.TrimPrefix(longTestFingerprint, "sha256:")
	const otherLong = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

	type expectation struct {
		id      *IdentityKey
		matches bool
	}
	for name, tc := range map[string]struct {
		signer *IdentityKey
		cases  map[string]expectation
	}{
		"reported with the legacy id, carrying the key": {
			signer: &IdentityKey{Id: legacyTestFingerprint, Type: "ed25519", Data: plainTestKey},
			cases: map[string]expectation{
				"legacy":             {&IdentityKey{Id: legacyTestFingerprint}, true},
				"short":              {&IdentityKey{Id: shortTestFingerprint}, true},
				"long":               {&IdentityKey{Id: longTestFingerprint}, true},
				"long in uppercase":  {&IdentityKey{Id: strings.ToUpper(longTestFingerprint)}, true},
				"long and type":      {&IdentityKey{Id: longTestFingerprint, Type: "ed25519"}, true},
				"long, wrong type":   {&IdentityKey{Id: longTestFingerprint, Type: "rsassa-pkcs1v15"}, false},
				"hash without label": {&IdentityKey{Id: hash}, false},
				"another long":       {&IdentityKey{Id: otherLong}, false},
				"the key":            {&IdentityKey{Data: plainTestKey}, true},
				"another key":        {&IdentityKey{Data: otherPlainTestKey}, false},
				"long matcher":       {exactID(longTestFingerprint), true},
				"short matcher":      {exactID(shortTestFingerprint), true},
				"legacy matcher":     {exactID(legacyTestFingerprint), true},
				"another matcher":    {exactID(otherLong), false},
			},
		},
		"reported with the long fingerprint, carrying the key": {
			signer: &IdentityKey{Id: longTestFingerprint, Data: plainTestKey},
			cases: map[string]expectation{
				"legacy":  {&IdentityKey{Id: legacyTestFingerprint}, true},
				"short":   {&IdentityKey{Id: shortTestFingerprint}, true},
				"long":    {&IdentityKey{Id: longTestFingerprint}, true},
				"the key": {&IdentityKey{Data: plainTestKey}, true},
			},
		},
		// The short form is the start of the long one. The legacy id
		// cannot be had from either.
		"reported with the long fingerprint alone": {
			signer: &IdentityKey{Id: longTestFingerprint},
			cases: map[string]expectation{
				"legacy": {&IdentityKey{Id: legacyTestFingerprint}, false},
				"short":  {&IdentityKey{Id: shortTestFingerprint}, true},
				"long":   {&IdentityKey{Id: longTestFingerprint}, true},
			},
		},
		"reported with the legacy id alone": {
			signer: &IdentityKey{Id: legacyTestFingerprint},
			cases: map[string]expectation{
				"legacy": {&IdentityKey{Id: legacyTestFingerprint}, true},
				"short":  {&IdentityKey{Id: shortTestFingerprint}, false},
				"long":   {&IdentityKey{Id: longTestFingerprint}, false},
			},
		},
		// Data that is not the key the id names lends the signer no
		// other fingerprint.
		"carrying another key": {
			signer: &IdentityKey{Id: "5be34774cae03891", Data: plainTestKey},
			cases: map[string]expectation{
				"its id":                {&IdentityKey{Id: "5be34774cae03891"}, true},
				"long of the data":      {&IdentityKey{Id: longTestFingerprint}, false},
				"short of the data":     {&IdentityKey{Id: shortTestFingerprint}, false},
				"legacy id of the data": {&IdentityKey{Id: legacyTestFingerprint}, false},
			},
		},
	} {
		for caseName, c := range tc.cases {
			t.Run(name+"/"+caseName, func(t *testing.T) {
				t.Parallel()
				sv := &SignatureVerification{Identities: []*Identity{{Key: tc.signer}}}
				require.Equal(t, c.matches, sv.MatchesKeyIdentity(c.id))
			})
		}
	}
}

// A signer that used an SSH key is named by the fingerprint of the SSH
// key, and also answers to the long and short fingerprints of the key
// under it. It has no legacy id.
func TestMatchesKeyIdentitySSHByStandardFingerprint(t *testing.T) {
	t.Parallel()
	signer := sshSigner(t)
	require.Equal(t, sshTestFingerprint, signer.GetKey().GetId())
	require.NotEmpty(t, signer.GetKey().GetData())
	sv := &SignatureVerification{Identities: []*Identity{signer}}

	for name, tc := range map[string]struct {
		id      *IdentityKey
		matches bool
	}{
		"ssh fingerprint":   {&IdentityKey{Id: sshTestFingerprint}, true},
		"long":              {&IdentityKey{Id: longTestFingerprint}, true},
		"long in uppercase": {&IdentityKey{Id: strings.ToUpper(longTestFingerprint)}, true},
		"short":             {&IdentityKey{Id: shortTestFingerprint}, true},
		"legacy":            {&IdentityKey{Id: legacyTestFingerprint}, false},
		"long matcher":      {exactID(longTestFingerprint), true},
		"another long":      {&IdentityKey{Id: "sha256:845685a53d4e42683ccb8de3acbc1d8ba1913c4daaad034729fe1610818c0129"}, false},
		"the key in pem":    {&IdentityKey{Data: plainTestKey}, true},
		"another key":       {&IdentityKey{Data: otherPlainTestKey}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.matches, sv.MatchesKeyIdentity(tc.id))
		})
	}
}

// The long fingerprint of an SSH signer is computed from the key it
// carries, and only when that is the key its fingerprint names.
func TestMatchesKeyIdentitySSHNeedsItsKey(t *testing.T) {
	t.Parallel()
	for name, signer := range map[string]*IdentityKey{
		"no key":      {Id: sshTestFingerprint},
		"another key": {Id: sshTestFingerprint, Data: otherPlainTestKey},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sv := &SignatureVerification{Identities: []*Identity{{Key: signer}}}
			require.True(t, sv.MatchesKeyIdentity(&IdentityKey{Id: sshTestFingerprint}))
			require.False(t, sv.MatchesKeyIdentity(&IdentityKey{Id: longTestFingerprint}))
			require.False(t, sv.MatchesKeyIdentity(&IdentityKey{Id: shortTestFingerprint}))
		})
	}
}

// Every kind of SSH key answers to the long fingerprint of the key under
// it, and a policy that carries the SSH key finds the same key reported
// as a plain one.
func TestMatchesKeyIdentitySSHKeyKinds(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"ssh-ed25519.pub", "ssh-ecdsa.pub", "ssh-rsa.pub"} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			line, err := os.ReadFile(filepath.Join("..", "..", "key", "testdata", file))
			require.NoError(t, err)
			prov, err := key.NewParser().ParsePublicKeyProvider(line)
			require.NoError(t, err)
			pub, err := prov.PublicKey()
			require.NoError(t, err)
			plain := &key.Public{Key: pub.Key}
			require.Equal(t, keyIDLong, classifyKeyID(plain.Fingerprint()))

			sshSV := &SignatureVerification{Identities: []*Identity{{Key: IdentityKeyFromPublic(pub)}}}
			require.Equal(t, keyIDSSH, classifyKeyID(sshSV.GetIdentities()[0].GetKey().GetId()))
			require.True(t, sshSV.MatchesKeyIdentity(&IdentityKey{Id: plain.Fingerprint()}))
			require.True(t, sshSV.MatchesKeyIdentity(&IdentityKey{Id: plain.ShortFingerprint()}))
			require.False(t, sshSV.MatchesKeyIdentity(&IdentityKey{Id: plain.ID()}))

			plainSV := &SignatureVerification{Identities: []*Identity{{Key: &IdentityKey{Id: plain.Fingerprint()}}}}
			require.True(t, plainSV.MatchesKeyIdentity(&IdentityKey{Data: string(line)}))
		})
	}
}

// A signer that used a GPG key answers to the fingerprints of GPG alone:
// the key it carries is the one that signed, not the one its id names.
func TestMatchesKeyIdentityGPGHasNoOtherForm(t *testing.T) {
	t.Parallel()
	block, err := os.ReadFile(filepath.Join("..", "..", "key", "testdata", "gpg-ecdsa-public.asc"))
	require.NoError(t, err)
	prov, err := key.NewParser().ParsePublicKeyProvider(block)
	require.NoError(t, err)
	pub, err := prov.PublicKey()
	require.NoError(t, err)
	plain := &key.Public{Key: pub.Key}

	signer := IdentityKeyFromPublic(pub)
	require.Equal(t, gpgTestFingerprint, signer.GetId())
	require.NotEmpty(t, signer.GetData())
	sv := &SignatureVerification{Identities: []*Identity{{Key: signer}}}

	require.True(t, sv.MatchesKeyIdentity(&IdentityKey{Id: gpgTestFingerprint}))
	for _, id := range []string{plain.Fingerprint(), plain.ShortFingerprint(), plain.ID()} {
		require.False(t, sv.MatchesKeyIdentity(&IdentityKey{Id: id}), id)
	}
}

// A signer whose key has no fingerprint of its format is reported with
// the long form of its fingerprint, which is what its principal carries.
func TestIdentityKeyFromPublicFingerprint(t *testing.T) {
	t.Parallel()
	pub, err := key.NewParser().ParsePublicKey([]byte(plainTestKey))
	require.NoError(t, err)

	signer := &Identity{Key: IdentityKeyFromPublic(pub)}
	require.Equal(t, longTestFingerprint, signer.GetKey().GetId())

	// It answers to the three forms.
	sv := &SignatureVerification{Identities: []*Identity{signer}}
	for _, id := range []string{longTestFingerprint, shortTestFingerprint, legacyTestFingerprint} {
		require.True(t, sv.MatchesKeyIdentity(&IdentityKey{Id: id}), id)
	}
}

// The principal of a key signer carries the long fingerprint and
// round-trips.
func TestKeyPrincipalFingerprint(t *testing.T) {
	t.Parallel()
	pub, err := key.NewParser().ParsePublicKey([]byte(otherPlainTestKey))
	require.NoError(t, err)
	fingerprint := pub.Fingerprint()
	require.Equal(t, keyIDLong, classifyKeyID(fingerprint))

	signer := &Identity{Key: IdentityKeyFromPublic(pub)}
	principal := signer.Principal()
	require.Equal(t, "key::ecdsa-sha2-nistp256::"+fingerprint, principal)

	parsed, err := NewIdentityFromPrincipal(principal)
	require.NoError(t, err)
	require.Equal(t, fingerprint, parsed.GetKey().GetId())
	require.Equal(t, "ecdsa-sha2-nistp256", parsed.GetKey().GetType())
	require.Equal(t, principal, parsed.Principal())

	spec, err := NewIdentityFromSpec(principal)
	require.NoError(t, err)
	require.Equal(t, principal, spec.Spec())
}

// Normalizing an identity that carries a key names it by the long form
// of its fingerprint.
func TestNormalizeFingerprint(t *testing.T) {
	t.Parallel()
	ik := &IdentityKey{Data: plainTestKey}
	require.NoError(t, ik.Normalize())
	require.Equal(t, longTestFingerprint, ik.GetId())
}

// An expectation that carries the key and no id finds its signer
// whichever form the signer is reported with, the key or no key.
func TestMatchesKeyIdentityByData(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		signer  *IdentityKey
		matches bool
	}{
		"legacy id alone":        {&IdentityKey{Id: legacyTestFingerprint}, true},
		"short fingerprint":      {&IdentityKey{Id: shortTestFingerprint}, true},
		"long fingerprint alone": {&IdentityKey{Id: longTestFingerprint}, true},
		"another legacy id":      {&IdentityKey{Id: "5be34774cae03891"}, false},
		"ssh fingerprint":        {&IdentityKey{Id: sshTestFingerprint}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sv := &SignatureVerification{Identities: []*Identity{{Key: tc.signer}}}
			require.Equal(t, tc.matches, sv.MatchesKeyIdentity(&IdentityKey{Data: plainTestKey}))
		})
	}
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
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

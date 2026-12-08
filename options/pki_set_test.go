// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestPKIVerifySetFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	roots := writeSelfSignedPEM(t, dir, "roots", 2)
	issuing := writeSelfSignedPEM(t, dir, "issuing", 1)

	set := DefaultPKIVerifySet("pki")
	cmd := &cobra.Command{Use: "test"}
	set.AddFlags(cmd)
	require.False(t, set.Active())

	require.NoError(t, cmd.PersistentFlags().Parse([]string{
		"--pki-trusted-certs", roots, "--pki-trusted-certs", issuing, "--pki-require-timestamp",
	}))
	require.True(t, set.Active())
	require.NoError(t, set.Validate())

	// The certificates of every file reach the verifier, read already.
	v, err := set.BuildVerifier()
	require.NoError(t, err)
	require.True(t, v.RequireTimestamp)
	require.Empty(t, v.TrustedCertificatesPath)
	certs, err := v.Certificates()
	require.NoError(t, err)
	require.Len(t, certs, 3)
	require.NotEmpty(t, v.SigstoreRootsData, "the sigstore roots are kept")

	// Requiring code signing is an option of the library, not a flag.
	require.False(t, v.RequireCodeSigning)
	require.Nil(t, cmd.PersistentFlags().Lookup("pki-require-code-signing"))
	var target Verification
	require.NoError(t, WithPKIRequireCodeSigning(true)(&target))
	require.NoError(t, set.ApplyTo(&target))
	require.True(t, target.RequireCodeSigning, "the flags leave it as the program set it")

	// Without a prefix the flags are bare.
	bare := &cobra.Command{Use: "test"}
	DefaultPKIVerifySet("").AddFlags(bare)
	require.NotNil(t, bare.PersistentFlags().Lookup("trusted-certs"))
	require.NotNil(t, bare.PersistentFlags().Lookup("require-timestamp"))
}

func TestPKIVerifySetProgrammaticPEM(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	inline, err := os.ReadFile(writeSelfSignedPEM(t, dir, "inline", 1))
	require.NoError(t, err)

	set := DefaultPKIVerifySet("pki")
	set.TrustedCertificatesPEM = inline
	set.TrustedCertificatePaths = []string{writeSelfSignedPEM(t, dir, "file", 1)}
	require.True(t, set.Active())
	require.NoError(t, set.Validate())

	var target Verification
	require.NoError(t, set.ApplyTo(&target))
	certs, err := target.Certificates()
	require.NoError(t, err)
	require.Len(t, certs, 2)
}

func TestPKIVerifySetValidate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := writeSelfSignedPEM(t, dir, "good", 1)
	emptyFile := filepath.Join(dir, "empty.pem")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0o600))
	junkFile := filepath.Join(dir, "junk.pem")
	require.NoError(t, os.WriteFile(junkFile, []byte("junk"), 0o600))
	keyFile := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(keyFile, []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), 0o600))

	for name, tc := range map[string]struct {
		set  *PKIVerifySet
		want string
	}{
		"nothing to trust": {
			set: &PKIVerifySet{}, want: "pass --pki-trusted-certs",
		},
		"a timestamp required with nothing to trust": {
			set: &PKIVerifySet{RequireTimestamp: true}, want: "--pki-require-timestamp requires --pki-trusted-certs",
		},
		"a file that is not there": {
			set: &PKIVerifySet{TrustedCertificatePaths: []string{filepath.Join(dir, "none.pem")}}, want: "none.pem",
		},
		"an empty file": {
			set: &PKIVerifySet{TrustedCertificatePaths: []string{emptyFile}}, want: "holds no certificate",
		},
		"a file that is not pem": {
			set: &PKIVerifySet{TrustedCertificatePaths: []string{junkFile}}, want: "not PEM",
		},
		"a file with something that is not a certificate": {
			set: &PKIVerifySet{TrustedCertificatePaths: []string{good, keyFile}}, want: "PUBLIC KEY",
		},
		"inline pem that is not pem": {
			set: &PKIVerifySet{TrustedCertificatesPEM: []byte("junk")}, want: "not PEM",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.set.Config().FlagPrefix = "pki"
			require.True(t, tc.set.Active() || name == "nothing to trust")
			require.ErrorContains(t, tc.set.Validate(), tc.want)
			if name != "nothing to trust" && name != "a timestamp required with nothing to trust" {
				var target Verification
				require.Error(t, tc.set.ApplyTo(&target))
				require.Empty(t, target.TrustedCertificatesPEM)
			}
		})
	}

	var nilSet *PKIVerifySet
	require.False(t, nilSet.Active())
	require.Error(t, nilSet.Validate())
	require.Error(t, nilSet.ApplyTo(&Verification{}))
	require.Error(t, DefaultPKIVerifySet("pki").ApplyTo(nil))
	require.Error(t, DefaultPKIVerifySet("pki").ApplyToVerifier(nil))
}

// The bundled set registers the PKI flags, leaves PKI alone when they
// are not used and reports a broken configuration.
func TestVerifierSetPKI(t *testing.T) {
	t.Setenv("SPIFFE_TRUST_BUNDLE", "")
	dir := t.TempDir()

	set := DefaultVerifierSet()
	cmd := &cobra.Command{Use: "test"}
	set.AddFlags(cmd)
	require.NotNil(t, cmd.PersistentFlags().Lookup("pki-trusted-certs"))
	require.NotNil(t, cmd.PersistentFlags().Lookup("pki-require-timestamp"))

	require.False(t, set.PKI.Active())
	require.NoError(t, set.Validate())
	v, err := set.BuildVerifier()
	require.NoError(t, err)
	require.Empty(t, v.TrustedCertificatesPEM)

	set.PKI.TrustedCertificatePaths = []string{writeSelfSignedPEM(t, dir, "roots", 1)}
	require.NoError(t, set.Validate())
	v, err = set.BuildVerifier()
	require.NoError(t, err)
	require.NotEmpty(t, v.TrustedCertificatesPEM)

	set.PKI.TrustedCertificatePaths = nil
	set.PKI.RequireTimestamp = true
	require.ErrorContains(t, set.Validate(), "--pki-require-timestamp requires --pki-trusted-certs")
}

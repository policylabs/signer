// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"bytes"
	"testing"

	"github.com/carabiner-dev/command"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// helpOf returns the help a program with the tiered help installed
// prints for a command that takes the options set.
func helpOf(t *testing.T, set command.OptionsSet, args ...string) string {
	t.Helper()
	root := &cobra.Command{Use: "tool"}
	sub := &cobra.Command{Use: "run", Run: func(*cobra.Command, []string) {}}
	set.AddFlags(sub)
	root.AddCommand(sub)
	command.InstallTieredHelp(root)

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"run"}, args...))
	require.NoError(t, root.Execute())
	return out.String()
}

// The short help of a signing command shows the flags most invocations
// need, and names the groups of the rest.
func TestSignerSetFlagTiers(t *testing.T) {
	t.Parallel()
	help := helpOf(t, DefaultSignerSet(), "--help")
	for _, flag := range []string{"--signing-backend", "--signing-key ", "--signing-cert ", "--sigstore-instance"} {
		require.Contains(t, help, flag)
	}
	for _, flag := range []string{
		"--signing-timestamp", "--signing-key-passphrase-env", "--signing-ssh-namespace",
		"--signing-ssh-agent-key", "--signing-cert-chain",
		"--sigstore-roots", "--sigstore-oidc-client-id", "--sigstore-oidc-redirect-url",
		"--sigstore-oidc-client-secret", "--sigstore-oidc-token-file", "--sigstore-rekor-append",
		"--sigstore-disable-sts", "--sigstore-sts-providers",
		"--spiffe-trust-domain", "--spiffe-socket",
	} {
		require.NotContains(t, help, flag+" ")
	}
	require.Contains(t, help, "11 more flags not shown: keys (4), signing (1), sigstore (4), spiffe (2).")

	// Every flag is there when asked for, and those of a group alone.
	// The OIDC flags are not counted: the bundled set hides them for
	// good (HideOIDCOptions).
	all := helpOf(t, DefaultSignerSet(), "--help-all")
	require.Contains(t, all, "--signing-cert-chain")
	require.Contains(t, all, "--sigstore-rekor-append")
	require.Contains(t, all, "--spiffe-socket")
	require.NotContains(t, all, "not shown")

	keys := helpOf(t, DefaultSignerSet(), "--help-all=keys")
	require.Contains(t, keys, "--signing-cert-chain")
	require.NotContains(t, keys, "--spiffe-socket")
}

func TestVerifierSetFlagTiers(t *testing.T) {
	t.Parallel()
	help := helpOf(t, DefaultVerifierSet(), "--help")
	for _, flag := range []string{"--key", "--pki-trusted-certs"} {
		require.Contains(t, help, flag)
	}
	for _, flag := range []string{
		"--pki-require-timestamp", "--sigstore-roots", "--spiffe-trust-domain",
		"--spiffe-trust-bundle", "--spiffe-path ", "--spiffe-path-regex", "--spiffe-skip-svid-validity",
	} {
		require.NotContains(t, help, flag)
	}
	require.Contains(t, help, "7 more flags not shown: pki (1), sigstore (1), spiffe (5).")
}

// A set built with bare flag names keeps its group.
func TestFlagGroupWithoutPrefix(t *testing.T) {
	t.Parallel()
	help := helpOf(t, DefaultSpiffeVerifySet(""), "--help")
	require.NotContains(t, help, "--trust-bundle")
	require.Contains(t, help, "5 more flags not shown: spiffe (5).")
}

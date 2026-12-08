// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/carabiner-dev/command"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/spf13/cobra"

	"github.com/policylabs/signer/key"
)

// KeysSign is a command.OptionsSet for sign-side private-key configuration.
// It is the sister of upstream carabiner-dev/command/keys.Options
// (which handles verify-side public keys): both let CLI tools wire
// flag-driven key-file paths into their command surface.
//
// When the resolved Signer.Options.Backend is BackendKey, the keys
// produced by KeysSign.ParseSigningKeys feed into Signer.Options.Keys,
// at which point Signer.SignStatement / SignMessage produce DSSE
// envelopes via the key backend.
type KeysSign struct {
	// PrivateKeyPaths are filesystem paths to private signing keys.
	// Bound to --signing-key (repeatable).
	PrivateKeyPaths []string

	// PassphraseEnvVar names an environment variable whose value (when
	// set and non-empty) is used to decrypt encrypted signing keys
	// (encrypted GPG and SSH private keys). Bound to
	// --signing-key-passphrase-env.
	PassphraseEnvVar string

	// SSHNamespace is the namespace of the signatures made with SSH
	// signing keys, a label that says what the signatures are for.
	// Bound to --signing-ssh-namespace. Signing keys of other
	// formats ignore it. When empty, SSH keys sign under
	// key.DefaultSSHNamespace.
	SSHNamespace string

	// SSHAgentKeys names signing keys held by the user's SSH agent.
	// Each entry is the path to the public key (a .pub file) or its
	// SHA-256 fingerprint, as `ssh-add -l` prints it ("SHA256:...").
	// Bound to --signing-ssh-agent-key (repeatable).
	SSHAgentKeys []string

	// SSHAgentSocket is the path of the socket of the SSH agent that
	// holds SSHAgentKeys. It is not bound to a flag. When empty, the
	// SSH_AUTH_SOCK environment variable is used.
	SSHAgentSocket string

	// CertificatePath is the path to the certificate issued to the first
	// signing key. Bound to --signing-cert. When set, bundles produced
	// with the key backend carry the certificate (and the chain below)
	// as verification material instead of a key hint.
	CertificatePath string

	// CertificateChainPaths are paths to the intermediate certificates
	// of CertificatePath, in PEM. Bound to --signing-cert-chain
	// (repeatable); each file may hold several certificates.
	CertificateChainPaths []string

	// extraKeys are programmatically supplied providers (via AddKeys).
	// Returned by ParseSigningKeys ahead of any file-loaded keys.
	extraKeys []key.PrivateKeyProvider

	config *command.OptionsSetConfig
}

var _ command.OptionsSet = (*KeysSign)(nil)

// defaultPassphraseEnvVar is the env-var name a CLI looks at by
// default when an encrypted signing key needs decryption. Callers can
// override on the resulting KeysSign or via the
// --signing-key-passphrase-env flag.
const defaultPassphraseEnvVar = "SIGNING_KEY_PASSPHRASE"

const (
	flagSigningKey              = "signing-key"
	flagSigningKeyPassphraseEnv = "signing-key-passphrase-env"
	flagSigningSSHNamespace     = "signing-ssh-namespace"
	flagSigningSSHAgentKey      = "signing-ssh-agent-key"
	flagSigningCert             = "signing-cert"
	flagSigningCertChain        = "signing-cert-chain"
)

// DefaultKeysSign returns a KeysSign ready to bind flags. The
// passphrase env-var name defaults to SIGNING_KEY_PASSPHRASE; users
// who export that variable get encrypted-key support out of the box,
// users who don't see no behavior change.
func DefaultKeysSign() *KeysSign {
	return &KeysSign{
		PassphraseEnvVar: defaultPassphraseEnvVar,
		SSHNamespace:     key.DefaultSSHNamespace,
	}
}

// Config returns the flag configuration for KeysSign.
func (k *KeysSign) Config() *command.OptionsSetConfig {
	if k.config == nil {
		k.config = &command.OptionsSetConfig{
			Group: groupKeys,
			Flags: map[string]command.FlagConfig{
				flagSigningKey: {
					Short: "K",
					Long:  flagSigningKey,
					Help:  "path to a private signing key file (PEM PKCS#8/PKCS#1/SEC1, OpenPGP or OpenSSH)",
				},
				flagSigningKeyPassphraseEnv: {
					Long: flagSigningKeyPassphraseEnv,
					Help: "envvar to read the signing key passphrase from",
					Tier: command.TierAdvanced,
				},
				flagSigningSSHNamespace: {
					Long: flagSigningSSHNamespace,
					Help: "namespace of the signatures made with SSH signing keys",
					Tier: command.TierAdvanced,
				},
				flagSigningSSHAgentKey: {
					Long: flagSigningSSHAgentKey,
					Help: "signing key held by the SSH agent: path to its public key file or its SHA256 fingerprint",
					Tier: command.TierAdvanced,
				},
				flagSigningCert: {
					Long: flagSigningCert,
					Help: "path to the PEM certificate issued to the signing key, recorded in bundles instead of a key hint",
				},
				flagSigningCertChain: {
					Long: flagSigningCertChain,
					Help: "path to PEM intermediate certificates of the signing certificate (repeatable)",
					Tier: command.TierAdvanced,
				},
			},
		}
	}
	return k.config
}

// AddFlags registers the KeysSign flags on cmd.
func (k *KeysSign) AddFlags(cmd *cobra.Command) {
	cfg := k.Config()
	pf := cmd.PersistentFlags()
	pf.StringSliceVarP(
		&k.PrivateKeyPaths,
		cfg.LongFlag(flagSigningKey),
		cfg.ShortFlag(flagSigningKey),
		k.PrivateKeyPaths,
		cfg.HelpText(flagSigningKey),
	)
	pf.StringVar(
		&k.PassphraseEnvVar,
		cfg.LongFlag(flagSigningKeyPassphraseEnv),
		k.PassphraseEnvVar,
		cfg.HelpText(flagSigningKeyPassphraseEnv),
	)
	pf.StringVar(
		&k.SSHNamespace,
		cfg.LongFlag(flagSigningSSHNamespace),
		k.SSHNamespace,
		cfg.HelpText(flagSigningSSHNamespace),
	)
	pf.StringSliceVar(
		&k.SSHAgentKeys,
		cfg.LongFlag(flagSigningSSHAgentKey),
		k.SSHAgentKeys,
		cfg.HelpText(flagSigningSSHAgentKey),
	)
	pf.StringVar(
		&k.CertificatePath,
		cfg.LongFlag(flagSigningCert),
		k.CertificatePath,
		cfg.HelpText(flagSigningCert),
	)
	pf.StringSliceVar(
		&k.CertificateChainPaths,
		cfg.LongFlag(flagSigningCertChain),
		k.CertificateChainPaths,
		cfg.HelpText(flagSigningCertChain),
	)
	cfg.MarkFlags(cmd)
}

// Validate checks that every configured signing-key path exists. It
// does not parse the key material — that happens lazily in
// ParseSigningKeys so flag-time errors stay cheap and parsing errors
// surface with file context at use time. The SSH agent is not contacted
// either: Validate only checks that there is a socket to reach it at.
func (k *KeysSign) Validate() error {
	var errs []error
	for _, p := range k.PrivateKeyPaths {
		if _, err := os.Stat(p); err != nil {
			errs = append(errs, fmt.Errorf("checking signing key %q: %w", p, err))
		}
	}
	for _, name := range k.SSHAgentKeys {
		if isSSHFingerprint(name) {
			continue
		}
		if _, err := os.Stat(name); err != nil {
			errs = append(errs, fmt.Errorf("checking SSH agent key %q: %w", name, err))
		}
	}
	if len(k.SSHAgentKeys) > 0 && k.sshAgentSocket() == "" {
		errs = append(errs, fmt.Errorf(
			"--%s needs a running SSH agent: %s is not set", flagSigningSSHAgentKey, key.SSHAgentSocketEnv,
		))
	}
	if k.CertificatePath != "" {
		if _, err := os.Stat(k.CertificatePath); err != nil {
			errs = append(errs, fmt.Errorf("checking signing certificate %q: %w", k.CertificatePath, err))
		}
	}
	if k.CertificatePath == "" && len(k.CertificateChainPaths) > 0 {
		errs = append(errs, fmt.Errorf("--%s requires --%s", flagSigningCertChain, flagSigningCert))
	}
	for _, p := range k.CertificateChainPaths {
		if _, err := os.Stat(p); err != nil {
			errs = append(errs, fmt.Errorf("checking certificate chain file %q: %w", p, err))
		}
	}
	return errors.Join(errs...)
}

// AddKeys appends pre-parsed providers. They are returned by
// ParseSigningKeys ahead of any keys loaded from PrivateKeyPaths.
// Useful for tests and for callers that already hold the key material
// and want to feed it to the same plumbing as the file-based keys.
func (k *KeysSign) AddKeys(providers ...key.PrivateKeyProvider) {
	k.extraKeys = append(k.extraKeys, providers...)
}

// BuildSigner returns a *Signer wired for the key backend: Backend
// set to BackendKey and Keys populated from ParseSigningKeys. Errors
// when no keys are configured (a key-backend signer with no keys
// can't sign).
func (k *KeysSign) BuildSigner() (*Signer, error) {
	keys, err := k.ParseSigningKeys()
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("KeysSign.BuildSigner: no signing keys configured")
	}
	chain, err := k.ParseCertificateChain()
	if err != nil {
		return nil, err
	}
	target := DefaultSigner
	target.Backend = BackendKey
	target.Keys = keys
	target.CertificateChain = chain
	return &target, nil
}

// ParseCertificateChain reads the signing certificate and its
// intermediates, leaf first. It returns nil when no certificate is
// configured.
func (k *KeysSign) ParseCertificateChain() ([]*x509.Certificate, error) {
	if k.CertificatePath == "" {
		return nil, nil
	}
	leaf, err := readPEMCertificates(k.CertificatePath)
	if err != nil {
		return nil, fmt.Errorf("reading signing certificate: %w", err)
	}
	if len(leaf) != 1 {
		return nil, fmt.Errorf("signing certificate file %q must hold exactly one certificate, found %d", k.CertificatePath, len(leaf))
	}
	chain := leaf
	for _, p := range k.CertificateChainPaths {
		certs, err := readPEMCertificates(p)
		if err != nil {
			return nil, fmt.Errorf("reading certificate chain: %w", err)
		}
		chain = append(chain, certs...)
	}
	return chain, nil
}

// readPEMCertificates reads every certificate in a PEM file.
func readPEMCertificates(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := cryptoutils.UnmarshalCertificatesFromPEM(data)
	if err != nil {
		return nil, fmt.Errorf("parsing %q: %w", path, err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in %q", path)
	}
	return certs, nil
}

// ParseSigningKeys reads and parses every entry in PrivateKeyPaths
// and returns the resulting providers prepended with AddKeys-supplied
// extras. Encrypted GPG and SSH keys are decrypted using the passphrase
// read from PassphraseEnvVar when set. SSH keys are set to sign under
// SSHNamespace; keys supplied with AddKeys are left as they are.
//
// The keys named in SSHAgentKeys come last. The SSH agent is contacted
// to check that it holds each of them.
func (k *KeysSign) ParseSigningKeys() ([]key.PrivateKeyProvider, error) {
	parser := key.NewParser()

	var fnOpts []key.FnOpt
	if k.PassphraseEnvVar != "" {
		if passphrase := os.Getenv(k.PassphraseEnvVar); passphrase != "" {
			fnOpts = append(fnOpts, key.WithPassphrase(passphrase))
		}
	}

	if k.SSHNamespace != "" {
		fnOpts = append(fnOpts, key.WithSSHNamespace(k.SSHNamespace))
	}

	out := append([]key.PrivateKeyProvider{}, k.extraKeys...)
	for _, p := range k.PrivateKeyPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("reading signing key file %s: %w", p, err)
		}
		provider, err := parser.ParsePrivateKeyProvider(data, fnOpts...)
		if err != nil {
			return nil, fmt.Errorf("parsing signing key %s: %w", p, err)
		}
		out = append(out, provider)
	}

	for _, name := range k.SSHAgentKeys {
		fingerprint, err := sshAgentKeyFingerprint(name)
		if err != nil {
			return nil, err
		}
		agentKey, err := key.SSHAgentKey(k.sshAgentSocket(), fingerprint)
		if err != nil {
			return nil, fmt.Errorf("getting signing key %s from the SSH agent: %w", name, err)
		}
		agentKey.Namespace = k.SSHNamespace
		out = append(out, agentKey)
	}
	return out, nil
}

// configured reports whether any signing key was named, in a file or in
// the SSH agent.
func (k *KeysSign) configured() bool {
	return len(k.PrivateKeyPaths) > 0 || len(k.SSHAgentKeys) > 0
}

// sshAgentSocket returns the path of the socket of the SSH agent.
func (k *KeysSign) sshAgentSocket() string {
	if k.SSHAgentSocket != "" {
		return k.SSHAgentSocket
	}
	return os.Getenv(key.SSHAgentSocketEnv)
}

// sshFingerprintPrefix opens the SHA-256 fingerprints of SSH keys.
const sshFingerprintPrefix = "SHA256:"

// isSSHFingerprint reports whether name is the fingerprint of an SSH
// key and not the path to one.
func isSSHFingerprint(name string) bool {
	return strings.HasPrefix(name, sshFingerprintPrefix)
}

// sshAgentKeyFingerprint returns the fingerprint of the SSH agent key
// called name: name itself when it is a fingerprint, or the fingerprint
// of the public key in the file it points to.
func sshAgentKeyFingerprint(name string) (string, error) {
	if isSSHFingerprint(name) {
		return name, nil
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("reading SSH public key file %s: %w", name, err)
	}
	pub, err := key.ParseSSHPublicKey(data)
	if err != nil {
		return "", fmt.Errorf("reading SSH public key file %s: %w", name, err)
	}
	return pub.Fingerprint(), nil
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/carabiner-dev/command"
	"github.com/spf13/cobra"
)

const (
	flagPKITrustedCerts     = "trusted-certs"
	flagPKIRequireTimestamp = "require-timestamp"
)

// PKIVerifySet carries the flags to verify bundles signed with a key
// that a certificate from an organization's own PKI certifies.
type PKIVerifySet struct {
	// TrustedCertificatePaths are PEM files of the certificates a chain
	// may be validated to: the roots of the PKI, or intermediates
	// trusted as they are. Bound to --<prefix>-trusted-certs.
	TrustedCertificatePaths []string

	// TrustedCertificatesPEM holds trusted certificates supplied by the
	// program. They add to those read from the files.
	TrustedCertificatesPEM []byte

	// RequireTimestamp refuses signatures that carry no trusted
	// timestamp. Bound to --<prefix>-require-timestamp.
	RequireTimestamp bool

	config *command.OptionsSetConfig
}

var _ command.OptionsSet = (*PKIVerifySet)(nil)

// DefaultPKIVerifySet builds a PKIVerifySet with the flag prefix
// applied. An empty prefix produces bare flag names.
func DefaultPKIVerifySet(flagPrefix string) *PKIVerifySet {
	s := &PKIVerifySet{}
	s.Config().FlagPrefix = flagPrefix
	return s
}

// Config returns the flag configuration of the set.
func (s *PKIVerifySet) Config() *command.OptionsSetConfig {
	if s.config == nil {
		s.config = &command.OptionsSetConfig{
			Group: groupPKI,
			Flags: map[string]command.FlagConfig{
				flagPKITrustedCerts: {
					Long: flagPKITrustedCerts,
					Help: "path to a PEM file of certificates to trust when verifying signatures made with a PKI certificate: roots, or intermediates to trust as they are (repeatable)",
				},
				flagPKIRequireTimestamp: {
					Long: flagPKIRequireTimestamp,
					Help: "refuse signatures made with a PKI certificate that carry no trusted timestamp",
					Tier: command.TierAdvanced,
				},
			},
		}
	}
	return s.config
}

// AddFlags registers the flags of the set.
func (s *PKIVerifySet) AddFlags(cmd *cobra.Command) {
	cfg := s.Config()
	pf := cmd.PersistentFlags()
	pf.StringSliceVar(
		&s.TrustedCertificatePaths, cfg.LongFlag(flagPKITrustedCerts),
		s.TrustedCertificatePaths, cfg.HelpText(flagPKITrustedCerts),
	)
	pf.BoolVar(
		&s.RequireTimestamp, cfg.LongFlag(flagPKIRequireTimestamp),
		s.RequireTimestamp, cfg.HelpText(flagPKIRequireTimestamp),
	)
	cfg.MarkFlags(cmd)
}

// Active reports whether the user configured PKI verification: trusted
// certificates from a flag or from the program. Asking to require a
// timestamp also makes the set active, so that asking for it without
// trusting any certificate is reported and not ignored.
func (s *PKIVerifySet) Active() bool {
	if s == nil {
		return false
	}
	return len(s.TrustedCertificatePaths) > 0 || len(s.TrustedCertificatesPEM) > 0 || s.RequireTimestamp
}

// Validate checks that there are certificates to trust and that every
// source of them holds certificates and nothing else.
func (s *PKIVerifySet) Validate() error {
	if s == nil {
		return errors.New("PKIVerifySet: nil; construct via DefaultPKIVerifySet")
	}
	cfg := s.Config()
	if len(s.TrustedCertificatePaths) == 0 && len(s.TrustedCertificatesPEM) == 0 {
		if s.RequireTimestamp {
			return fmt.Errorf(
				"--%s requires --%s", cfg.LongFlag(flagPKIRequireTimestamp), cfg.LongFlag(flagPKITrustedCerts),
			)
		}
		return fmt.Errorf("no PKI certificates to trust (pass --%s)", cfg.LongFlag(flagPKITrustedCerts))
	}
	_, err := s.trustedPEM()
	return err
}

// trustedPEM returns the trusted certificates of every source in one
// PEM document, after checking each source.
func (s *PKIVerifySet) trustedPEM() ([]byte, error) {
	var (
		out  bytes.Buffer
		errs []error
	)
	add := func(source string, data []byte) {
		certs, err := ParsePEMCertificates(data)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("reading trusted certificates from %s: %w", source, err))
		case len(certs) == 0:
			errs = append(errs, fmt.Errorf("%s holds no certificate", source))
		default:
			out.Write(bytes.TrimSpace(data))
			out.WriteByte('\n')
		}
	}
	if len(s.TrustedCertificatesPEM) > 0 {
		add("the configured PEM", s.TrustedCertificatesPEM)
	}
	for _, path := range s.TrustedCertificatePaths {
		data, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("reading trusted certificates: %w", err))
			continue
		}
		add(fmt.Sprintf("%q", path), data)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ApplyTo sets the PKI verification options from the set: the
// certificates of every source, read now, and whether a timestamp is
// required.
func (s *PKIVerifySet) ApplyTo(target *Verification) error {
	if s == nil {
		return errors.New("PKIVerifySet: nil; construct via DefaultPKIVerifySet")
	}
	if target == nil {
		return errors.New("ApplyTo: target is nil")
	}
	trusted, err := s.trustedPEM()
	if err != nil {
		return err
	}
	target.TrustedCertificatesPEM = trusted
	target.TrustedCertificatesPath = ""
	target.RequireTimestamp = s.RequireTimestamp
	return nil
}

// ApplyToVerifier sets the PKI verification options of a verifier.
func (s *PKIVerifySet) ApplyToVerifier(target *Verifier) error {
	if target == nil {
		return errors.New("PKIVerifySet.ApplyToVerifier: target is nil")
	}
	return s.ApplyTo(&target.Verification)
}

// BuildVerifier returns the options of a verifier that trusts the
// certificates of the set, starting from DefaultVerifier.
func (s *PKIVerifySet) BuildVerifier() (*Verifier, error) {
	target := DefaultVerifier
	if err := s.ApplyToVerifier(&target); err != nil {
		return nil, err
	}
	return &target, nil
}

// ParsePEMCertificates reads the certificates of a PEM document. A
// block that is not a certificate is refused: a file of trusted
// certificates that holds something else is not what its owner thinks
// it is.
func ParsePEMCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(data)) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("data is not PEM")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected %q block: only certificates are expected", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

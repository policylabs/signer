// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package sigstore

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/sigstore/sigstore-go/pkg/root"
)

//go:embed sigstore-roots.json
var DefaultRoots []byte

//go:embed roots
var rootFiles embed.FS

// readEmbeddedRoot reads the embedded TUF bootstrap root data for an ID
func readEmbeddedRoot(id string) ([]byte, error) {
	return rootFiles.ReadFile(fmt.Sprintf("roots/%s.json", id))
}

// readEmbeddedTrustedRoot reads the embedded sigstore trusted_root.json for an
// ID. Unlike readEmbeddedRoot (which returns the TUF bootstrap root), this
// returns the resolved trust material consumed by TrustedRoot. Note that some
// instances may not ship their embedded trusted root
func readEmbeddedTrustedRoot(id string) ([]byte, error) {
	return rootFiles.ReadFile(fmt.Sprintf("roots/%s.trusted_root.json", id))
}

type CaCertMatcher func()

type SigstoreRoots struct {
	Roots []InstanceConfig `json:"roots"`
}

// InstanceConfig is an entry of the roots file. The entry is of this
// package's own making; two of its values are sigstore's formats and
// are read as sigstore defines them: "signing-config", a signing
// config, and "trusted-root", a trusted root.
//
// An entry is one of two kinds.
//
// A sigstore instance ("kind": "sigstore", or no kind) verifies sigstore
// bundles. Its trusted root comes from its TUF repository, or from the
// entry itself when it has a "trusted-root", which must then hold at
// least one Fulcio certificate authority.
//
// A timestamp authority alone ("kind": "tsa") is trusted for its
// timestamps and nothing else. It must carry its trusted root in the
// entry, holding timestamp authorities only: no certificate authority
// and no transparency log. It has no TUF repository, no OIDC or
// verifier configuration and does not append to Rekor. Its signing
// config, if it has one, names timestamp authorities only.
type InstanceConfig struct {
	IssuerOrg        string          `json:"issuer-org"`
	SigningConfigRaw json.RawMessage `json:"signing-config"`

	// TrustedRootRaw is the trusted root of the entry, in sigstore's
	// trusted root format. See Instance.InlineTrustedRoot.
	TrustedRootRaw json.RawMessage `json:"trusted-root,omitempty"`
	Instance
}

// SigstoreInstances returns the entries that are sigstore instances, in
// file order. They are the only entries sigstore bundles are verified
// against and the only ones to sign with: a timestamp authority alone is
// never among them.
func (r *SigstoreRoots) SigstoreInstances() []*InstanceConfig {
	if r == nil {
		return nil
	}
	instances := make([]*InstanceConfig, 0, len(r.Roots))
	for i := range r.Roots {
		if r.Roots[i].IsSigstore() {
			instances = append(instances, &r.Roots[i])
		}
	}
	return instances
}

// SigstoreInstance returns the sigstore instance with the id, or the
// first in file order when the id is empty. An entry that is not a
// sigstore instance is not found by its id: it is reported as what it
// is.
func (r *SigstoreRoots) SigstoreInstance(id string) (*InstanceConfig, error) {
	if id == "" {
		instances := r.SigstoreInstances()
		if len(instances) == 0 {
			return nil, errors.New("no sigstore instance in roots configuration")
		}
		return instances[0], nil
	}
	if r != nil {
		for i := range r.Roots {
			if r.Roots[i].ID != id {
				continue
			}
			if !r.Roots[i].IsSigstore() {
				return nil, fmt.Errorf(
					"roots entry %q is not a sigstore instance (kind %q)", id, r.Roots[i].EffectiveKind(),
				)
			}
			return &r.Roots[i], nil
		}
	}
	return nil, fmt.Errorf("sigstore instance %q not found in roots configuration", id)
}

// ParseRootsFile parses a sigstore roots file
func ParseRootsFile(path string) (*SigstoreRoots, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening roots file: %w", err)
	}
	return ParseRoots(data)
}

// ParseRoots parses a roots file
func ParseRoots(data []byte) (*SigstoreRoots, error) {
	roots := &SigstoreRoots{}

	//nolint:musttag
	if err := json.Unmarshal(data, roots); err != nil {
		return nil, fmt.Errorf("unmarshaling sigstore roots: %w", err)
	}

	// Parse the trusted root of the entries that carry one.
	for i := range roots.Roots {
		if len(roots.Roots[i].TrustedRootRaw) == 0 {
			continue
		}
		tr, err := root.NewTrustedRootFromJSON(roots.Roots[i].TrustedRootRaw)
		if err != nil {
			return nil, fmt.Errorf("parsing trusted root of %q: %w", roots.Roots[i].ID, err)
		}
		roots.Roots[i].InlineTrustedRoot = tr
	}

	for i := range roots.Roots {
		// An entry that carries its trusted root has no TUF repository
		// to bootstrap.
		if len(roots.Roots[i].RootData) > 0 || roots.Roots[i].InlineTrustedRoot != nil || roots.Roots[i].IsTSAOnly() {
			continue
		}
		data, err := readEmbeddedRoot(roots.Roots[i].ID)
		if err != nil {
			return nil, fmt.Errorf("reading root data for %q: %w", roots.Roots[i].ID, err)
		}
		roots.Roots[i].RootData = data
	}

	// Parse the official signing config for each root.
	for i := range roots.Roots {
		if len(roots.Roots[i].SigningConfigRaw) == 0 {
			continue
		}

		sc, err := root.NewSigningConfigFromJSON(roots.Roots[i].SigningConfigRaw)
		if err != nil {
			return nil, fmt.Errorf("parsing signing config for %q: %w", roots.Roots[i].ID, err)
		}
		roots.Roots[i].SigningConfig = sc
	}

	for i := range roots.Roots {
		if err := roots.Roots[i].validateKind(); err != nil {
			return nil, fmt.Errorf("roots entry %q: %w", roots.Roots[i].ID, err)
		}
	}

	return roots, nil
}

// validateKind checks that the entry is what its kind says. See
// InstanceConfig for the rules.
func (c *InstanceConfig) validateKind() error {
	tr := c.InlineTrustedRoot
	switch c.EffectiveKind() {
	case KindSigstore:
		if tr != nil && len(tr.FulcioCertificateAuthorities()) == 0 {
			return errors.New("the trusted root of a sigstore instance must hold a certificate authority (a timestamp authority alone is \"kind\": \"tsa\")")
		}
		return nil

	case KindTSA:
		var errs []error
		if tr == nil {
			errs = append(errs, errors.New("a timestamp authority must carry its trusted root (\"trusted-root\")"))
		} else {
			if len(tr.TimestampingAuthorities()) == 0 {
				errs = append(errs, errors.New("the trusted root holds no timestamp authority"))
			}
			if len(tr.FulcioCertificateAuthorities()) > 0 {
				errs = append(errs, errors.New("the trusted root of a timestamp authority must not hold certificate authorities"))
			}
			if len(tr.RekorLogs()) > 0 || len(tr.CTLogs()) > 0 {
				errs = append(errs, errors.New("the trusted root of a timestamp authority must not hold transparency logs"))
			}
		}
		if c.TufRootURL != "" || c.TufRootPath != "" || len(c.RootData) > 0 {
			errs = append(errs, errors.New("a timestamp authority has no TUF repository"))
		}
		if c.OIDCConfig != (OIDCConfig{}) {
			errs = append(errs, errors.New("a timestamp authority has no OIDC configuration"))
		}
		if c.VerifierConfig != (VerifierConfig{}) {
			errs = append(errs, errors.New("a timestamp authority has no verifier configuration"))
		}
		if c.AppendToRekor {
			errs = append(errs, errors.New("a timestamp authority does not append to Rekor"))
		}
		if sc := c.SigningConfig; sc != nil {
			if len(sc.FulcioCertificateAuthorityURLs()) > 0 || len(sc.OIDCProviderURLs()) > 0 || len(sc.RekorLogURLs()) > 0 {
				errs = append(errs, errors.New("the signing config of a timestamp authority must name timestamp authorities only"))
			}
		}
		return errors.Join(errs...)

	default:
		return fmt.Errorf("unknown kind %q (expected %q or %q)", c.Kind, KindSigstore, KindTSA)
	}
}

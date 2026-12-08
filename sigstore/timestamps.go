// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package sigstore

import (
	"errors"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// timestampTrust is trusted material that holds timestamp authorities
// and nothing else. It is what validates a timestamp: whoever is given
// it cannot take a certificate authority or a transparency log from it.
type timestampTrust struct {
	root.BaseTrustedMaterial
	authorities []root.TimestampingAuthority
}

func (t *timestampTrust) TimestampingAuthorities() []root.TimestampingAuthority {
	return t.authorities
}

// TimestampTrust returns the trusted material to validate RFC 3161
// timestamps with: the timestamp authorities of every entry of the
// roots file, whatever its kind and wherever it is in the file. A
// timestamp from any of them is trusted, and taking an entry out of the
// file is what stops trusting its authority.
//
// The material holds timestamp authorities only. It returns nil
// material, and no error, when no entry has one.
//
// The trusted root of every entry is resolved, which may reach its TUF
// repository. An entry whose root cannot be resolved is an error, and
// no material is returned: a timestamp of its authority would otherwise
// be taken for one that does not verify.
func (r *SigstoreRoots) TimestampTrust(opts ...TrustedRootOptFn) (root.TrustedMaterial, error) {
	if r == nil {
		return nil, nil //nolint:nilnil // no roots, no material
	}
	trust := &timestampTrust{}
	for i := range r.Roots {
		tr, err := r.Roots[i].TrustedRoot(opts...)
		if err != nil {
			return nil, fmt.Errorf("resolving trusted root of %q: %w", r.Roots[i].ID, err)
		}
		trust.authorities = append(trust.authorities, tr.TimestampingAuthorities()...)
	}
	if len(trust.authorities) == 0 {
		return nil, nil //nolint:nilnil // no authority in the file, no material
	}
	return trust, nil
}

// TimestampSigningConfig returns a signing config that names the
// timestamp authorities to ask for the timestamp of a signature, and
// nothing else: those of the first entry of the roots file that names
// any, whatever its kind. The order of the file decides, so an
// authority of one's own is asked by putting its entry ahead of the
// others.
//
// The Fulcio, OIDC and Rekor endpoints of the entry are left out, so
// the config only ever contributes timestamping. It is for the signers
// that have no sigstore instance of their own to take the authority
// from, such as SPIFFE.
func (r *SigstoreRoots) TimestampSigningConfig() (*root.SigningConfig, error) {
	if r != nil {
		for i := range r.Roots {
			src := r.Roots[i].SigningConfig
			if src == nil || len(src.TimestampAuthorityURLs()) == 0 {
				continue
			}
			return root.NewSigningConfig(
				root.SigningConfigMediaType02,
				nil, // no Fulcio
				nil, // no OIDC
				nil, // no Rekor
				root.ServiceConfiguration{},
				src.TimestampAuthorityURLs(),
				src.TimestampAuthorityURLsConfig(),
			)
		}
	}
	return nil, errors.New("no entry of the roots configuration names a timestamp authority to ask")
}

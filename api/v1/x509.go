// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The kinds of name an X.509 identity carries: those of the subject
// alternative names of a certificate, and the common name of its
// subject, which names a certificate that has none.
const (
	X509NameDNS   = "dns"
	X509NameEmail = "email"
	X509NameURI   = "uri"
	X509NameIP    = "ip"
	X509NameCN    = "cn"
)

var x509NameKinds = []string{X509NameDNS, X509NameEmail, X509NameURI, X509NameIP, X509NameCN}

// isX509Name reports whether name is the name of an X.509 identity:
// "<kind>:<value>" with a known kind and a value.
func isX509Name(name string) bool {
	kind, value, found := strings.Cut(name, ":")
	return found && value != "" && slices.Contains(x509NameKinds, kind)
}

// isX509Root reports whether root is a fingerprint a root may be named
// by: the long or the short form. The legacy id of a key is not one, as
// it is too short to tell a root from one made to look like it.
func isX509Root(root string) bool {
	switch classifyKeyID(root) {
	case keyIDLong, keyIDShort:
		return true
	case keyIDOther, keyIDLegacy, keyIDSSH, keyIDGPG, keyIDMalformed:
		return false
	}
	return false
}

func validateX509(x *IdentityX509) []error {
	var errs []error
	switch root := x.GetRoot(); {
	case root == "":
		errs = append(errs, errors.New("x509 identity requires root"))
	case !isX509Root(root):
		errs = append(errs, fmt.Errorf(
			"x509 root %q is not a fingerprint (\"sha256:\" and 64 hex characters, or the first 32 of them)", root,
		))
	}
	if name := x.GetName(); name == "" {
		errs = append(errs, errors.New("x509 identity requires name"))
	} else if !isX509Name(name) {
		errs = append(errs, fmt.Errorf(
			"x509 name %q is not <kind>:<value> with a kind of %s", name, joinOr(x509NameKinds),
		))
	}
	return errs
}

// MatchesX509Identity returns true if one of the verified signers is the
// X.509 identity: a certificate that carries the name, validated to the
// root. Matching rules:
//
//   - Root (required): the fingerprint of the key of the root. The
//     expectation may give it in its long or its short form; it is
//     compared without regard to case.
//   - Name (required): compared exactly, kind included.
//
// An expectation that lacks either, or whose root or name is malformed,
// matches nothing.
func (sv *SignatureVerification) MatchesX509Identity(id *IdentityX509) bool {
	check, ok := x509Check(id)
	if !ok {
		return false
	}
	return slices.ContainsFunc(sv.GetIdentities(), check)
}

// x509Check builds a per-signer check from an expected X.509 identity.
func x509Check(id *IdentityX509) (func(*Identity) bool, bool) {
	root := strings.TrimSpace(id.GetRoot())
	name := id.GetName()
	if !isX509Root(root) {
		return nil, false
	}
	if !isX509Name(name) {
		return nil, false
	}

	return func(signer *Identity) bool {
		sx := signer.GetX509()
		if sx == nil {
			return false
		}
		// The forms of the root of the signer: a long fingerprint also
		// answers to its short form.
		forms := keyIDForms(sx.GetRoot(), "")
		if !slices.ContainsFunc(forms, func(form string) bool { return keyIDsEqual(root, form) }) {
			return false
		}
		return sx.GetName() == name
	}, true
}

// X509Names returns the names an X.509 identity may carry for a
// certificate, each with its kind, in the order of the kinds and without
// repeats.
//
// The names are the subject alternative names of the certificate: its
// DNS names, in lowercase, as they compare without regard to case; its
// email addresses, URIs and IP addresses as the certificate has them. A
// certificate with none of them is named by the common name of its
// subject, and one without that has no name.
//
// These are what the certificate says, not who signed: a name only
// identifies a signer under the root its chain was validated to.
func X509Names(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	var names []string
	add := func(kind, value string) {
		if value == "" {
			return
		}
		if name := kind + ":" + value; !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, dns := range leaf.DNSNames {
		add(X509NameDNS, strings.ToLower(dns))
	}
	for _, email := range leaf.EmailAddresses {
		add(X509NameEmail, email)
	}
	for _, uri := range leaf.URIs {
		if uri != nil {
			add(X509NameURI, uri.String())
		}
	}
	for _, ip := range leaf.IPAddresses {
		add(X509NameIP, ip.String())
	}
	if len(names) == 0 {
		add(X509NameCN, leaf.Subject.CommonName)
	}
	return names
}

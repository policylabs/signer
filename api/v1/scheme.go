// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"strings"

	"google.golang.org/protobuf/proto"
)

// foldScheme returns s with its URI scheme in lower case, when it starts
// with one. A scheme has no case (RFC 3986, section 3.1) and a
// certificate authority may rewrite it: Fulcio writes a certificate's
// identity with the scheme in lower case whatever the token said. The
// rest of the string is returned as it is, and so is a string that
// starts with no scheme, like an email address.
func foldScheme(s string) string {
	end := schemeEnd(s)
	if end < 0 {
		return s
	}
	return strings.ToLower(s[:end]) + s[end:]
}

// schemeEnd returns the index of the colon that ends the scheme s
// starts with, or -1 when it starts with none. A scheme is a letter
// followed by letters, digits, "+", "-" or "." (RFC 3986).
func schemeEnd(s string) int {
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		case i > 0 && c == ':':
			return i
		default:
			return -1
		}
	}
	return -1
}

// foldSchemeMatcher returns a matcher that reads its pattern with the
// scheme in lower case, to compare with a value foldScheme went over.
// Only a pattern that starts with a whole scheme is changed: there the
// characters before the colon stand for themselves in a prefix, a glob
// and a regular expression alike. The matcher handed in is not modified.
func foldSchemeMatcher(m *StringMatcher) *StringMatcher {
	if m == nil {
		return nil
	}
	var pattern string
	switch kind := m.GetKind().(type) {
	case *StringMatcher_Exact:
		pattern = kind.Exact
	case *StringMatcher_Regex:
		pattern = kind.Regex
	case *StringMatcher_Prefix:
		pattern = kind.Prefix
	case *StringMatcher_Glob:
		pattern = kind.Glob
	default:
		return m
	}
	folded := foldScheme(pattern)
	if folded == pattern {
		return m
	}
	out, ok := proto.Clone(m).(*StringMatcher)
	if !ok {
		return m
	}
	switch kind := out.GetKind().(type) {
	case *StringMatcher_Exact:
		kind.Exact = folded
	case *StringMatcher_Regex:
		kind.Regex = folded
	case *StringMatcher_Prefix:
		kind.Prefix = folded
	case *StringMatcher_Glob:
		kind.Glob = folded
	}
	return out
}

// foldPrincipalScheme folds the scheme of the identity a sigstore
// principal names (sigstore::<issuer>::<identity>). Any other string is
// returned as it is.
func foldPrincipalScheme(s string) string {
	parts := strings.SplitN(s, "::", 3)
	if len(parts) != 3 || parts[0] != identityTypeSigstore {
		return s
	}
	return parts[0] + "::" + parts[1] + "::" + foldScheme(parts[2])
}

// fieldPrincipal is the field of an outer matcher that names the
// signer's principal, whatever its variant.
const fieldPrincipal = "principal"

// foldPrincipalMatcher returns a matcher that reads the principal it
// names exactly with the scheme of its identity in lower case. Patterns
// are left as written: the identity is not at their start. The matcher
// handed in is not modified.
func foldPrincipalMatcher(m *StringMatcher) *StringMatcher {
	kind, ok := m.GetKind().(*StringMatcher_Exact)
	if !ok {
		return m
	}
	folded := foldPrincipalScheme(kind.Exact)
	if folded == kind.Exact {
		return m
	}
	out, ok := proto.Clone(m).(*StringMatcher)
	if !ok {
		return m
	}
	out.Kind = &StringMatcher_Exact{Exact: folded}
	return out
}

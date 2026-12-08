// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/policylabs/signer/key"
)

// keyIDKind is the kind of fingerprint a key id is. Nothing in an id
// says it: its shape does. See docs/principals.md.
type keyIDKind int

const (
	// keyIDOther is an id of no known shape. It is compared as written,
	// without regard to case.
	keyIDOther keyIDKind = iota

	// keyIDLong is the hash of the standard encoding of a key: the
	// algorithm label and the hash in hexadecimal.
	keyIDLong

	// keyIDShort is the first 32 hexadecimal characters of the long
	// SHA-256 fingerprint.
	keyIDShort

	// keyIDLegacy is the 16 hexadecimal characters older versions
	// computed for a key.
	keyIDLegacy

	// keyIDSSH is the fingerprint of an SSH key: the algorithm label and
	// the hash in unpadded base64.
	keyIDSSH

	// keyIDGPG is the fingerprint of a GPG key in hexadecimal.
	keyIDGPG

	// keyIDMalformed is an id that carries an algorithm label and
	// something that is not a hash of that algorithm.
	keyIDMalformed
)

const (
	// keyIDLabel names the hash algorithm of a labeled key id. It is
	// recognized in any case: OpenSSH writes it in uppercase.
	keyIDLabel = "sha256:"

	// A SHA-256 hash is 64 characters in hexadecimal and 43 in unpadded
	// base64, which is what tells a long fingerprint from an SSH one.
	keyIDLongLen = 64
	keyIDSSHLen  = 43

	keyIDGPGLen    = 40
	keyIDShortLen  = 32
	keyIDLegacyLen = 16
)

// splitKeyID separates the algorithm label of a key id from what
// follows it. An id without a label is returned whole.
func splitKeyID(id string) (value string, labeled bool) {
	if len(id) >= len(keyIDLabel) && strings.EqualFold(id[:len(keyIDLabel)], keyIDLabel) {
		return id[len(keyIDLabel):], true
	}
	return id, false
}

// classifyKeyID tells which kind of fingerprint a key id is.
func classifyKeyID(id string) keyIDKind {
	value, labeled := splitKeyID(id)
	if labeled {
		switch {
		case len(value) == keyIDLongLen && isHex(value):
			return keyIDLong
		case len(value) == keyIDSSHLen && isRawBase64(value):
			return keyIDSSH
		default:
			return keyIDMalformed
		}
	}
	if !isHex(value) {
		return keyIDOther
	}
	switch len(value) {
	case keyIDGPGLen:
		return keyIDGPG
	case keyIDShortLen:
		return keyIDShort
	case keyIDLegacyLen:
		return keyIDLegacy
	default:
		return keyIDOther
	}
}

// keyIDsEqual compares two key ids or fingerprints.
//
// Most ids are hexadecimal (a long, short or legacy fingerprint, a GPG
// one) and compare without regard to case. SSH fingerprints are base64,
// where case carries information, so the hash of one is compared
// exactly. The algorithm label only names the algorithm and compares in
// any case. A malformed id equals nothing, itself included.
func keyIDsEqual(a, b string) bool {
	kindA, kindB := classifyKeyID(a), classifyKeyID(b)
	if kindA == keyIDMalformed || kindB == keyIDMalformed {
		return false
	}
	if kindA == keyIDSSH || kindB == keyIDSSH {
		if kindA != kindB {
			return false
		}
		valueA, _ := splitKeyID(a)
		valueB, _ := splitKeyID(b)
		return valueA == valueB
	}
	return strings.EqualFold(a, b)
}

// keySignerIDs returns the ids a verified key signer answers to: its
// signing fingerprint and every form of its id.
func keySignerIDs(signer *IdentityKey) []string {
	ids := keyIDForms(signer.GetId(), signer.GetData())
	if fp := strings.TrimSpace(signer.GetSigningFingerprint()); fp != "" && !slices.Contains(ids, fp) {
		ids = append(ids, fp)
	}
	return ids
}

// keyIDForms returns the forms of the fingerprint a key id is one of,
// the id first. A key that has no fingerprint of its format is named by
// the long, short and legacy forms of its fingerprint.
//
// A long fingerprint gives its short form. The rest (the long form of a
// legacy id, the legacy id of a fingerprint) cannot be derived from an
// id and is computed from the key in data, when data holds the key the
// id names.
//
// The fingerprint of an SSH key also stands for the long and short
// fingerprints of the key under it, when data holds that key: an SSH key
// is one key, so its standard encoding names the same key. It has no
// legacy id. The fingerprint of a GPG key has no other form: it names
// the primary key and covers more than key material, where the key a
// signer carries is the one that signed, which may be a subkey.
func keyIDForms(id, data string) []string {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	ids := make([]string, 0, 4)
	add := func(candidates ...string) {
		for _, c := range candidates {
			if c != "" && !slices.Contains(ids, c) {
				ids = append(ids, c)
			}
		}
	}
	add(id)

	kind := classifyKeyID(id)
	switch kind {
	case keyIDGPG, keyIDMalformed:
		return ids
	case keyIDLong:
		hash, _ := splitKeyID(id)
		add(strings.ToLower(hash[:keyIDShortLen]))
	case keyIDOther, keyIDShort, keyIDLegacy, keyIDSSH:
	}

	if data == "" {
		return ids
	}
	provider, err := key.NewParser().ParsePublicKeyProvider([]byte(data))
	if err != nil {
		return ids
	}
	pub, err := provider.PublicKey()
	if err != nil {
		return ids
	}
	// The fingerprints of the standard encoding of the key, whatever
	// format data holds it in.
	plain := &key.Public{Key: pub.Key}

	if kind == keyIDSSH {
		if !keyIDsEqual(sshFingerprint(plain), id) {
			// The data is not the key the id names.
			return ids
		}
		add(plain.Fingerprint(), plain.ShortFingerprint())
		return ids
	}

	forms := []string{plain.Fingerprint(), plain.ShortFingerprint(), plain.ID()}
	if !slices.ContainsFunc(forms, func(form string) bool { return keyIDsEqual(form, id) }) {
		// The data is not the key the id names.
		return ids
	}
	add(forms...)
	return ids
}

// sshFingerprint returns the fingerprint OpenSSH prints for the key, or
// an empty string when the key is not one SSH can carry.
func sshFingerprint(pub *key.Public) string {
	sshPub, err := ssh.NewPublicKey(pub.Key)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(sshPub)
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

// isRawBase64 reports whether s is written in the alphabet of standard
// base64, without padding.
func isRawBase64(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '+', r == '/':
		default:
			return false
		}
	}
	return true
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package certchain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"

	"github.com/policylabs/signer/dsse"
)

// VerifySignature checks that at least one signature in the bundle's
// DSSE envelope verifies against the public key of the leaf certificate.
// It says nothing about the certificate itself: Verify does that.
func VerifySignature(bndl *sbundle.Bundle, leaf *x509.Certificate) error {
	env := bndl.GetDsseEnvelope()
	if env == nil {
		return errors.New("bundle has no DSSE envelope")
	}
	sigs := env.GetSignatures()
	if len(sigs) == 0 {
		return errors.New("DSSE envelope has no signatures")
	}

	pae := dsse.PAEEncode(env)

	var lastErr error
	for _, sig := range sigs {
		err := verifyWithKey(leaf.PublicKey, pae, sig.GetSig())
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return fmt.Errorf("no signature verified against leaf key: %w", lastErr)
}

// verifyWithKey dispatches signature verification on the leaf public key
// type. ECDSA and RSA signatures are over the SHA-256 digest of the
// message whatever the size of the key, the choice spiffe.svidKeypair
// makes when it signs.
func verifyWithKey(pub crypto.PublicKey, msg, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("ecdsa verification failed")
		}
		return nil
	case *rsa.PublicKey:
		digest := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig)
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("ed25519 verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported leaf public key type: %T", pub)
	}
}

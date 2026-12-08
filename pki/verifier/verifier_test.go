// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package verifier_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	sbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/policylabs/signer"
	api "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
	"github.com/policylabs/signer/pki/verifier"
)

const statement = `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}],"predicateType":"https://example.com/t","predicate":{}}`

// certify issues a certificate for the public key from the template,
// signed by the parent, or by the key itself when there is no parent.
// It is valid for an hour around now unless the template says when.
func certify(
	t *testing.T, tpl *x509.Certificate, pub crypto.PublicKey,
	parent *x509.Certificate, parentKey *ecdsa.PrivateKey,
) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tpl.SerialNumber = serial
	if tpl.NotBefore.IsZero() {
		tpl.NotBefore = time.Now().Add(-time.Hour)
		tpl.NotAfter = time.Now().Add(time.Hour)
	}
	if parent == nil {
		parent = tpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func authority(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// pki is the PKI of an organization: a root and an issuing authority
// under it.
type pki struct {
	root, issuing *x509.Certificate
	issuingKey    *ecdsa.PrivateKey
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	rootKey, issuingKey := newKey(t), newKey(t)
	p := &pki{issuingKey: issuingKey}
	p.root = certify(t, authority("Example Root"), &rootKey.PublicKey, nil, rootKey)
	p.issuing = certify(t, authority("Example Issuing CA"), &issuingKey.PublicKey, p.root, rootKey)
	return p
}

// leaf issues the release certificate to the key, valid for an hour
// around now unless told when.
func (p *pki) leaf(t *testing.T, k *key.Private, validity ...time.Time) *x509.Certificate {
	t.Helper()
	pub, err := k.PublicKey()
	require.NoError(t, err)
	tpl := &x509.Certificate{
		Subject:        pkix.Name{CommonName: "release"},
		EmailAddresses: []string{"release@example.com"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if len(validity) == 2 {
		tpl.NotBefore, tpl.NotAfter = validity[0], validity[1]
	}
	return certify(t, tpl, pub.Key, p.issuing, p.issuingKey)
}

func generate(t *testing.T, opts ...key.FnGenOpt) *key.Private {
	t.Helper()
	k, err := key.NewGenerator().GenerateKeyPair(opts...)
	require.NoError(t, err)
	return k
}

// sign signs the statement with the key, the way the signer does, into
// a bundle that carries the certificates.
func sign(t *testing.T, k *key.Private, leaf *x509.Certificate, intermediates ...*x509.Certificate) *sbundle.Bundle {
	t.Helper()
	art, err := signer.NewSigner().SignStatement(
		[]byte(statement), options.WithKey(k), options.WithCertificateChain(leaf, intermediates...),
	)
	require.NoError(t, err)
	ba, ok := art.(*signer.BundleArtifact)
	require.True(t, ok, "expected a bundle artifact, got %T", art)
	return ba.Bundle
}

// edit returns a copy of the bundle after changing it.
func edit(t *testing.T, bndl *sbundle.Bundle, change func(*protobundle.Bundle)) *sbundle.Bundle {
	t.Helper()
	pb, ok := proto.Clone(bndl.Bundle).(*protobundle.Bundle)
	require.True(t, ok)
	change(pb)
	out, err := sbundle.NewBundle(pb, sbundle.AllowCertificateChain())
	require.NoError(t, err)
	return out
}

// withChain returns a copy of the bundle that carries other certificates.
func withChain(t *testing.T, bndl *sbundle.Bundle, certs ...*x509.Certificate) *sbundle.Bundle {
	t.Helper()
	return edit(t, bndl, func(pb *protobundle.Bundle) {
		chain := &protocommon.X509CertificateChain{}
		for _, c := range certs {
			chain.Certificates = append(chain.Certificates, &protocommon.X509Certificate{RawBytes: c.Raw})
		}
		pb.VerificationMaterial.Content = &protobundle.VerificationMaterial_X509CertificateChain{
			X509CertificateChain: chain,
		}
	})
}

// tsa is a timestamp authority that stamps any time it is asked to.
type tsa struct {
	root.BaseTrustedMaterial
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTSA(t *testing.T) *tsa {
	t.Helper()
	k := newKey(t)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	require.NoError(t, err)
	cert := certify(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Example TSA"},
		KeyUsage:  x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter:  time.Now().Add(48 * time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku},
		},
	}, &k.PublicKey, nil, k)
	return &tsa{cert: cert, key: k}
}

func (a *tsa) TimestampingAuthorities() []root.TimestampingAuthority {
	return []root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{
		Root:                a.cert,
		Leaf:                a.cert,
		ValidityPeriodStart: a.cert.NotBefore,
		ValidityPeriodEnd:   a.cert.NotAfter,
	}}
}

func (a *tsa) loader() (root.TrustedMaterial, error) {
	return a, nil
}

// stamp returns a copy of the bundle with a timestamp of its signature
// that says it existed at the time.
func (a *tsa) stamp(t *testing.T, bndl *sbundle.Bundle, at time.Time) *sbundle.Bundle {
	t.Helper()
	sig := bndl.GetDsseEnvelope().GetSignatures()[0].GetSig()
	tsq, err := timestamp.CreateRequest(bytes.NewReader(sig), &timestamp.RequestOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	req, err := timestamp.ParseRequest(tsq)
	require.NoError(t, err)
	resp, err := (&timestamp.Timestamp{
		HashAlgorithm: req.HashAlgorithm,
		HashedMessage: req.HashedMessage,
		Time:          at,
		Policy:        asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
	}).CreateResponseWithOpts(a.cert, a.key, crypto.SHA256)
	require.NoError(t, err)
	return edit(t, bndl, func(pb *protobundle.Bundle) {
		pb.VerificationMaterial.TimestampVerificationData = &protobundle.TimestampVerificationData{
			Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{{SignedTimestamp: resp}},
		}
	})
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func principals(ids []*api.Identity) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.Principal())
	}
	return out
}

func newVerifier(t *testing.T, opts verifier.Options) *verifier.Verifier {
	t.Helper()
	v, err := verifier.New(opts)
	require.NoError(t, err)
	return v
}

func trusting(certs ...*x509.Certificate) verifier.Options {
	return verifier.Options{TrustedCertificates: certs}
}

func TestNew(t *testing.T) {
	t.Parallel()
	_, err := verifier.New(verifier.Options{})
	require.Error(t, err)
	_, err = verifier.New(trusting(nil))
	require.Error(t, err)
}

// What the signer signs with a key and its certificate verifies, and
// the signer is who the certificate says under the root that is trusted.
func TestVerify(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	for name, k := range map[string]*key.Private{
		"ecdsa p-256": generate(t, key.WithEllipticCurve(elliptic.P256())),
		"ecdsa p-384": generate(t, key.WithEllipticCurve(elliptic.P384())),
		"ecdsa p-521": generate(t, key.WithEllipticCurve(elliptic.P521())),
		"rsa":         generate(t, key.WithKeyType(key.RSA)),
		"ed25519":     generate(t, key.WithKeyType(key.ED25519)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			leaf := p.leaf(t, k)
			res, err := newVerifier(t, trusting(p.root)).Verify(sign(t, k, leaf, p.issuing))
			require.NoError(t, err)
			require.Equal(t,
				[]string{"x509::" + fingerprint(p.root) + "::email:release@example.com"},
				principals(res.Identities),
			)
			require.True(t, res.Certificate.Equal(leaf))
			require.True(t, res.Time.IsZero())
			require.Empty(t, res.Timestamps)
			for _, id := range res.Identities {
				require.NoError(t, id.Validate())
			}
		})
	}
}

// The signer is named under every certificate that is trusted on the
// way up from its own, and matches a policy that pins any of them.
func TestVerifyNamesEveryTrustedCertificate(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t)
	bndl := sign(t, k, p.leaf(t, k), p.issuing)

	res, err := newVerifier(t, trusting(p.root, p.issuing)).Verify(bndl)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"x509::" + fingerprint(p.root) + "::email:release@example.com",
		"x509::" + fingerprint(p.issuing) + "::email:release@example.com",
	}, principals(res.Identities))

	// Trusting the issuing authority alone needs nothing from the bundle.
	res, err = newVerifier(t, trusting(p.issuing)).Verify(withChain(t, bndl, res.Certificate))
	require.NoError(t, err)
	require.Equal(t,
		[]string{"x509::" + fingerprint(p.issuing) + "::email:release@example.com"},
		principals(res.Identities),
	)
}

func TestVerifyFails(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	other := newPKI(t)
	k := generate(t)
	leaf := p.leaf(t, k)
	bndl := sign(t, k, leaf, p.issuing)

	// The same names, certified to another key by the same authority.
	otherKey := generate(t)
	otherLeaf := p.leaf(t, otherKey)

	// The same names and the same key, certified by someone else.
	forged := other.leaf(t, k)

	for name, tc := range map[string]struct {
		bundle  *sbundle.Bundle
		trusted []*x509.Certificate
	}{
		"the root is not trusted": {
			bundle: bndl, trusted: []*x509.Certificate{other.root},
		},
		"the bundle brings a root that is not trusted": {
			bundle: withChain(t, bndl, leaf, p.issuing, p.root), trusted: []*x509.Certificate{other.root},
		},
		"a certificate from another authority with the trusted root attached": {
			bundle: withChain(t, bndl, forged, other.issuing, p.root), trusted: []*x509.Certificate{p.root},
		},
		"the intermediate is missing": {
			bundle: withChain(t, bndl, leaf), trusted: []*x509.Certificate{p.root},
		},
		"the certificate is of another key": {
			bundle: withChain(t, bndl, otherLeaf, p.issuing), trusted: []*x509.Certificate{p.root},
		},
		"the payload was changed": {
			bundle: edit(t, bndl, func(pb *protobundle.Bundle) {
				pb.GetDsseEnvelope().Payload = []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
			}),
			trusted: []*x509.Certificate{p.root},
		},
		"the payload type was changed": {
			bundle: edit(t, bndl, func(pb *protobundle.Bundle) {
				pb.GetDsseEnvelope().PayloadType = "text/plain"
			}),
			trusted: []*x509.Certificate{p.root},
		},
		"the bundle has a key and no certificate": {
			bundle: func() *sbundle.Bundle {
				art, err := signer.NewSigner().SignStatement([]byte(statement), options.WithKey(k), options.WithBundle())
				require.NoError(t, err)
				ba, ok := art.(*signer.BundleArtifact)
				require.True(t, ok)
				return ba.Bundle
			}(),
			trusted: []*x509.Certificate{p.root},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, err := newVerifier(t, trusting(tc.trusted...)).Verify(tc.bundle)
			require.ErrorIs(t, err, api.ErrVerificationFailed)
			require.Nil(t, res)
		})
	}

	_, err := newVerifier(t, trusting(p.root)).Verify(nil)
	require.Error(t, err)
	require.NotErrorIs(t, err, api.ErrVerificationFailed)
}

// A signature outlives its certificate when a trusted timestamp says it
// was made while the certificate was valid, and only then.
func TestVerifyExpiredCertificate(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	authority := newTSA(t)
	k := generate(t)
	notBefore, notAfter := time.Now().Add(-3*time.Hour), time.Now().Add(-time.Hour)
	whileValid := time.Now().Add(-2 * time.Hour).Truncate(time.Second)

	// The signer refuses nothing here: the certificate is put in after.
	current := p.leaf(t, k)
	expired := p.leaf(t, k, notBefore, notAfter)
	bndl := withChain(t, sign(t, k, current, p.issuing), expired, p.issuing)

	opts := trusting(p.root)
	opts.TSAMaterialLoader = authority.loader

	t.Run("no timestamp", func(t *testing.T) {
		t.Parallel()
		_, err := newVerifier(t, opts).Verify(bndl)
		require.ErrorIs(t, err, api.ErrVerificationFailed)
	})

	t.Run("stamped while it was valid", func(t *testing.T) {
		t.Parallel()
		res, err := newVerifier(t, opts).Verify(authority.stamp(t, bndl, whileValid))
		require.NoError(t, err)
		require.True(t, res.Time.Equal(whileValid))
		require.Len(t, res.Timestamps, 1)
		require.Equal(t,
			[]string{"x509::" + fingerprint(p.root) + "::email:release@example.com"},
			principals(res.Identities),
		)
	})

	t.Run("stamped after it expired", func(t *testing.T) {
		t.Parallel()
		_, err := newVerifier(t, opts).Verify(authority.stamp(t, bndl, time.Now().Add(-time.Minute)))
		require.ErrorIs(t, err, api.ErrVerificationFailed)
	})

	t.Run("stamped before it was valid", func(t *testing.T) {
		t.Parallel()
		_, err := newVerifier(t, opts).Verify(authority.stamp(t, bndl, time.Now().Add(-4*time.Hour)))
		require.ErrorIs(t, err, api.ErrVerificationFailed)
	})

	t.Run("stamped by an authority that is not trusted", func(t *testing.T) {
		t.Parallel()
		_, err := newVerifier(t, opts).Verify(newTSA(t).stamp(t, bndl, whileValid))
		require.ErrorIs(t, err, api.ErrVerificationFailed)
	})

	// A timestamp of another signature says nothing about this one.
	t.Run("the timestamp is of another signature", func(t *testing.T) {
		t.Parallel()
		elsewhere := authority.stamp(t, sign(t, k, current, p.issuing), whileValid)
		moved := edit(t, bndl, func(pb *protobundle.Bundle) {
			pb.VerificationMaterial.TimestampVerificationData = elsewhere.GetVerificationMaterial().GetTimestampVerificationData()
		})
		_, err := newVerifier(t, opts).Verify(moved)
		require.ErrorIs(t, err, api.ErrVerificationFailed)
	})
}

// A timestamp that cannot be validated is not ignored: the certificate
// is not taken to be valid now in place of the time the bundle claims.
func TestVerifyTimestampsWithoutTrustedMaterial(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t)
	bndl := newTSA(t).stamp(t, sign(t, k, p.leaf(t, k), p.issuing), time.Now().Add(-time.Minute))

	t.Run("no loader", func(t *testing.T) {
		t.Parallel()
		_, err := newVerifier(t, trusting(p.root)).Verify(bndl)
		require.ErrorIs(t, err, api.ErrUnverifiable)
	})

	t.Run("the loader has no material", func(t *testing.T) {
		t.Parallel()
		opts := trusting(p.root)
		opts.TSAMaterialLoader = func() (root.TrustedMaterial, error) {
			return nil, nil //nolint:nilnil // no material configured is what a loader reports this way
		}
		_, err := newVerifier(t, opts).Verify(bndl)
		require.ErrorIs(t, err, api.ErrUnverifiable)
	})

	t.Run("the loader fails", func(t *testing.T) {
		t.Parallel()
		loadErr := errors.New("tuf unreachable")
		calls := 0
		opts := trusting(p.root)
		opts.TSAMaterialLoader = func() (root.TrustedMaterial, error) {
			calls++
			return nil, loadErr
		}
		v := newVerifier(t, opts)
		for range 2 {
			_, err := v.Verify(bndl)
			require.ErrorIs(t, err, loadErr)
			require.NotErrorIs(t, err, api.ErrVerificationFailed)
			require.NotErrorIs(t, err, api.ErrUnverifiable)
		}
		require.Equal(t, 1, calls, "the material is loaded once")
	})
}

func TestVerifyRequireTimestamp(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	authority := newTSA(t)
	k := generate(t)
	bndl := sign(t, k, p.leaf(t, k), p.issuing)

	opts := trusting(p.root)
	opts.RequireTimestamp = true
	opts.TSAMaterialLoader = func() (root.TrustedMaterial, error) {
		return authority, nil
	}

	_, err := newVerifier(t, opts).Verify(bndl)
	require.ErrorIs(t, err, api.ErrVerificationFailed)

	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	res, err := newVerifier(t, opts).Verify(authority.stamp(t, bndl, at))
	require.NoError(t, err)
	require.True(t, res.Time.Equal(at))
}

// A certificate verifies whatever it was issued for unless code signing
// is required of it. Then it has to say so itself.
func TestVerifyRequireCodeSigning(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t)
	pub, err := k.PublicKey()
	require.NoError(t, err)
	leafFor := func(usages ...x509.ExtKeyUsage) *x509.Certificate {
		return certify(t, &x509.Certificate{
			EmailAddresses: []string{"release@example.com"},
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    usages,
		}, pub.Key, p.issuing, p.issuingKey)
	}
	signed := sign(t, k, p.leaf(t, k), p.issuing)

	strict := trusting(p.root)
	strict.RequireCodeSigning = true

	for name, tc := range map[string]struct {
		leaf *x509.Certificate
		ok   bool
	}{
		"code signing":    {leaf: leafFor(x509.ExtKeyUsageCodeSigning), ok: true},
		"tls":             {leaf: leafFor(x509.ExtKeyUsageServerAuth)},
		"no usage at all": {leaf: leafFor()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bndl := withChain(t, signed, tc.leaf, p.issuing)

			_, err := newVerifier(t, trusting(p.root)).Verify(bndl)
			require.NoError(t, err, "nothing is required by default")

			res, err := newVerifier(t, strict).Verify(bndl)
			if tc.ok {
				require.NoError(t, err)
				require.Len(t, res.Identities, 1)
				return
			}
			require.ErrorIs(t, err, api.ErrVerificationFailed)
			require.Nil(t, res)
		})
	}

	// The option of the verifier comes from the options it is built with.
	v, err := verifier.NewFromOptions(&options.PKIVerification{
		TrustedCertificatesPEM: toPEM(p.root),
		RequireCodeSigning:     true,
	}, nil)
	require.NoError(t, err)
	_, err = v.Verify(withChain(t, signed, leafFor(x509.ExtKeyUsageServerAuth), p.issuing))
	require.ErrorIs(t, err, api.ErrVerificationFailed)
}

// messageBundle returns a bundle that carries a signature of a message
// in place of a DSSE envelope, the way a signature of an artifact
// travels: the digest of the message and the signature of the key over
// it, with the certificates.
func messageBundle(t *testing.T, k *key.Private, message []byte, leaf *x509.Certificate, intermediates ...*x509.Certificate) *sbundle.Bundle {
	t.Helper()
	digest := sha256.Sum256(message)
	sig, err := key.NewSigner().SignDigest(k, digest[:])
	require.NoError(t, err)
	return edit(t, sign(t, k, leaf, intermediates...), func(pb *protobundle.Bundle) {
		pb.Content = &protobundle.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256,
					Digest:    digest[:],
				},
				Signature: sig,
			},
		}
	})
}

// A bundle with the signature of a message verifies against the digest
// it carries, and names the signer as one with an envelope does.
func TestVerifyMessageSignature(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t)
	bndl := messageBundle(t, k, []byte("an artifact"), p.leaf(t, k), p.issuing)

	res, err := newVerifier(t, trusting(p.root)).Verify(bndl)
	require.NoError(t, err)
	require.Equal(t, []string{"x509::" + fingerprint(p.root) + "::email:release@example.com"}, principals(res.Identities))

	message := func(change func(*protocommon.MessageSignature)) *sbundle.Bundle {
		return edit(t, bndl, func(pb *protobundle.Bundle) { change(pb.GetMessageSignature()) })
	}
	other := sha256.Sum256([]byte("another artifact"))
	signed := sha256.Sum256([]byte("an artifact"))
	strangerSig, err := key.NewSigner().SignDigest(generate(t), signed[:])
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		bndl *sbundle.Bundle
		opts verifier.Options
	}{
		"the digest of another message": {
			bndl: message(func(m *protocommon.MessageSignature) { m.MessageDigest.Digest = other[:] }),
		},
		"a digest of another hash": {
			bndl: message(func(m *protocommon.MessageSignature) {
				m.MessageDigest.Algorithm = protocommon.HashAlgorithm_SHA2_384
			}),
		},
		"a digest of the wrong size": {
			bndl: message(func(m *protocommon.MessageSignature) { m.MessageDigest.Digest = other[:16] }),
		},
		"no digest": {
			bndl: message(func(m *protocommon.MessageSignature) { m.MessageDigest = nil }),
		},
		"no signature": {
			bndl: message(func(m *protocommon.MessageSignature) { m.Signature = nil }),
		},
		"the signature of another key": {
			bndl: message(func(m *protocommon.MessageSignature) { m.Signature = strangerSig }),
		},
		"another pki": {
			bndl: bndl, opts: trusting(newPKI(t).root),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			if opts.TrustedCertificates == nil {
				opts = trusting(p.root)
			}
			res, err := newVerifier(t, opts).Verify(tc.bndl)
			require.ErrorIs(t, err, api.ErrVerificationFailed)
			require.Nil(t, res)
		})
	}
}

// An Ed25519 key signs the message and not a digest of it, so the
// bundle alone cannot say whether its signature is good.
func TestVerifyMessageSignatureEd25519(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	k := generate(t, key.WithKeyType(key.ED25519))
	message := []byte("an artifact")
	sig, err := key.NewSigner().SignMessage(k, message)
	require.NoError(t, err)
	digest := sha256.Sum256(message)
	bndl := edit(t, sign(t, k, p.leaf(t, k), p.issuing), func(pb *protobundle.Bundle) {
		pb.Content = &protobundle.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest[:]},
				Signature:     sig,
			},
		}
	})

	res, err := newVerifier(t, trusting(p.root)).Verify(bndl)
	require.ErrorIs(t, err, api.ErrUnverifiable)
	require.Nil(t, res)
}

// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package certchain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	api "github.com/policylabs/signer/api/v1"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// certify issues a certificate for the public key from the template,
// signed by the parent, or by the key itself when there is no parent.
// It is valid for an hour around now unless the template says when.
func certify(
	t *testing.T, tpl *x509.Certificate, subject *ecdsa.PrivateKey,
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
		parent, parentKey = tpl, subject
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &subject.PublicKey, parentKey)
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
	}
}

// pool is the certificates a verifier is configured to trust.
func pool(certs ...*x509.Certificate) []*x509.Certificate {
	return certs
}

// rootFingerprint is the fingerprint a root is named by: the SHA-256 of
// its SubjectPublicKeyInfo, as openssl computes it.
func rootFingerprint(root *x509.Certificate) string {
	sum := sha256.Sum256(root.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func principals(ids []*api.IdentityX509) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, (&api.Identity{X509: id}).Principal())
	}
	return out
}

// pki is a root, an intermediate it issued and a leaf with two names the
// intermediate issued.
type pki struct {
	rootKey, interKey, leafKey *ecdsa.PrivateKey
	root, inter, leaf          *x509.Certificate
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{rootKey: newKey(t), interKey: newKey(t), leafKey: newKey(t)}
	p.root = certify(t, authority("Example Root"), p.rootKey, nil, nil)
	p.inter = certify(t, authority("Example Issuing CA"), p.interKey, p.root, p.rootKey)
	p.leaf = certify(t, &x509.Certificate{
		Subject:        pkix.Name{CommonName: "release"},
		DNSNames:       []string{"release.example.com"},
		EmailAddresses: []string{"release@example.com"},
	}, p.leafKey, p.inter, p.interKey)
	return p
}

func TestX509Identities(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	want := []string{
		"x509::" + rootFingerprint(p.root) + "::dns:release.example.com",
		"x509::" + rootFingerprint(p.root) + "::email:release@example.com",
	}

	ids, err := X509Identities(pool(p.root), p.leaf, WithIntermediates(p.inter))
	require.NoError(t, err)
	require.Equal(t, want, principals(ids))
	for _, id := range ids {
		require.NoError(t, (&api.Identity{X509: id}).Validate())
	}

	// A chain may bring its root along. It is named the same.
	ids, err = X509Identities(pool(p.root), p.leaf, WithIntermediates(p.inter, p.root))
	require.NoError(t, err)
	require.Equal(t, want, principals(ids))
}

// No identity comes out of a chain that does not validate to one of the
// roots given.
func TestX509IdentitiesNeedAValidChain(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	other := newPKI(t)

	// A leaf someone made for the same names, under an authority of
	// their own.
	forgedLeaf := certify(t, &x509.Certificate{
		Subject:        pkix.Name{CommonName: "release"},
		DNSNames:       []string{"release.example.com"},
		EmailAddresses: []string{"release@example.com"},
	}, newKey(t), other.inter, other.interKey)

	expiredLeaf := certify(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "release"},
		DNSNames:  []string{"release.example.com"},
		NotBefore: time.Now().Add(-50 * time.Minute),
		NotAfter:  time.Now().Add(-40 * time.Minute),
	}, newKey(t), p.inter, p.interKey)

	for name, tc := range map[string]struct {
		chain []*x509.Certificate
		roots []*x509.Certificate
	}{
		"the roots trusted are others": {
			chain: []*x509.Certificate{p.leaf, p.inter},
			roots: pool(other.root),
		},
		"the chain brings a root that is not trusted": {
			chain: []*x509.Certificate{p.leaf, p.inter, p.root},
			roots: pool(other.root),
		},
		// The trusted root is public: anyone can put it at the end of a
		// chain it did not issue.
		"a forged leaf with the trusted root attached": {
			chain: []*x509.Certificate{forgedLeaf, other.inter, p.root},
			roots: pool(p.root),
		},
		"a forged leaf under the real intermediate": {
			chain: []*x509.Certificate{forgedLeaf, p.inter},
			roots: pool(p.root),
		},
		"the intermediate is missing": {
			chain: []*x509.Certificate{p.leaf},
			roots: pool(p.root),
		},
		"the leaf has expired": {
			chain: []*x509.Certificate{expiredLeaf, p.inter},
			roots: pool(p.root),
		},
		"no roots": {
			chain: []*x509.Certificate{p.leaf, p.inter},
			roots: nil,
		},
		"no chain": {
			roots: pool(p.root),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var leaf *x509.Certificate
			var opts []Option
			if len(tc.chain) > 0 {
				leaf = tc.chain[0]
				opts = append(opts, WithIntermediates(tc.chain[1:]...))
			}
			ids, err := X509Identities(tc.roots, leaf, opts...)
			require.Error(t, err)
			require.Empty(t, ids)
		})
	}

	// The expired leaf is the signer's at a time it was valid.
	ids, err := X509Identities(
		pool(p.root), expiredLeaf,
		WithIntermediates(p.inter), WithTime(time.Now().Add(-45*time.Minute)),
	)
	require.NoError(t, err)
	require.Equal(t, []string{"x509::" + rootFingerprint(p.root) + "::dns:release.example.com"}, principals(ids))
}

// A chain through an intermediate two roots have signed validates to
// both, and the signer is named under each root that is trusted.
func TestX509IdentitiesCrossSigned(t *testing.T) {
	t.Parallel()
	rootAKey, rootBKey, interKey := newKey(t), newKey(t), newKey(t)
	rootA := certify(t, authority("Root A"), rootAKey, nil, nil)
	rootB := certify(t, authority("Root B"), rootBKey, nil, nil)
	interA := certify(t, authority("Issuing CA"), interKey, rootA, rootAKey)
	interB := certify(t, authority("Issuing CA"), interKey, rootB, rootBKey)
	leaf := certify(t, &x509.Certificate{
		EmailAddresses: []string{"release@example.com"},
	}, newKey(t), interA, interKey)
	intermediates := WithIntermediates(interA, interB)

	both, err := X509Identities(pool(rootA, rootB), leaf, intermediates)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"x509::" + rootFingerprint(rootA) + "::email:release@example.com",
		"x509::" + rootFingerprint(rootB) + "::email:release@example.com",
	}, principals(both))

	onlyB, err := X509Identities(pool(rootB), leaf, intermediates)
	require.NoError(t, err)
	require.Equal(t, []string{"x509::" + rootFingerprint(rootB) + "::email:release@example.com"}, principals(onlyB))
}

// A certificate that names nobody identifies no signer, valid or not.
func TestX509IdentitiesNameless(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	nameless := certify(t, &x509.Certificate{
		Subject: pkix.Name{Organization: []string{"Example Corp"}},
	}, newKey(t), p.inter, p.interKey)

	ids, err := X509Identities(pool(p.root), nameless, WithIntermediates(p.inter))
	require.ErrorContains(t, err, "carries no name")
	require.Empty(t, ids)
}

// under returns the principals of the names of the test leaf under each
// of the certificates, in their order.
func under(certs ...*x509.Certificate) []string {
	out := make([]string, 0, 2*len(certs))
	for _, c := range certs {
		out = append(out,
			"x509::"+rootFingerprint(c)+"::dns:release.example.com",
			"x509::"+rootFingerprint(c)+"::email:release@example.com",
		)
	}
	return out
}

// The signer is named under every trusted certificate its chain passes
// through, however the trusted certificates were put together and
// whatever the signature brings, and under no other.
func TestX509IdentitiesNameEveryTrustedCertificate(t *testing.T) {
	t.Parallel()
	p := newPKI(t)

	for name, tc := range map[string]struct {
		trusted []*x509.Certificate
		brought []*x509.Certificate
		want    []string
	}{
		"the root": {
			trusted: pool(p.root),
			brought: []*x509.Certificate{p.inter},
			want:    under(p.root),
		},
		"the intermediate alone": {
			trusted: pool(p.inter),
			want:    under(p.inter),
		},
		// The root is not trusted: bringing it names nobody under it.
		"the intermediate alone, the signature brings the root": {
			trusted: pool(p.inter),
			brought: []*x509.Certificate{p.inter, p.root},
			want:    under(p.inter),
		},
		"the root and the intermediate": {
			trusted: pool(p.root, p.inter),
			want:    under(p.root, p.inter),
		},
		"the root and the intermediate, the signature brings the intermediate": {
			trusted: pool(p.root, p.inter),
			brought: []*x509.Certificate{p.inter},
			want:    under(p.root, p.inter),
		},
		"the intermediate and the root, in the other order": {
			trusted: pool(p.inter, p.root),
			brought: []*x509.Certificate{p.inter, p.root},
			want:    under(p.root, p.inter),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ids, err := X509Identities(tc.trusted, p.leaf, WithIntermediates(tc.brought...))
			require.NoError(t, err)
			require.ElementsMatch(t, tc.want, principals(ids))
		})
	}
}

// Every trusted authority of a longer chain names the signer.
func TestX509IdentitiesThroughTwoIntermediates(t *testing.T) {
	t.Parallel()
	rootKey, policyKey, issuingKey := newKey(t), newKey(t), newKey(t)
	root := certify(t, authority("Root"), rootKey, nil, nil)
	policyCA := certify(t, authority("Policy CA"), policyKey, root, rootKey)
	issuingCA := certify(t, authority("Issuing CA"), issuingKey, policyCA, policyKey)
	leaf := certify(t, &x509.Certificate{
		DNSNames:       []string{"release.example.com"},
		EmailAddresses: []string{"release@example.com"},
	}, newKey(t), issuingCA, issuingKey)

	all, err := X509Identities(pool(root, policyCA, issuingCA), leaf)
	require.NoError(t, err)
	require.ElementsMatch(t, under(root, policyCA, issuingCA), principals(all))

	// The one in the middle is not trusted and names nobody, though the
	// chain passes through it.
	ends, err := X509Identities(pool(root, issuingCA), leaf, WithIntermediates(policyCA))
	require.NoError(t, err)
	require.ElementsMatch(t, under(root, issuingCA), principals(ends))
}

// A usage that is required has to be named by the leaf itself and
// allowed by the authorities above it.
func TestExtKeyUsage(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	codeSigning := WithExtKeyUsage(x509.ExtKeyUsageCodeSigning)

	leafFor := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, usages ...x509.ExtKeyUsage) *x509.Certificate {
		return certify(t, &x509.Certificate{
			EmailAddresses: []string{"release@example.com"},
			ExtKeyUsage:    usages,
		}, newKey(t), parent, parentKey)
	}

	// An authority that only issues for TLS.
	tlsOnly := authority("TLS Issuing CA")
	tlsOnly.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	tlsKey := newKey(t)
	tlsCA := certify(t, tlsOnly, tlsKey, p.root, p.rootKey)

	for name, tc := range map[string]struct {
		leaf  *x509.Certificate
		inter *x509.Certificate
		ok    bool
	}{
		"code signing": {
			leaf: leafFor(p.inter, p.interKey, x509.ExtKeyUsageCodeSigning), inter: p.inter, ok: true,
		},
		"code signing among others": {
			leaf:  leafFor(p.inter, p.interKey, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning),
			inter: p.inter, ok: true,
		},
		"tls": {
			leaf: leafFor(p.inter, p.interKey, x509.ExtKeyUsageServerAuth), inter: p.inter,
		},
		"no usage at all": {
			leaf: leafFor(p.inter, p.interKey), inter: p.inter,
		},
		"any usage": {
			leaf: leafFor(p.inter, p.interKey, x509.ExtKeyUsageAny), inter: p.inter,
		},
		"code signing under an authority for tls": {
			leaf: leafFor(tlsCA, tlsKey, x509.ExtKeyUsageCodeSigning), inter: tlsCA,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Whatever it is for, it validates when nothing is required.
			require.NoError(t, Verify(rootPool(p.root), tc.leaf, WithIntermediates(tc.inter)))
			ids, err := X509Identities(pool(p.root), tc.leaf, WithIntermediates(tc.inter))
			require.NoError(t, err)
			require.Len(t, ids, 1)

			err = Verify(rootPool(p.root), tc.leaf, WithIntermediates(tc.inter), codeSigning)
			ids, idErr := X509Identities(pool(p.root), tc.leaf, WithIntermediates(tc.inter), codeSigning)
			if tc.ok {
				require.NoError(t, err)
				require.NoError(t, idErr)
				require.Len(t, ids, 1)
				return
			}
			require.Error(t, err)
			require.Error(t, idErr)
			require.Empty(t, ids)
		})
	}
}

func rootPool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

# Principals and specs

This document describes the two canonical string forms of an `Identity`:

- **Principal** — a pure identifier naming **who** signed.
- **Spec** — a richer string that also carries **how** to match.

Specs are most useful for CLI flags (`--identity=…`) and config files
where you need to express both the signer and the matching semantics in
a single value. Principals are useful for logs, audit records, error
messages, and any place where you want a stable name without policy
semantics leaking in.

For the matcher layer itself (per-variant `*_match` fields and the outer
`Matchers` slice), see [identity-matching.md](identity-matching.md).

All types live in the `api/v1` package
(`proto/carabiner/signer/v1/identity.proto` and `matcher.proto`).

## Principal — the identity, nothing else

The principal is a **pure identifier**. It names the signer; it does
not say how to match against the signer. Two identities with the same
principal name the same security-domain entity, regardless of how a
policy chose to verify them.

| Variant    | Principal format                                  | Example                                       |
| ---------- | ------------------------------------------------- | --------------------------------------------- |
| `Sigstore` | `sigstore::<issuer>::<identity>`                  | `sigstore::https://accounts.google.com::user@example.com` |
| `Key`      | `key::<type>::<id>`                               | `key::ed25519::sha256:15d13a8e…`              |
| `Ref`      | `ref:<id>`                                        | `ref:shared-prod-signer`                      |
| `Spiffe`   | `<svid>` — the SPIFFE URI itself                  | `spiffe://prod.example.org/workload/api`      |
| `X509`     | `x509::<root>::<kind>:<name>`                     | `x509::sha256:b0b56335…::dns:github.com`      |

```go
id, err := api.NewIdentityFromPrincipal("sigstore::https://accounts.google.com::user@example.com")
fmt.Println(id.Principal()) // → same string, byte-for-byte
```

### Round-trip guarantee

`NewIdentityFromPrincipal(p).Principal() == p` for every well-formed
principal string. The parser is **strict**: any parenthetical
annotation (legacy `sigstore(regexp)::…` or rich `sigstore(issuerMatch=…)::…`)
is rejected with a clear error pointing the caller at
`NewIdentityFromSpec`.

```go
_, err := api.NewIdentityFromPrincipal("sigstore(regexp)::https://.*::.*@example.com")
// err: principal does not accept matcher annotations; use NewIdentityFromSpec for "..."
```

### Per-variant notes

- **Sigstore.** Two `::` separators, three slots: prefix, issuer,
  identity. Both issuer and identity are required when constructing
  via the principal form. The principal does not carry
  `Mode` — that's matcher state, expressed in `Spec`.

- **Key.** Two `::` separators, three slots: prefix, type, id. The
  parsed identity has only `Id` and `Type` populated; `Data` is *not*
  encoded in a principal. `IdentityKey.Normalize()` is **not** called
  automatically — if a caller wants `Id`/`Type` derived from `Data`,
  they invoke it explicitly. The id is a fingerprint of the key, in one
  of the forms [Key fingerprints](#key-fingerprints) describes, and is
  kept as written.

- **Ref.** A single colon (`ref:<id>`), not the double `::`. References
  are placeholders — the calling layer must resolve them to a concrete
  variant before matching. An unresolved `Ref` matches nothing.

- **Spiffe.** No prefix; the SPIFFE URI itself is the principal.
  Round-trips through `NewIdentityFromPrincipal` because `spiffe://`
  is dispatch-able by prefix. The trust roots
  (`IdentitySpiffe.TrustRoots`) are verifier configuration, not part of
  the signer's identity, so they are never encoded.

- **X509.** Two `::` separators, three slots: prefix, root, name. The
  root is the fingerprint of the key of the root certificate, the name
  one name of the certificate with its kind. Everything after the root
  is the name, so a name that holds `::` is kept whole. See
  [X.509 principals](#x509-principals).

## Key fingerprints

The `<id>` of a key principal is a fingerprint of the public key. Which
fingerprint depends on where the key comes from.

### Native fingerprints come first

When the format a key is written in defines a fingerprint, that
fingerprint is the id. It is the one the format's own tools print, so a
person can check an id against a key without this library:

| Key                    | Id                                                        | Printed by          |
| ---------------------- | --------------------------------------------------------- | ------------------- |
| SSH key                | `SHA256:` and the unpadded base64 of the hash             | `ssh-keygen -l`     |
| GPG key                | the fingerprint of the primary key, in hexadecimal        | `gpg --fingerprint` |

```text
key::ed25519::SHA256:nzPv/9uwC5nIic8SUw3EYVUOPycf1vDtFcpSar/D7QU
key::ecdsa-sha2-nistp256::C4DA273F92740E20146741F06F64FADA953783D1
```

### Every other key: the hash of its standard encoding

A key with no native fingerprint (an RSA, ECDSA or Ed25519 public key in
PEM) is fingerprinted by hashing its `SubjectPublicKeyInfo` in DER: the
standard encoding of a public key, the bytes inside a
`-----BEGIN PUBLIC KEY-----` block. It holds the kind of key and its
parameters next to the key itself, so keys of different kinds never
share a fingerprint, and anyone can compute it:

```
$ openssl pkey -pubin -in key.pub -outform der | sha256sum
15d13a8e584c16142377ce611c33d6ffa1acda7989b3a18c5e9df96dc055f363  -
```

The fingerprint is written in one of three forms:

| Form   | Written as                         | What it is                                         |
| ------ | ---------------------------------- | -------------------------------------------------- |
| Long   | `sha256:` and 64 hex characters    | The whole hash, with the algorithm that made it.   |
| Short  | 32 hex characters                  | The first 32 characters of the long SHA-256 form.  |
| Legacy | 16 hex characters                  | The id older versions computed. **Deprecated.**    |

```text
key::ed25519::sha256:15d13a8e584c16142377ce611c33d6ffa1acda7989b3a18c5e9df96dc055f363
key::ed25519::15d13a8e584c16142377ce611c33d6ff
key::ed25519::d3461e2c09bc2553
```

- **Long** is the canonical form: a verified signer is reported with it.
  The label names the hash algorithm and with it the length of what
  follows. `sha256` is the only algorithm today.
- **Short** has no label and is always SHA-256. Its 128 bits are enough
  to pin a key, so it can be used wherever the long form can. Prefer the
  long form in anything published: it says how it was computed.
- **Legacy** is not a prefix of the other two. It is the first 8 bytes of
  a SHA-256 over the bare numbers of the key (the RSA modulus, the ECDSA
  coordinates, the Ed25519 key), without the kind of key. At 64 bits it
  is too short to pin a key against someone set on forging a match, so
  it is still accepted, to keep existing policies working, but should be
  replaced with one of the other two.

An expected identity may name a key in any of the three forms. The
verifier holds the key, computes all three and matches the one the
expectation uses.

### Telling the forms apart

Nothing in a principal says which kind of fingerprint its id is. The
shape of the id does:

| Shape                                      | Fingerprint          | Compared                          |
| ------------------------------------------ | -------------------- | --------------------------------- |
| `sha256:` and 64 hex characters            | Long                 | Without regard to case            |
| `sha256:` and 43 base64 characters         | SSH                  | Exactly, the label in any case    |
| 40 hex characters                          | GPG                  | Without regard to case            |
| 32 hex characters                          | Short                | Without regard to case            |
| 16 hex characters                          | Legacy               | Without regard to case            |

The label only names the algorithm, so its case does not matter:
`SHA256:` and `sha256:` are the same label. What follows it tells an SSH
fingerprint from a long one, as the same hash is 43 characters in
base64 and 64 in hexadecimal. A labelled id of any other length is
malformed and matches nothing. An id with no label and none of these
shapes is compared as written, without regard to case. On output each
keeps its usual spelling:
`SHA256:` for SSH, the way OpenSSH prints it, and `sha256:` for the long
form.

The two hash different bytes. An SSH fingerprint is the hash of the key
in SSH's own encoding, a long fingerprint the hash of its standard
encoding, so one key has two unrelated fingerprints: the test key above
is `SHA256:nzPv/9uw…` as an SSH key and `sha256:15d13a8e…` as a PEM one.
A signer is reported with the fingerprint of the format its key was
loaded in.

An SSH key is still one key, so a signer that used one also answers to
the long and short fingerprints of the key under it: a policy that pins
`sha256:15d13a8e…` accepts the key loaded either way. It does not answer
to a legacy id. A GPG signer answers to the fingerprints of GPG alone:
its id names the primary key and covers more than key material, and the
key that signed may be a subkey.

## X.509 principals

A signer certified by an organization's own PKI is named by two things:
the root that vouches for it and a name in its certificate.

```text
x509::sha256:b0b56335468561f5bb9fa12d801784a633a572705d34f32b643445dfa8b005d1::dns:github.com
x509::sha256:b0b56335468561f5bb9fa12d801784a633a572705d34f32b643445dfa8b005d1::email:alice@example.com
x509::b0b56335468561f5bb9fa12d801784a6::cn:Example Corp Release Signing
```

**The root** is named by the fingerprint of its public key, in the long
or short form [Key fingerprints](#key-fingerprints) defines. A name
means nothing without the authority that issued it, and the authority
is named by its key because nothing else about it is its own: anyone
can make a root with the same distinguished name, and a label a
verifier gives its trust roots means something else in the next
verifier. Only the holder of the key can issue under its fingerprint,
so the principal names the same signer wherever it is read. The legacy
id of a key is too short for this and is not accepted.

```
$ openssl x509 -in root.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
```

The fingerprint is of the key, not of the certificate, so it survives a
root that is reissued or cross-signed with the same key.

**The name** is one name of the certificate, written with its kind:

| Kind     | Name                                                             |
| -------- | ---------------------------------------------------------------- |
| `dns`    | A DNS name among the subject alternative names.                  |
| `email`  | An email address among them.                                     |
| `uri`    | A URI among them.                                                |
| `ip`     | An IP address among them.                                        |
| `cn`     | The common name of the subject, when there are none of the above. |

A certificate with several names yields one identity for each, all
under the same root. DNS names are written in lowercase, as they compare
without regard to case; the other names are written as the certificate
has them. The distinguished name of the subject is a record, not a name,
and is not part of the principal.

The identities of a signer are only made from a chain as it is
validated, and the root they name is one of the roots the verifier
trusts, never a certificate the chain brought with it.

The trust roots a verifier is configured with decide whether a chain
validates at all. The principal then records which root it validated
to, so a policy does not depend on what else the verifier trusts.

A verifier may be configured to trust an intermediate, with or without
the root above it. The signer is named under every trusted certificate
its chain passes through, so a certificate issued by an intermediate
that is trusted along with its root has two principals for each name:

```text
x509::sha256:<root key>::email:release@example.com
x509::sha256:<intermediate key>::email:release@example.com
```

A policy that pins the root accepts what any authority under it issued;
one that pins the intermediate, only what that authority issued. What a
signer is called does not depend on how the file of trusted certificates
was put together, and never on the certificates a signature brings with
it: those help build the chain and name nobody.

## Spec — principal + matcher semantics

A spec is the canonical string form when matcher fields are populated.
It extends the principal grammar with a parenthetical annotation block
that names which fields are matchers and what kind each matcher is:

```
<type>(<field>=<kind>[/i][, …])::<slot>::<slot>
```

When no matchers are set, **`Spec()` returns the same string as
`Principal()`**. The annotations only appear when needed.

```go
fmt.Println(id.Spec())  // pure form: sigstore::issuer::identity
                        // rich form: sigstore(identityMatch=regex)::issuer::pattern
```

`NewIdentityFromSpec` is the **lenient** parser. It accepts:

1. Every form `NewIdentityFromPrincipal` accepts.
2. The legacy single-token form `sigstore(regexp)::issuer::identity`
   (sets `Mode=regexp` on the resulting `IdentitySigstore`).
3. The rich form with field-level annotations.

### The annotation grammar

Inside the parens, comma-separated entries name a field and bind it to
a `StringMatcher` kind. The matcher's value comes from the slot at the
same position as the legacy field that the annotation displaces.

| Token                  | Meaning                                        |
| ---------------------- | ---------------------------------------------- |
| `<field>=<kind>`       | This field becomes a `StringMatcher` of kind.  |
| `<field>=<kind>/i`     | …with `case_insensitive = true`.               |
| `regexp`               | Legacy single-token marker (sigstore only).    |

`<kind>` is one of `exact`, `regex`, `prefix`, `glob` — the four
`StringMatcher` kinds.

### Slot semantics

Each variant has a fixed positional slot layout. Every annotation
binds to a specific slot; unannotated slots fall through to the
legacy field at that position.

| Variant    | Slot 1                | Slot 2          |
| ---------- | --------------------- | --------------- |
| `sigstore` | issuer / `issuerMatch`  | identity / `identityMatch` |
| `key`      | type / `typeMatch`      | id / `idMatch`             |
| `spiffe`   | trust-domain / `trustDomainMatch` (or whole URI / `svidMatch` in single-slot form) | path / `pathMatch` |

So `sigstore(issuerMatch=regex)::https://.*::user@example.com` produces:

```go
&Identity{Sigstore: &IdentitySigstore{
    IssuerMatch: &StringMatcher{Kind: &StringMatcher_Regex{Regex: "https://.*"}},
    Identity:    "user@example.com",   // unannotated → legacy field
}}
```

Mixing annotated and unannotated slots is supported and combines with
AND semantics at match time (see identity-matching.md).

### Per-type examples

#### Sigstore

```text
# pure
sigstore::https://accounts.google.com::user@example.com

# legacy (regexp marker)
sigstore(regexp)::https://.*::.*@example\.com

# single matcher, other slot is legacy
sigstore(identityMatch=regex)::https://accounts.google.com::.*@example\.com

# both slots as matchers
sigstore(issuerMatch=exact,identityMatch=regex)::https://accounts.google.com::.*@example\.com

# case-insensitive
sigstore(identityMatch=regex/i)::https://accounts.google.com::USER@example\.com
```

#### Key

```text
# pure
key::rsa::1234abcdef

# matcher on id (e.g. fingerprint prefix)
key(idMatch=prefix)::rsa::1234

# matcher on both
key(typeMatch=exact,idMatch=glob)::rsa::ab*
```

The `signing_fingerprint` field and `SigningFingerprintMatch` matcher
are intentionally **not** encoded in `Spec` — they are rarely set on
CLI-authored policies. Use the proto directly when you need them.

#### SPIFFE

SPIFFE has two annotated forms because the bare principal is already a
URI (one slot, not two):

```text
# pure — no annotations
spiffe://prod.example.org/workload/api

# single-slot: match the whole URI as a regex
spiffe(svidMatch=regex)::^spiffe://prod\..*/workload$

# two-slot: match the components separately
spiffe(trustDomainMatch=exact,pathMatch=glob)::prod.example.org::/api/*
```

The single- and two-slot forms are mutually exclusive; mixing
`svidMatch` with `trustDomainMatch`/`pathMatch` in a single spec is
not supported (use the proto directly).

#### Ref

References carry no matcher semantics; their `Spec` and `Principal`
are identical: `ref:<id>`.

### Round-trip guarantee

`NewIdentityFromSpec(s).Spec() == s` for every well-formed spec the
emitter would produce. This includes:

- pure forms (where `Spec` collapses to `Principal`),
- legacy `sigstore(regexp)::…`,
- the rich form with any combination of annotations and slot fallbacks.

Forms not produced by `Spec` (e.g. mixed `svidMatch`+`trustDomainMatch`,
or `signingFingerprintMatch`) are not guaranteed to round-trip — the
proto is always the source of truth.

### What `Spec` does NOT encode

Spec is scoped to the dominant CLI use case: per-variant principal-slot
matchers. It does **not** encode:

| Field / feature                          | Where it lives instead                            |
| ---------------------------------------- | ------------------------------------------------- |
| `Identity.Matchers` (outer slice)        | Use the proto / config file directly.             |
| `IdentityKey.SigningFingerprint(_match)` | Set on the proto; rarely useful in a CLI flag.    |
| `IdentitySpiffe.TrustRoots`              | Verifier configuration, not signer identity.      |
| Mixed sigstore legacy `Mode` + matchers  | Use the proto (Spec emits one form or the other). |

If you need full fidelity, serialize the proto — Spec is a string
ergonomic, not a wire format.

## Slug — compatibility alias

`Slug()` and `NewIdentityFromSlug` are deprecated aliases for `Spec`
and `NewIdentityFromSpec`, retained because earlier callers depended
on the rich form (`sigstore(regexp)::…`) being emitted from a
"canonical name" function. New code should use `Spec` (rich) or
`Principal` (pure) based on intent.

## Choosing between Principal and Spec

| Use case                                                | Use      |
| ------------------------------------------------------- | -------- |
| Logs, audit, error messages, telemetry IDs              | `Principal` |
| Comparing two signers for identity equality             | `Principal` |
| Storing a policy in a config file as a one-line string  | `Spec`      |
| `--identity=…` CLI flags                                | `Spec`      |
| Round-tripping a verified identity back to a fixture    | `Principal` (no matcher state to encode) |
| Authoring a regex-based sigstore policy                 | `Spec` (or the proto)                    |

## Quick reference

```text
Principal      Spec
─────────      ────
sigstore::…    sigstore::…                         (no matchers)
sigstore::…    sigstore(regexp)::…                 (legacy Mode=regexp)
sigstore::…    sigstore(identityMatch=regex)::…    (rich, one matcher)
key::…         key(idMatch=glob)::…                (rich)
ref:id         ref:id                              (no matchers possible)
spiffe://…     spiffe://…                          (no matchers)
spiffe://…     spiffe(svidMatch=regex)::pattern    (rich, single-slot)
spiffe://…     spiffe(trustDomainMatch=exact,pathMatch=glob)::td::path  (rich, two-slot)
x509::…        x509::…                             (no matchers)
```

```go
// Constructors
api.NewIdentityFromPrincipal(s)  // strict — pure forms only
api.NewIdentityFromSpec(s)       // lenient — pure + legacy + rich
api.NewIdentityFromSlug(s)       // deprecated alias for NewIdentityFromSpec

// Emitters
id.Principal()  // pure identifier
id.Spec()       // rich form (== Principal when no matchers set)
id.Slug()       // deprecated alias for Spec
```

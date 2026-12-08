# Identities and identity matching

This document describes how signer identities are represented and how a
policy's expected identity is matched against the identities surfaced by
verification.

All types live in the `api/v1` package
(`proto/carabiner/signer/v1/identity.proto` and
`proto/carabiner/signer/v1/matcher.proto`).

## Overview

After a signature is verified, the result carries one or more *signer
identities* — records describing **who** produced the signature. A
policy declares an *expected identity*: the same `Identity` proto, but
populated with constraints (exact literals or matchers). Matching
answers: did any verified signer satisfy the policy's expectation?

```go
sv.MatchesIdentity(expected *Identity) bool
```

An `Identity` carries exactly one variant:

| Variant    | Go type             | Used when                                                                              |
| ---------- | ------------------- | -------------------------------------------------------------------------------------- |
| `Sigstore` | `*IdentitySigstore` | Signer is a Fulcio-issued cert (OIDC-backed).                                          |
| `Key`      | `*IdentityKey`      | Signer is a raw public key (RSA / ECDSA / Ed25519 / GPG / SSH).                        |
| `Spiffe`   | `*IdentitySpiffe`   | Signer is an X.509-SVID from a SPIFFE/SPIRE trust domain.                              |
| `X509`     | `*IdentityX509`     | Signer holds a certificate from an organization's own PKI.                             |
| `Ref`      | `*IdentityRef`      | Placeholder pointing to an identity defined elsewhere (e.g., at a policy-set level).   |

Plus — new — a top-level `matchers` slice carrying arbitrary predicates:

```
message Identity {
    // ... variant oneof ...
    repeated Matcher matchers = 10;
}
```

Variant + `matchers` are AND'd. A signer is accepted when its variant
passes the variant-specific check **and** every outer matcher passes
against a field of that same signer.

## Principal — the canonical identity string

Every identity has a stable string form, its **principal**, that names
who signed without carrying match semantics:

| Variant    | Principal format                                  |
| ---------- | ------------------------------------------------- |
| `Sigstore` | `sigstore::<issuer>::<identity>`                  |
| `Key`      | `key::<type>::<id>`                               |
| `Ref`      | `ref:<id>`                                        |
| `Spiffe`   | `<svid>` — the SPIFFE URI itself                  |
| `X509`     | `x509::<root>::<kind>:<name>`                     |

`Identity.Principal()` emits it; `NewIdentityFromPrincipal(s)` parses
strictly (matcher annotations rejected). When you need the rich form
that also encodes matcher semantics, use `Identity.Spec()` /
`NewIdentityFromSpec` — see [principals.md](principals.md) for the
full grammar.

The deprecated names `Slug()` / `NewIdentityFromSlug` are compat
aliases for `Spec` / `NewIdentityFromSpec` and still work; prefer the
explicit names going forward.

## The matcher layer (new, canonical)

The matcher layer separates "who the signer is" (variant fields) from
"how the policy matches" (matchers). Two places to place matchers,
both serialized via `Matcher` / `StringMatcher` from `matcher.proto`:

1. **Per-variant convenience fields** (`*_match`) — embedded on each
   identity variant. Ergonomic for single-field constraints; read at
   match time alongside legacy fields.
2. **Outer `matchers` slice** on `Identity` — the canonical, fully
   expressive form. Each entry targets a dotted field path.

Both are AND'd; an empty outer slice is trivially satisfied.

### `StringMatcher`

```proto
message StringMatcher {
    oneof kind {
        string exact  = 1;
        string regex  = 2;
        string prefix = 3;
        string glob   = 4;
    }
    bool case_insensitive = 5;
}
```

Semantics:

| Kind     | Semantics                                                                                |
| -------- | ---------------------------------------------------------------------------------------- |
| `exact`  | Byte-exact equality.                                                                     |
| `regex`  | Go regular expression, **anchored to the full input** (`^(?:pattern)$` applied internally). Prefix-collision attacks via unanchored patterns are not possible. |
| `prefix` | `strings.HasPrefix`.                                                                     |
| `glob`   | `path.Match` — shell-style glob (`*`, `?`, `[...]`). **`*` does not cross `/`** (path-component granularity). |

`case_insensitive` applies to all kinds. For `regex` it prepends `(?i)`
to the compiled pattern; for other kinds both sides are lowercased
before comparison.

### `Matcher` — outer form

```proto
message Matcher {
    string field = 1;
    oneof kind {
        StringMatcher string = 2;
        // More kinds coming: Int, Bool, Duration, Time, List.
    }
}
```

`field` is a dotted path. `"principal"` is a universal field valid
against any variant. Other paths are variant-qualified:

| Field                   | Resolves to                                                               |
| ----------------------- | ------------------------------------------------------------------------- |
| `principal`             | `Identity.Principal()` — works for any variant                            |
| `sigstore.issuer`       | `Sigstore.Issuer` (signer must be sigstore)                               |
| `sigstore.identity`     | `Sigstore.Identity`                                                       |
| `sigstore.source_repository_uri` | `Sigstore.SourceRepositoryUri`                                   |
| `sigstore.build_config_uri` | `Sigstore.BuildConfigUri`                                             |
| `sigstore.build_trigger` | `Sigstore.BuildTrigger`                                                  |
| `sigstore.source_repository_ref` | `Sigstore.SourceRepositoryRef`                                   |
| `key.id`                | `Key.Id`                                                                  |
| `key.type`              | `Key.Type`                                                                |
| `key.signing_fingerprint` | `Key.SigningFingerprint`                                                |
| `spiffe.svid`           | `Spiffe.Svid` (the full `spiffe://…` URI)                                 |
| `spiffe.trust_domain`   | **virtual**: parsed from the signer's `Spiffe.Svid` at eval time          |
| `spiffe.path`           | **virtual**: parsed from the signer's `Spiffe.Svid` at eval time          |
| `x509.root`             | `X509.Root` (the fingerprint of the key of the root)                      |
| `x509.name`             | `X509.Name` (`<kind>:<name>`)                                             |

When a matcher's field isn't applicable to the signer's variant
(e.g. `spiffe.path` on a sigstore signer), or names an unknown field,
the matcher **fails closed** for that signer.

## Sigstore identities

### Fields

| Field           | Meaning                                                                   |
| --------------- | ------------------------------------------------------------------------- |
| `Issuer`        | OIDC issuer (legacy — prefer `IssuerMatch`).                              |
| `Identity`      | Subject claim (legacy — prefer `IdentityMatch`).                          |
| `Mode`          | `exact` (default) or `regexp` — applies to legacy `Issuer`/`Identity`.    |
| `IssuerMatch`   | `StringMatcher` applied to the signer's issuer.                           |
| `IdentityMatch` | `StringMatcher` applied to the signer's identity.                         |
| `SourceRepositoryUriMatch` | `StringMatcher` applied to the signer's source repository URI. |
| `BuildConfigUriMatch` | `StringMatcher` applied to the workflow the certificate was issued for (for a reusable workflow, the calling workflow). |
| `BuildTriggerMatch` | `StringMatcher` applied to the event that triggered the run, for example `release` or `push`. |
| `SourceRepositoryRefMatch` | `StringMatcher` applied to the ref the run was for, for example `refs/tags/v1.2.3`. |

### Matching rules (new + legacy combined)

When **only the legacy fields are set**, the historical contract
applies: both `Issuer` and `Identity` must be non-empty. `Mode` chooses
literal-equality or anchored-regex semantics for the pair. A
half-specified legacy policy (only Issuer or only Identity, no
matchers) is treated as malformed and matches nothing.

When **matchers are used** (with or without legacy fields), each set
matcher must pass independently. Matcher-only policies can pin just
one axis (e.g. issuer_match without any identity constraint) — a
new capability over the legacy shape.

`BuildTriggerMatch` and `SourceRepositoryRefMatch` are the exception: an
event like `release` or a ref like `refs/tags/v1.2.3` exists in every
repository, so on their own they would match a run of anyone's
workflow. They only refine an identity and need an identity, source
repository URI or build config URI constraint next to them. An issuer
alone doesn't count, it names a whole platform like GitHub Actions. A
policy without one is invalid and matches nothing.

Legacy and matchers combine with AND semantics: all set constraints
must pass.

### Example — new form

```go
policy := &Identity{
    Sigstore: &IdentitySigstore{
        IssuerMatch:   &StringMatcher{Kind: &StringMatcher_Exact{Exact: "https://token.actions.githubusercontent.com"}},
        IdentityMatch: &StringMatcher{Kind: &StringMatcher_Regex{Regex: `https://github\.com/myorg/repo/.+@refs/tags/v.+`}},
    },
}
```

### Example — legacy (still works)

```go
mode := SigstoreModeRegexp
policy := &Identity{
    Sigstore: &IdentitySigstore{
        Mode:     &mode,
        Issuer:   `https://token\.actions\.githubusercontent\.com`,
        Identity: `https://github\.com/myorg/repo/.+@refs/tags/v.+`,
    },
}
```

Both policies behave identically — regex is anchored in both cases.

### Deprecation plan for sigstore legacy fields

The `Mode` + regex-in-string shape predates the matcher layer and
conflates identity facts with match semantics. The plan:

1. **Now**: both forms coexist. `Mode`/`Issuer`/`Identity` are not
   yet marked `deprecated = true` in the proto to keep codegen
   warnings quiet while ampel and other consumers migrate.
2. **Next release**: add `[deprecated = true]` on `Mode` (and possibly
   `Issuer`/`Identity` as string-shaped regex carriers) once
   downstream policy schemas support the matcher form.
3. **Major version**: remove the deprecated fields.

In the meantime, prefer `IssuerMatch` / `IdentityMatch` for new
policies.

## Key identities

### Fields

| Field                       | Meaning                                                                                        |
| --------------------------- | ---------------------------------------------------------------------------------------------- |
| `Id`                        | Fingerprint of the key: the one of its format for a GPG or SSH key, the hash of its standard encoding otherwise. See [Fingerprint forms](#fingerprint-forms). |
| `Type`                      | Scheme string (e.g. `rsa`, `ecdsa-sha2-nistp256`, `ed25519`). Optional.                        |
| `Data`                      | PEM public key / OpenPGP armored block / SSH public key line — used for normalization and to compute the forms of the fingerprint, never matched directly. |
| `SigningFingerprint`        | GPG subkey fingerprint that produced the signature. Optional on policy; populated on signers. |
| `IdMatch`                   | `StringMatcher` applied to `Id` **OR** `SigningFingerprint` (disjunction preserved).          |
| `TypeMatch`                 | `StringMatcher` applied to `Type` — strict (always evaluated when set).                       |
| `SigningFingerprintMatch`   | `StringMatcher` applied to `SigningFingerprint` — strict when set.                            |

`Data` has no matcher — PEM blobs aren't pattern-matched. Pin via
`IdMatch` on the derived fingerprint.

### Normalization

When a policy has `Data` but no `Id`, the matcher clones it and calls
`Normalize()`, which parses the key material and fills in `Id`, with the
fingerprint of the key, and `Type`. The caller's policy object isn't
mutated. Such a policy is matched by any form of the fingerprint of its
key, not just the one `Normalize()` writes.

A policy with neither `Id` nor `IdMatch` nor `Data` can't match
anything.

### Fingerprint forms

A key that has no fingerprint of its format (an RSA, ECDSA or Ed25519
key in PEM) is named by the hash of its standard encoding, which is
written in three forms. [principals.md](principals.md#key-fingerprints)
defines them:

| Form   | Example                                                                   |
| ------ | ------------------------------------------------------------------------- |
| Long   | `sha256:15d13a8e584c16142377ce611c33d6ffa1acda7989b3a18c5e9df96dc055f363` |
| Short  | `15d13a8e584c16142377ce611c33d6ff`                                        |
| Legacy | `d3461e2c09bc2553` (deprecated)                                           |

A verified signer is reported with the long form, and a policy may name
the key by any of the three:

- A signer **answers to every form** of its fingerprint when it carries
  its key in `Data`, which the signers a verification reports do. A
  policy that pins a legacy id keeps matching.
- A signer that carries **no key** answers to the id it has and, when
  that is a long fingerprint, to the short one, which is the start of
  it. Its legacy id cannot be computed.
- A signer named by the fingerprint of an **SSH key** also answers to
  the long and short fingerprints of the key under it, when it carries
  the key: an SSH key is one key, whichever way it is written. It has no
  legacy id.
- A signer named by the fingerprint of a **GPG key** answers to that
  alone. Its id names the primary key, where the key it carries is the
  one that signed, which may be a subkey.

The key in `Data` is only used when one of its fingerprints is the
signer's `Id`.

### Matching rules

String comparisons on legacy `Id` and `SigningFingerprint` are
**case-insensitive** (hex fingerprints appear in both cases), with one
exception: SSH fingerprints (`SHA256:…`) are base64, where case carries
information, so the hash of one is compared **exactly**. The `SHA256:`
label only names the algorithm and is accepted in any case. An id with
the label and anything but a hash after it matches nothing and fails
validation. [principals.md](principals.md#key-fingerprints) describes
the forms an id takes and how they are told apart.
`StringMatcher` case-insensitivity is opt-in via the
`case_insensitive` flag.

For each signer:

1. **Id dimension** (required via `Id` or `IdMatch`):
   - Legacy `Id`: must equal `signer.SigningFingerprint` or one of the
     forms of `signer.Id` (case-insensitive; exact for SSH
     fingerprints).
   - `IdMatch`: applied against `signer.SigningFingerprint` and every
     form of `signer.Id`; accepts if any passes (preserves the
     disjunction semantic). A loose pattern has more strings to match
     than the id it was written for.
2. **Type** (optional):
   - Legacy `Type`: narrows only when **both** sides are non-empty.
   - `TypeMatch`: strict — when set, the signer's type must satisfy
     it regardless of whether the signer has a type at all.
3. **Signing fingerprint pin** (optional):
   - Legacy `SigningFingerprint`: exact pin, compared the way `Id` is.
   - `SigningFingerprintMatch`: strict when set.

### GPG: the three policy shapes

For GPG keys a verified signer carries both a primary fingerprint (`Id`)
and — when the signature was made by a subkey — a subkey fingerprint
(`SigningFingerprint`). Three useful policy shapes:

| Intent                                        | `policy.Id`  | `policy.SigningFingerprint` | Matches                                                             |
| --------------------------------------------- | ------------ | --------------------------- | ------------------------------------------------------------------- |
| Trust this key, any subkey                    | primary FP   | *empty*                     | Any signature by this key.                                          |
| Trust only a specific subkey                  | subkey FP    | *empty*                     | Only signatures made by that subkey.                                |
| Strict: this primary + this exact subkey      | primary FP   | subkey FP                   | Primary matches AND the exact subkey was used.                      |

All three work identically with `IdMatch` and `SigningFingerprintMatch`
if you want pattern semantics (e.g. any fingerprint with a given
prefix).

### SSH keys

A signer that used an SSH key has the fingerprint of the key as its
`Id`, written the way OpenSSH prints it (`SHA256:` and the base64 of the
hash), and the scheme of the underlying key as its `Type`. It has no
`SigningFingerprint`. It also answers to the long and short fingerprints
of the key under it (see [Fingerprint forms](#fingerprint-forms)).

A policy names the key by that fingerprint, or carries the line of the
`.pub` file in `Data` and lets normalization derive it:

```go
&IdentityKey{Id: "SHA256:nzPv/9uwC5nIic8SUw3EYVUOPycf1vDtFcpSar/D7QU"}
&IdentityKey{Data: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICHIc/Qxgy2hOWMpP4qUdEZpc11c1KpEda8EVnXiRQJg"}
```

See [ssh-keys.md](ssh-keys.md) for the rest.

## SPIFFE identities

### Fields

| Field                | Meaning                                                                                          |
| -------------------- | ------------------------------------------------------------------------------------------------ |
| `Svid`               | Canonical SPIFFE ID URI (e.g. `spiffe://prod.example.org/workload/api`).                         |
| `TrustRoots`         | PEM-encoded SPIRE upstream CA root(s) used by the verifier. **Not consulted during matching** — it's trust material, not a match predicate. |
| `SvidMatch`          | `StringMatcher` applied to the full signer SVID URI.                                             |
| `TrustDomainMatch`   | `StringMatcher` applied to the trust-domain component **parsed from the signer's svid** at eval time. |
| `PathMatch`          | `StringMatcher` applied to the path component parsed from the signer's svid at eval time.       |

### Matching rules

`Svid`, `SvidMatch`, `TrustDomainMatch`, and `PathMatch` all AND
together. At least one must be set; a policy with none of them is
rejected (to avoid a policy that says "accept any SPIFFE signer
regardless of identity").

- `Svid` (if set): exact URI match against `signer.Svid`.
- `SvidMatch`: `StringMatcher` against the full URI.
- `TrustDomainMatch` / `PathMatch`: parse the signer's `Svid` via
  `spiffeid.FromString`; if it doesn't parse, these matchers fail
  closed for that signer.

### Examples

```go
// Pin the whole SVID URI.
policy := &Identity{Spiffe: &IdentitySpiffe{Svid: "spiffe://prod.example.org/workload/api"}}

// Accept any workload in a trust domain.
policy := &Identity{Spiffe: &IdentitySpiffe{
    TrustDomainMatch: &StringMatcher{Kind: &StringMatcher_Exact{Exact: "prod.example.org"}},
}}

// Trust domain + path glob.
policy := &Identity{Spiffe: &IdentitySpiffe{
    TrustDomainMatch: &StringMatcher{Kind: &StringMatcher_Exact{Exact: "prod.example.org"}},
    PathMatch:        &StringMatcher{Kind: &StringMatcher_Prefix{Prefix: "/workload/"}},
}}
```

## X.509 identities

An X.509 identity is a signer certified by a PKI that is neither
sigstore nor SPIFFE. It is its own variant: a certificate from a private
authority never satisfies a sigstore or a SPIFFE expectation, whatever
names it carries.

### Verifying

`VerifyStatement` reports X.509 identities when the verifier trusts
certificates of a PKI:

```go
v := signer.NewVerifier(func(o *options.Verifier) {
    o.TrustedCertificatesPath = "pki-roots.pem"
})
res, err := v.VerifyStatement(artifact)
```

A bundle goes to the PKI verifier when its certificate is neither a
sigstore certificate (it has no Fulcio extension) nor a SPIFFE SVID (it
has no `spiffe://` URI). The trusted file holds roots, or intermediates
to trust as they are; anything in it that is not a certificate is
refused.

The chain is validated at the time of the bundle's trusted timestamp, so
a signature outlives its certificate. A bundle with no timestamp
verifies while the certificate is valid, unless `RequireTimestamp` is
set. A bundle whose timestamps cannot be validated is `UNVERIFIABLE`.
Revocation is not checked.

`VerifyBundle` and `VerifyParsedBundle` return the result of the
sigstore API, which cannot describe these signers: for such a bundle
they return an error that wraps `api.ErrUnverifiable`.

### Fields

| Field  | Meaning                                                                                              |
| ------ | ---------------------------------------------------------------------------------------------------- |
| `Root` | Fingerprint of the public key of the certificate the chain validated to: a root, or an intermediate the verifier trusts. Long on signers; long or short on a policy. |
| `Name` | One name of the certificate, as `<kind>:<name>`: `dns`, `email`, `uri`, `ip`, or `cn` for a certificate with no subject alternative name. |

A certificate with several names yields one identity for each, under
every trusted certificate its chain passes through.
[principals.md](principals.md#x509-principals) says why the root is
named by its key.

### Matching rules

For each signer, both must pass:

1. **Root**: the policy's fingerprint must be that of the signer's
   root, in its long or its short form, compared without regard to case.
   The legacy id of a key is not accepted.
2. **Name**: must equal the signer's name exactly, kind included.

A policy that lacks either, or whose root or name is malformed, matches
nothing. There are no `*_match` fields yet; use the outer matchers on
`x509.name` and `x509.root` for patterns.

### Example

```go
// A release certificate issued under the organization's root.
&IdentityX509{
    Root: "sha256:b0b56335468561f5bb9fa12d801784a633a572705d34f32b643445dfa8b005d1",
    Name: "email:release@example.com",
}
```

## Outer matchers

The canonical place to express matcher constraints, usable against any
variant. Each entry targets a field path and carries a `StringMatcher`
(the only kind today; more coming).

```go
policy := &Identity{
    Sigstore: &IdentitySigstore{ /* variant selection */ },
    Matchers: []*Matcher{{
        Field: "sigstore.issuer",
        Kind: &Matcher_String_{String_: &StringMatcher{
            Kind: &StringMatcher_Exact{Exact: "https://accounts.google.com"},
        }},
    }, {
        Field: "principal",
        Kind: &Matcher_String_{String_: &StringMatcher{
            Kind: &StringMatcher_Regex{Regex: `sigstore::.*@example\.com$`},
        }},
    }},
}
```

**Semantics**: every outer matcher must pass, on the same signer that
passed the variant check. A matcher targeting a field that doesn't
apply to the signer's variant fails closed.

## Validation

`Identity.Validate()` checks:

- Exactly one variant is set.
- The selected variant's required fields are present (issuer+identity
  for sigstore legacy, id-or-data-or-id_match for key, at least one
  constraint for spiffe, root and name for x509).
- SPIFFE `Svid` parses as a valid SPIFFE ID.
- X.509 `Root` is a long or short fingerprint and `Name` is
  `<kind>:<name>` with a known kind.
- All `StringMatcher` regex patterns compile (anchored, with optional
  `(?i)`).
- All `StringMatcher` glob patterns are well-formed per
  `path.Match`.
- Outer matchers have a non-empty `field`.

Catching these at policy-load time rather than match time lets ampel
surface authoring errors immediately.

## References

`IdentityRef` holds a single `Id` pointing at an identity defined
outside the policy (typically in a shared policy-set definition). It
has no matching logic here — the calling layer must resolve the
reference to a concrete variant before calling `MatchesIdentity`. An
unresolved `Ref` falls through `MatchesIdentity`'s dispatcher and
returns `false`.

Principal form: `ref:<id>`.

## Quick reference

| You want to match…                                           | Set on `*Identity`                                                                 |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------- |
| Any signer from an OIDC issuer + subject (exact)             | `Sigstore{IssuerMatch: exact, IdentityMatch: exact}`                               |
| Sigstore with wildcard on subject                            | `Sigstore{IssuerMatch: exact, IdentityMatch: regex}`                               |
| Sigstore: accept any identity from one issuer                | `Sigstore{IssuerMatch: exact}`                                                     |
| A raw key by its id                                          | `Key{Id}`                                                                          |
| A key by a matcher (prefix, regex)                           | `Key{IdMatch: …}`                                                                  |
| A GPG primary, any subkey                                    | `Key{Id: <primary FP>}`                                                            |
| A specific GPG subkey                                        | `Key{Id: <subkey FP>}`                                                             |
| A GPG primary *and* a specific subkey                        | `Key{Id: <primary FP>, SigningFingerprint: <subkey FP>}`                           |
| An SSH key                                                   | `Key{Id: "SHA256:…"}` (exact, case-sensitive)                                      |
| A specific SPIFFE workload                                   | `Spiffe{Svid: "spiffe://td/path"}`                                                 |
| Any workload in a SPIFFE trust domain                        | `Spiffe{TrustDomainMatch: exact}`                                                  |
| A reference defined elsewhere                                | `Ref{Id}` (caller must resolve)                                                    |
| Cross-cutting: principal regex on any variant                | `Matchers: [{Field: "principal", String: {Regex: …}}]`                             |
| Variant pinned, additional constraint on a non-primary field | variant + `Matchers: [{Field: "sigstore.issuer", …}]` (etc.)                       |

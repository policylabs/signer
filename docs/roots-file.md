# The roots file

The roots file says which authorities an installation deals with. The
package embeds one (`sigstore/sigstore-roots.json`) that names the
public sigstore instance and GitHub's; `--sigstore-roots`, or
`options.WithSigstoreRootsPath`, replaces it.

```json
{
  "roots": [
    { "id": "sigstore", "tuf-root-url": "https://tuf-repo-cdn.sigstore.dev", "...": "..." },
    { "id": "github", "tuf-root-url": "https://tuf-repo.github.com", "...": "..." }
  ]
}
```

The entry is this package's own format. Two of its values are sigstore's
formats, read as sigstore defines them and with nothing added:

| Value            | Format                                  |
| ---------------- | --------------------------------------- |
| `signing-config` | a sigstore signing config (v0.2)        |
| `trusted-root`   | a sigstore trusted root                 |

## Kinds of entry

An entry is one of two kinds, named by its `kind`.

### A sigstore instance

`"kind": "sigstore"`, or no `kind` at all. It is a Fulcio certificate
authority with what goes with it, and the bundles signed under it verify
against the entry.

Its trusted root comes from one of:

- its TUF repository (`tuf-root-url`), the way the embedded entries get
  theirs, with a copy embedded in the package to start from; or
- the entry itself, as `trusted-root`. The root is then exactly what the
  file says: it is never refreshed and no TUF repository is contacted.
  It must hold at least one certificate authority.

### A timestamp authority alone

`"kind": "tsa"`. Its timestamps are trusted, and it can be asked for
them when it names a URL. It is nothing else: it does not verify
sigstore bundles and it does not sign.

```json
{
  "id": "example-tsa",
  "kind": "tsa",
  "signing-config": {
    "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
    "tsaUrls": [
      {
        "url": "https://tsa.example.com/api/v1/timestamp",
        "majorApiVersion": 1,
        "validFor": { "start": "2025-01-01T00:00:00Z" },
        "operator": "example.com"
      }
    ],
    "tsaConfig": { "selector": "ANY" }
  },
  "trusted-root": {
    "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
    "timestampAuthorities": [ { "...": "the certificate chain of the authority" } ]
  }
}
```

The certificate chain of an authority goes from the certificate that
signs its timestamps to its root, which comes last.
[Signing with a PKI](pki.md#a-timestamp-authority-of-your-own) has a
whole entry.

The entry must:

- carry its `trusted-root`, with at least one timestamp authority and
  nothing else: no certificate authority and no transparency log;
- have no TUF repository (`tuf-root-url`, `tuf-root-path`, `root-data`);
- have no `oidc-config`, no `verifier-config` and no `rekor-append`;
- name timestamp authorities only in its `signing-config`, if it has
  one. Without one the authority is trusted but never asked.

A timestamp authority is not a sigstore instance wherever it is in the
file. Sigstore bundles are not verified against it, it is never the
instance to sign with, though it comes first, and naming it as one
(`--sigstore-instance`) is an error. A file of timestamp authorities
alone has no sigstore instance: sigstore bundles are then
`UNVERIFIABLE`, which is how to switch sigstore off.

## Timestamps

The timestamp of a bundle is validated with the timestamp authorities
of every entry of the file, sigstore instances and timestamp
authorities alone, wherever they are in it. A timestamp from any of
them is trusted. Taking an entry out of the file stops trusting its
authority.

The trusted root of every entry is resolved to collect them, the first
time a bundle carries a timestamp. If one cannot be resolved the
verification does not conclude: a timestamp of that entry's authority
would otherwise be reported as one that does not verify.

When signing, the authority asked for the timestamp is the one of the
first entry of the file that names any (`tsaUrls` in its
`signing-config`), whatever its kind. The order of the file decides: an
authority of one's own is asked by putting its entry ahead of the
others. An entry that is trusted but names no URL is passed over. This
applies to the signers that have no sigstore instance of their own,
such as SPIFFE; signing with a sigstore instance asks that instance's
authority.

This is how SPIFFE bundles have their timestamps validated. Sigstore
bundles are verified against one sigstore instance at a time, with that
instance's own authorities.

## Loading

A file with an entry that breaks the rules of its kind, or with a kind
that is not one of the two, does not load. The error names the entry.

## The embedded roots

The embedded file and the trusted roots next to it
(`sigstore/roots/<id>.trusted_root.json`) are kept fresh by
`hack/refresh-roots`, which fetches the trusted root of every entry from
its TUF repository. Entries that carry their own trusted root have
nothing to refresh and are skipped.

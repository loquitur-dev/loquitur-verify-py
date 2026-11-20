# Errata

The errata of each release of `loquitur-verify-py`, newest first. `CHANGELOG.md` lists the same
corrections under `Errata` (and, for a key, under `Security`) in the section of the release that
carries them.

A release tag and its files never change, and the specification is cited by its bytes, so a
correction of a published text is made in a new release, never by editing the old one. An erratum
only describes better what a release already requires or does. A correction that changes what a
normative sentence requires, or a schema, the reason-code catalog, a vocabulary, the corpus, a
vector or the behavior of a verifier, is not an erratum: it is a change, made and classified as
`GOVERNANCE.md` of `loquitur-protocol` says.

## Errata in 0.1.1

These correct the text of release 0.1.0.

- `README.md`: `OFFLINE_REVIEW` means that nothing failed and a review reason holds; every
  requested check can still be established (`report-contract.md` section 3.2). The earlier
  sentence said the run could not establish everything requested.
- `CONTRIBUTING.md`: pull requests are merged with *Rebase and merge* only.
- `README.md`: for a declared file that is missing or does not match its digest, the narrative
  cites `INTEGRITY_OFFLINE_MANIFEST_FILE_MISMATCH`, whose catalog text speaks of modified
  evidence; the verifier establishes only that the file is missing or does not match. The
  catalog text itself is unchanged in this release.
- `SECURITY.md` and `threat-model.md` §15 of the protocol: the private key of the demo
  issuer key `demo-key-1` is in the public history of `loquitur-schemas`; the key is treated
  as compromised, is retired and must never be trusted for anything. The example of the
  trust-registry schema still lists it as `active`, as release 0.1.0 published it, since a
  documentation release changes no schema; release 0.2 is planned to list it as `revoked`.
- `CONTRIBUTING.md`: Dependabot's commits carry Dependabot's own sign-off line, whose address
  is not that of their author, and the maintainer reads each before it is merged. The earlier
  text said that every commit carries a sign-off matching its author.
- `CODE_OF_CONDUCT.md`: a conduct report that involves a vulnerability goes through
  `SECURITY.md`, or through a private channel agreed with the maintainer. The earlier text
  spoke of a "secure reporting channel", which `SECURITY.md` does not offer.
- `README.md`, "Compatibility": continuous integration runs the suite on Linux only; the
  maintainer also runs it on Windows, with no published record. The earlier text said the
  suite passes on Windows, which nothing published records.
- `README.md`, "Installation": that the narrative restates the catalog's wording, which can say
  more than the checks establish, that its compliance and executive
  voices are assertive by design, that for a registry entry it restates the issuer's own codes,
  which the verifier does not check, and that narrative renderers are outside conformance. The
  catalog text the narrative takes is unchanged in this release.
- `README.md`: a passing authorization ties the bundle to a registry entry signed by an
  authorized key; the earlier text said "a signed public commitment".
- `README.md`: the modules `runner`, `trust_root`, `trust_registry`, `registry_link` and
  `narrative` are provisional API whose names the maintainer intends to keep through the 0.x
  releases. The earlier text called them "stable provisional API".
- `GOVERNANCE.md`: the review a change needs is the maintainer's, and with one maintainer it is
  not independent.
- `src/loquitur/verify/narrative.py`, module docstring: without `loquitur-schemas` the renderer
  returns an empty `VerdictNarrative`, every audience `null`, as the code does. The earlier
  docstring said it composes a narrative without the catalog's prose. No code changes.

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
  as compromised, is retired and must never be trusted for anything.

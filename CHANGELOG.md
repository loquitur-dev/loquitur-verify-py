# Changelog

All notable changes to `loquitur-verify` are documented in this file.
The format follows Keep a Changelog conventions; the project targets
semantic versioning once the public API stabilizes.

## [0.1.1] - 2026-12-31

A documentation and conformance release of the 0.1 preview. It corrects and adds text, adds release
and repository checks, and fixes one departure of the verifier from the specification (see
"Fixed"); it changes no rule, schema, reason-code catalog, vocabulary, corpus or vector. The package
version is 0.1.1; besides that fix, the code of the package differs from 0.1.0 only in that number,
which a report gives as `tool_version`, and in docstrings. `ERRATA.md` lists the errata of this
release. `CONFORMANCE_CONSUMER.json` still names `loquitur-protocol-0.1.0` and the
release set `loquitur-release-set-0.1.0`: release 0.1.1 of the protocol changes no normative
artifact, and the corpus is the same.

### Errata
These corrections change wording only. None changes behavior, a schema, the reason-code catalog,
a vocabulary or a vector.
- `README.md`: `OFFLINE_REVIEW` means that nothing failed and a review reason holds; every
  requested check can still be established (`report-contract.md` section 3.2). The earlier
  sentence said the run could not establish everything requested.
- `CONTRIBUTING.md`: pull requests are merged with *Rebase and merge* only.
- `README.md`: for a declared file that is missing or does not match its digest, the narrative
  cites `INTEGRITY_OFFLINE_MANIFEST_FILE_MISMATCH`, whose catalog text speaks of modified
  evidence; the verifier establishes only that the file is missing or does not match. The
  catalog text itself is unchanged in this release.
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

### Changed
- `docs/maintainers/releasing.md`, "What is not claimed": only the wheel is reproducible. Two
  builds of the sdist from the same commit, with the same fixed epoch and pinned backend, give
  different bytes, so a rebuilt sdist cannot be checked against the released one by its digest;
  the released file is checked against `SHA256SUMS` and its attestation.
- `SECURITY.md`: the response times are set for one maintainer with no deputy; during an
  absence a report waits, and the 90 days count from the day it is received. The 90 days follow
  Google Project Zero's disclosure deadline, whose policy page is linked with the date it was
  read, and the process is based on ISO/IEC 29147 and ISO/IEC 30111.
- `README.md`: the status says that one person maintains the project and that the
  specification, the schemas package, both reference verifiers, their tools and their tests
  were written with the help of AI tools.
- `.github/workflows/ci.yml`, the `siblings` job: each sibling is checked out at a full commit
  SHA that the job names before the checkout and checks after it: on a tag, the sibling's tag of
  the same name, waited for up to 20 minutes; on a pull request, the sibling's branch of the same
  name as the pull request's, or else its default branch; on a push to the default branch, its
  default branch. The job read the head of each sibling's default branch on every run before.
  `tests/test_release_workflow.py` runs the step that names the commits and the step that
  checks them.
- `.github/workflows/ci.yml`, the `dco` job: a commit whose author is Dependabot, matched by name
  and address, is not held to a sign-off that matches its author, as `CONTRIBUTING.md` says of
  Dependabot's commits; every other commit still is. `tests/test_release_workflow.py` runs the
  step over commits it makes.

- `tools/release_checks.py`: a release tag needs the date in the heading of its `CHANGELOG.md`
  section, a day of the calendar; without a tag the undated heading is accepted, as before.
- `tests/test_corpus_roots.py`: a report with no `trust_registry` member does not reproduce a
  declared `null`.

### Fixed
- A conformance fix. When the host fails to read a member of the manifest, P1 or envelope layer
  (`manifest_read_failed`, `p1_read_failed`, `envelope_read_failed`), for instance a file another
  program holds locked or one without read permission, the run is now `OFFLINE_FAIL`, verdict
  `FAIL`, exit `1`, with the host error among its errors, as `report-contract.md` section 3.1 and
  `bundle-objects.md` section 6 require: the failure refuses the layer, and a refused layer fails.
  Release 0.1.0 reported `HOST_FAILURE`, exit `5`, when no other condition failed. The errors and
  the presence flags are unchanged. A receipt, a registry entry, a trust registry or a trust-root
  document the host fails to read refuses no layer, and its run is still `HOST_FAILURE`, exit `5`.
- With a registry entry, when the host fails to read `manifest.sha256` or a member the manifest
  declares, the link is now judged against the digest of `manifest.json` as loaded, as
  `registry-link.md` section 4 defines the manifest digest; 0.1.0 reported the link as not
  holding. Only a `manifest.json` the host fails to read leaves no manifest digest.
- `tests/test_corpus_roots.py` holds every corpus run that declares an outcome per intake to the
  intake of this verifier, `archive`, and compares a declared `trust_registry` of `null`, as
  `conformance-testing.md` section 6 requires; two negative controls built from corpus runs show
  that it reports each departure. The `siblings` CI job now extracts the conformance corpus that
  `loquitur-protocol` pins and runs these tests over it, failing instead of skipping without it.

### Security
- `SECURITY.md` and `threat-model.md` §15 of the protocol: the private key of the demo
  issuer key `demo-key-1` is in the public history of `loquitur-schemas`; the key is treated
  as compromised, is retired and must never be trusted for anything. The example of the
  trust-registry schema still lists it as `active`, as release 0.1.0 published it, since a
  documentation release changes no schema; release 0.2 is planned to list it as `revoked`.
- `pyproject.toml`, the runtime dependency and the `dev` extra: the `cryptography` floor is 50.0.0, the first release with no known advisory. The
  earlier floor, 48.0.1, admits releases affected by GHSA-m2h6-j472-rp4c and GHSA-jwv3-5hgf-82ww
  (X.509 verification, fixed in 49.0.0) and GHSA-g6cj-pr64-35w5 (PKCS#7 decryption, fixed in
  50.0.0); the verifier calls none of those functions. The `dependency-audit` job of `ci.yml` runs
  `pip-audit` over the dependencies and fails on a known advisory.

### Added
- `README.md`, "Reading a bundle", and `SECURITY.md`: the known costs within the input bounds, as
  `docs/preview-limitations.md` of `loquitur-protocol` lists them. A manifest that declares many
  deeply nested names costs much memory and time, and neither the registry entry nor the trust
  registry has a size bound.
- `README.md`: a section "How this project is built", the same in the four repositories.
- `README.md`: the license section says that Apache-2.0 includes a patent license, that a
  recipient who chooses MIT does not receive it, and that the project makes no other patent
  commitment.
- `allowed_signers`: the public SSH key that signs release tags, and in
  `docs/maintainers/releasing.md` how to check a tag with it and what the maintainer does if
  the key is compromised.
- `tools/check_commit_messages.py`, run by the `dco` job of the CI: commit messages are held to
  the commit-message rules of the style, with Dependabot's commits exempt, Dependabot matched by
  name and address together, and to the shapes of personal data and credentials below. The
  public-boundary tool says that it does not read commit messages and names this check.
- The public-boundary tool holds every tracked text file to the shapes of personal data and
  credentials: an email address other than the maintainer's GitHub no-reply address,
  Dependabot's addresses, the project's reporting address and those of the domains reserved for
  examples and tests; a path under a user's home directory; and a token in the form of a common
  service (GitHub, AWS, Slack, npm, PyPI, Google). A finding names the kind, the file and the
  line, never the value.
- `REUSE.toml` and `LICENSES/`: the copyright and license of every file, in the REUSE 3.3
  format, as `NOTICE` states them; no file carries a header of its own. A CI job runs
  `reuse lint`.
- `STABILITY.md`, linked from the README: what may change before 1.0.0, how a change is
  announced, that a breaking change gets a new protocol version and earlier vectors stay
  published, the gates of a profile's 1.0.0, and that nothing should be used for real assets
  before an independent review. The same text is in the four repositories.
- `ERRATA.md`: the errata of each release, with the rule for what an erratum is.
- `docs/maintainers/releasing.md`: a release made with the other repositories follows the order
  that `docs/maintainers/releasing.md` of `loquitur-protocol` gives.

## [0.1.0] - 2026-10-20

First release of `loquitur-verify`, the offline verifier for Loquitur evidence bundles, as a
preview.

### Added
- Offline verification of a bundle given as a directory or a ZIP archive, the `structure` and
  `integrity` checks: archive safety, bundle root discovery, the closed contracts of the
  manifest, P1 and envelope, their self-describing `sha256:` digests under the RFC 8785
  canonical JSON profile, and the local links between them. Input is read as I-JSON.
- The `link` check with `--registry-entry`, and the `authorization` check with
  `--trust-registry`: the issuer's key, judged at the operator's `--evaluation-time`, and the
  entry's signature; `--trust-root` authenticates the trust registry against a root key
  supplied out of band. Without an evaluation time, authorization is not established.
- One public key under two labels is an ambiguous key: authorization stops with
  `TRUST_REGISTRY_AMBIGUOUS_KEY` when the trust entry found shares its secp256k1 point with
  another trust entry of the registry, and root authentication with `AMBIGUOUS_ROOT_KEY` when
  the matched root shares its point with another pinned root, in any SEC1 encoding and
  whatever the statuses, issuers and key types.
- Version gates on every versioned object, with the outcome `UNSUPPORTED_VERSION`.
- Signing Envelope v2 verification, with a closed allowlist of signature algorithm and key
  type pairs chosen by the verifier.
- The report of loquitur-protocol `docs/specification/report-contract.md`, as JSON or as
  readable text, with the checks requested and established, the review reasons and one exit
  code per outcome; `--accept-review` exits 0 for an `OFFLINE_REVIEW` run whose every review
  reason it names, and leaves the report unchanged.
- Opt-in verdict narrative for technical, compliance and executive readers
  (`--narrative`), with the `narrative` extra.
- `verify_path` in `loquitur.verify.runner`, the call the command line makes, for use as a
  library.

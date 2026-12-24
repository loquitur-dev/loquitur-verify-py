# Security policy

**Repository:** `loquitur-verify-py`  
**Role:** Standalone verifier package  
**Status:** preview security policy of a package for offline bundle verification.

No independent cryptographic review of this protocol or its reference verifiers has been done yet.

## Scope

This repository holds the Python verifier: the package `loquitur.verify` under `src/`, its
command line `loquitur-verify`, the build of its wheel and source distribution, and its test
fixtures. Report security issues that affect that surface, including:

- a verdict, status or exit code the specification does not give for the input, and any case
  where a report claims a guarantee the code does not deliver;
- input a bundle, a registry entry, a trust registry or a trust-root document can carry that
  crashes the verifier, hangs it or makes it read outside the bundle;
- private evidence or bundle material disclosure risks;
- unsafe handling of credentials, tokens, headers, cookies, API keys, or private URLs;
- public/private boundary leakage;
- package supply-chain or build/release risks;
- documentation wording that could cause unsafe integration or unsupported trust assumptions.

The memory and time some inputs cost within the input bounds are known limits, stated in the
README under "Reading a bundle": a manifest that declares many deeply nested names, and a registry
entry or trust registry of any size, can cost much memory and time. A cost beyond what is stated
there is in scope.

## Out of scope for this repository

This repository does not by itself prove legal ownership, valuation correctness, regulatory
compliance, chain finality, registry operation, or external audit status.

The capabilities a report lists in `outcome.not_implemented_capabilities` are absent by design:
stating that one of them is absent is a correct reading of the documentation, not a finding.
Trust-registry root-signature verification is implemented and in scope.

Issues that belong to another Loquitur repository are reported against that repository: a defect
of the specification or of the conformance corpus against `loquitur-protocol`, of a schema against
`loquitur-schemas`, of the TypeScript verifier against `loquitur-verify-ts`. When an issue affects
this verifier and another repository, report it here and say so; the maintainer coordinates the
fixes.

## Do not disclose sensitive material

Do not include real issuer evidence, private bundles, private keys, credentials, tokens, personal
data, or confidential third-party artifacts in public issues, pull requests, discussions, or
unencrypted reports.

## Reporting channel

**Use GitHub's private vulnerability reporting on this repository**: open the *Security*
tab and choose *Report a vulnerability*. The report is visible only to the maintainer, it
carries no address that can be scraped or spoofed, and it produces an advisory record with
a fixed identifier both sides can cite later. It is the primary channel and needs nothing
set up on your side.

If private reporting is unavailable to you, write to **security@loquitur.dev**. Keep the
details of the vulnerability out of the first message if you prefer: the maintainer replies
and agrees a private channel for them. Do not describe a vulnerability in a public issue.

## What to expect

- Acknowledgement within 5 working days.
- An assessment, including whether the maintainer considers it in scope, within 10
  working days.
- Coordinated disclosure: the maintainer agrees a publication date with you first, and
  credits you unless you ask not to be credited.
- The maintainer aims to publish a fix and an advisory within 90 days of the day the report is
  received, and may agree a different date with you.

These times are set for a project that one person maintains, with no one who stands in for the
maintainer. A report that arrives while the maintainer is away waits for their return, so its
acknowledgement and assessment can come later than the times above; the 90 days still count from the
day the report is received. The 90 days follow the deadline that Google Project Zero's vulnerability
disclosure policy set when it was read on 20 November 2026
(<https://projectzero.google/vulnerability-disclosure-policy.html>). That page announces shorter
deadlines from 2 February 2027, which this policy has not adopted. The steps of receiving,
assessing, fixing and disclosing a report are based on ISO/IEC 29147 (vulnerability disclosure) and
ISO/IEC 30111 (vulnerability handling processes); this is not a claim of conformance to either
standard.

## Advisories and identifiers

A confirmed vulnerability is published as a GitHub security advisory of this repository, which
carries a `GHSA-` identifier. When it affects a released version, the maintainer requests a CVE
identifier for it through GitHub. The advisory names the affected versions and the version or
commit that fixes it, and the fix is listed in `CHANGELOG.md` under `Security`.

## Checking a release

Releases are built by `.github/workflows/release.yml`, which attaches `SHA256SUMS` and a
CycloneDX SBOM to the release files and records a GitHub artifact attestation for each of them;
[`docs/maintainers/releasing.md`](docs/maintainers/releasing.md) says how to check them.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.1.x | on the default branch only |

This is a pre-1.0 preview with no security-supported release line. Fixes land on the
default branch; there are no backports, because there is no earlier release line to
backport to.

## Retired key: `demo-key-1`

The private key of `demo-key-1`, a demo issuer key of the synthetic examples, is in the public
history of the `loquitur-schemas` repository. Anyone can sign with it, so a signature made with it
shows nothing about who made it. The key is treated as compromised and is retired: it must never
be trusted for anything, and no trust registry or trust-root document that an operator supplies
should list it as `active`.

The example of the trust-registry schema, `trust_registry.schema.json` in the protocol and in the
`loquitur-schemas` package, still lists `demo-key-1` with the status `active`, as release 0.1.0
published it. Its window ends one second before that example registry takes effect, so no
evaluation time inside the registry's window finds the key in force, but the status is the one
this section says no registry should give it. A documentation release changes no schema, so the
example stays so in release 0.1.1; release 0.2 is planned to list the key as `revoked`. Do not copy
that entry, or the example registry, into a trust registry. Section 15 of the protocol's
[`threat-model.md`](https://github.com/loquitur-dev/loquitur-protocol/blob/main/docs/specification/threat-model.md)
says the same.

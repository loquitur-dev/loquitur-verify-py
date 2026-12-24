# Stability of the preview

This policy is the same in the four repositories of the protocol: `loquitur-protocol`,
`loquitur-schemas`, `loquitur-verify-py` and `loquitur-verify-ts`. It says how the preview can
change and how a change is announced. It adds no rule to the specification: how a change is
classified and made is in `GOVERNANCE.md` of `loquitur-protocol`.

## What may change

Every release before 1.0.0 is a preview. Until 1.0.0, a later 0.x release may change any of
these: the formats of the bundle and of the public records, the JSON Schemas, the reason codes and
their catalog, the registered vocabularies, the rules of the specification, the command line and
the APIs of the packages. A 0.x release does not promise that what it contains will be kept.

## How a change is announced

- Each release lists its changes in the `CHANGELOG.md` of its repository, and its corrections of
  text in `ERRATA.md`.
- A change to the protocol is classified by its compatibility class
  (`docs/specification/compatibility-classes.json` of `loquitur-protocol`), and a semantic change
  is recorded as a change proposal in `docs/change-proposals.md` of `loquitur-protocol`.
- Each release has release notes on its GitHub release.
- The documentation site, docs.loquitur.dev, publishes the documentation of the latest release of
  each 0.x line, with the errata of every release of that line. The text of an earlier release
  stays at its release tag.

## Breaking changes

A breaking change is made in a new protocol version: a new profile or version identifier, with
old and new conformance vectors, as `GOVERNANCE.md` of `loquitur-protocol` requires. A release
tag is never moved or deleted, so the vectors and the conformance corpus of an earlier release
stay published at its tag.

## Profiles

Verification profiles, the rules for one kind of asset such as a fund's net asset value or a
property valuation, are released separately from these repositories. Until practitioners of its
domain have reviewed it and it has been tried on real data from a partner, a profile is released
only as a preview, numbered `1.0.0-preview.N`. Those two conditions are gates of its 1.0.0: the
bare version `1.0.0` is reserved for the release that meets them.

## Real assets

Nothing in these repositories should be used for real assets, or for decisions of real value,
before an independent security review of the specification and of the implementations has been
done. No such review has been done for any release so far.

## What this policy does not promise

It sets no date for 1.0.0 or for any other release, and no notice period before a change. What a
release changes is announced as above when the release is published.

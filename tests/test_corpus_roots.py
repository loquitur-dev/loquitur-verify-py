"""The declared runs of every corpus root named by LOQUITUR_CORPUS_ROOTS, reproduced by this verifier.

LOQUITUR_CORPUS_ROOTS names corpus roots separated by the host's path separator (`;` on Windows,
`:` elsewhere): an extraction of the pinned conformance archive, or any tree laid out as one, with
`vectors/verify.json` and optionally `vectors/additional-negatives/expected.json` and
`vectors/bundles/manifest.json`. Each declared run is verified as `tools/conformance_adapter.py`
verifies it, and the members `conformance-testing.md` section 6 item 1 compares are compared: the
status, verdict, exit code, reason, error codes, the checks requested and established, the review
reasons, the evaluation time, the trust-registry statuses and the object and version a version gate
names, or, for a run declared refused, the refusal and its exit code. A declared `trust_registry` of
`null` is reproduced only by a report whose `trust_registry` is `null`, and a declared object only by
an object. A run declared per intake is reproduced by the declaration of this verifier's intake,
`archive`, the same intake for every run (conformance-testing.md section 6 item 1).

The module skips, saying why, when the variable is unset, and fails instead where
LOQUITUR_REQUIRE_SIBLINGS is set: a workspace that holds loquitur-protocol holds the corpus it pins.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
from pathlib import Path

import pytest
from siblings import needs

from loquitur.verify.evaluation_time import EvaluationTimeError, operator_evaluation_time
from loquitur.verify.runner import EXIT_USAGE_ERROR, unsupported_version_report, verify_path
from loquitur.verify.trust_root import (
    PINNED_TRUST_ROOTS,
    TrustRootDocumentUnsupportedVersion,
    read_trust_root_document,
)
from loquitur.verify.vocabulary import KINDS, VocabularyError, resolve_vocabularies

ROOTS_ENV = "LOQUITUR_CORPUS_ROOTS"
# This verifier reads ZIP archives (bundle-objects.md section 5), so it declares the intake `archive`,
# a property of the verifier and not of a run (conformance-testing.md section 6 item 1).
INTAKE = "archive"
COMPARED = (
    "status",
    "verdict",
    "exit_code",
    "reason",
    "errors",
    "checks_requested",
    "checks_established",
    "review_reasons",
    "evaluation_time",
    "unsupported_version",
)


def _roots() -> list[Path]:
    value = os.environ.get(ROOTS_ENV, "").strip()
    return [Path(part) for part in value.split(os.pathsep) if part.strip()]


def declared_runs(root: Path) -> dict[str, dict]:
    """Every declared run under ``root``, by name."""
    vectors = root / "vectors"
    runs: dict[str, dict] = {}
    sources = [
        ("verify.json", None),
        ("additional-negatives/expected.json", "cases"),
        ("bundles/manifest.json", "cases"),
    ]
    for relative, member in sources:
        path = vectors / relative
        if not path.is_file():
            if relative == "verify.json":
                raise FileNotFoundError(f"{path} is not a corpus declaration file")
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        items = document.items() if member is None else ((case["id"], case) for case in document[member])
        for name, run in items:
            if name in runs:
                raise ValueError(f"{root}: the run {name} is declared twice")
            runs[name] = run
    return runs


def surface(report: dict) -> dict:
    outcome = report.get("outcome") or {}
    return {
        "status": report.get("status"),
        "verdict": report.get("verdict"),
        "exit_code": report.get("exit_code"),
        "reason": outcome.get("reason"),
        "errors": [error.get("code") for error in report.get("errors") or []],
        # A report always carries the member, so one that lacks it is not one that says null.
        "trust_registry": report.get("trust_registry", "absent"),
        "checks_requested": report.get("checks_requested"),
        "checks_established": report.get("checks_established"),
        "review_reasons": report.get("review_reasons"),
        "evaluation_time": report.get("evaluation_time"),
        "unsupported_version": next(
            (
                {"object": error.get("object"), "version": error.get("version")}
                for error in report.get("errors") or []
                if error.get("code") == "unsupported_version"
            ),
            None,
        ),
    }


def differences(expected: dict, actual: dict) -> list[str]:
    found = [
        f"{member} is {actual[member]!r}, declared {expected[member]!r}"
        for member in COMPARED
        if member in expected and actual[member] != expected[member]
    ]
    if "trust_registry" not in expected:
        return found
    # A declared null is part of the compared surface (conformance-testing.md section 6 item 1):
    # null is reproduced by null alone, and an object by an object with the declared statuses.
    declared, reported = expected["trust_registry"], actual["trust_registry"]
    if not isinstance(declared, dict) or not isinstance(reported, dict):
        if declared != reported:
            found.append(f"trust_registry is {reported!r}, declared {declared!r}")
        return found
    for member, value in declared.items():
        if reported.get(member) != value:
            found.append(f"trust_registry.{member} is {reported.get(member)!r}, declared {value!r}")
    return found


def run_once(vectors: Path, run: dict) -> tuple[dict | None, int]:
    """The report and exit code of one run, verified as the conformance adapter verifies it."""
    target = vectors / "bundles" / run["bundle"] if "bundle" in run else vectors / run["input"]
    document = {
        key: str(vectors / run[key]) if run.get(key) else None
        for key in ("registry_entry", "trust_registry", "trust_root")
    }
    # The run declares the operator's evaluation time as the command line takes it
    # (conformance-testing.md section 4.1).
    if run.get("evaluation_time") is not None and document["trust_registry"] is None:
        return None, EXIT_USAGE_ERROR
    evaluation_time = None
    if run.get("evaluation_time") is not None:
        try:
            evaluation_time = operator_evaluation_time(run["evaluation_time"])
        except EvaluationTimeError:
            return None, EXIT_USAGE_ERROR
    # conformance-testing.md section 4.1: the vocabulary a run names for a kind, else the corpus's
    # baseline for it; a corpus that carries no vocabularies leaves the verifier's own.
    named = run.get("vocabularies") or {}
    baseline = vectors / "vocabularies" / "baseline"
    supplied = {
        kind: str(vectors / named[kind]) if named.get(kind) else str(baseline / f"{kind}.json")
        for kind in KINDS
        if named.get(kind) or (baseline / f"{kind}.json").is_file()
    }
    try:
        vocabularies = resolve_vocabularies(supplied)
    except VocabularyError:
        return None, EXIT_USAGE_ERROR
    trust_roots = PINNED_TRUST_ROOTS
    if document["trust_root"] is not None:
        if document["trust_registry"] is None:
            return None, EXIT_USAGE_ERROR
        try:
            trust_roots = read_trust_root_document(document["trust_root"])
        except TrustRootDocumentUnsupportedVersion as exc:
            report = unsupported_version_report(
                str(target),
                "trust_root_document",
                exc.version,
                registry_entry_supplied=document["registry_entry"] is not None,
                trust_registry_supplied=True,
                evaluation_time=evaluation_time,
            )
            return report.to_dict(), 0
        except (OSError, ValueError):
            return None, EXIT_USAGE_ERROR
    report = verify_path(
        str(target),
        registry_entry_path=document["registry_entry"],
        trust_registry_path=document["trust_registry"],
        evaluation_time=evaluation_time,
        trust_roots=trust_roots,
        vocabularies=vocabularies,
    )
    return report.to_dict(), 0


def disagreements(root: Path, intake: str = INTAKE) -> tuple[int, list[str]]:
    """The number of declared runs under ``root``, and every way this verifier departs from them.

    A run declared per intake is compared with the declaration of ``intake`` alone, whatever the
    other declarations say, so a verifier cannot match one intake on one run and another on the next.
    """
    vectors = root / "vectors"
    runs = declared_runs(root)
    found: list[str] = []
    for name, run in runs.items():
        report, code = run_once(vectors, run)
        expected = run.get("expected")
        if expected is not None and expected.get("report", False) is None:
            if report is not None or code != expected["exit_code"]:
                found.append(f"{name}: declared a refusal with exit {expected['exit_code']}")
            continue
        if report is None:
            found.append(f"{name}: refused with exit {code}, declared a report")
            continue
        actual = surface(report)
        if expected is None:
            expected = run["expected_by_intake"].get(intake)
            if expected is None:
                found.append(f"{name}: declares no outcome for the intake {intake}")
                continue
        found += [f"{name}: {difference}" for difference in differences(expected, actual)]
    return len(runs), found


# Names loquitur-protocol, so that the siblings job, which fails on a skip naming a sibling it
# checked out, fails when the corpus that sibling pins was not extracted for this run.
NO_CORPUS = (
    f"{ROOTS_ENV} names no corpus root, such as the extracted archive loquitur-protocol's CONFORMANCE_LOCK.json pins"
)


@needs(bool(_roots()), NO_CORPUS)
@pytest.mark.parametrize("root", _roots() or [Path()], ids=lambda root: root.name or str(root))
def test_every_declared_run_of_each_corpus_root_is_reproduced(root: Path) -> None:
    count, found = disagreements(root)
    assert not found, f"{len(found)} of {count} runs under {root} disagree:\n" + "\n".join(found)


def test_a_changed_declaration_is_a_disagreement(tmp_path: Path) -> None:
    """Not vacuous: one run whose declared exit code is changed is reported."""
    vectors = tmp_path / "vectors"
    bundle = vectors / "bundles" / "empty_bundle"
    bundle.mkdir(parents=True)
    count, found = 0, []
    for declared in (None, 99):
        report, code = run_once(vectors, {"bundle": "empty_bundle"})
        expected = {key: value for key, value in surface(report).items() if key in COMPARED}
        if declared is not None:
            expected["exit_code"] = declared
        (vectors / "verify.json").write_text(
            json.dumps({"r": {"bundle": "empty_bundle", "expected": expected}}), encoding="utf-8"
        )
        count, found = disagreements(tmp_path)
        assert count == 1
        assert bool(found) == (declared is not None), found


def _declared(report: dict) -> dict:
    """The compared surface of ``report``, as a run would declare it."""
    return {key: value for key, value in surface(report).items() if key in (*COMPARED, "trust_registry")}


def _one_run_corpus(tmp_path: Path, run: dict) -> Path:
    """A corpus root under ``tmp_path`` whose verify.json declares ``run`` alone, over an empty bundle."""
    vectors = tmp_path / "vectors"
    (vectors / "bundles" / "empty_bundle").mkdir(parents=True, exist_ok=True)
    (vectors / "verify.json").write_text(json.dumps({"r": run}), encoding="utf-8")
    return tmp_path


def test_a_declared_null_trust_registry_is_compared_and_an_object_is_not_null(tmp_path: Path) -> None:
    """The declared null is compared, not read as an empty object, in both directions."""
    report, _ = run_once(_one_run_corpus(tmp_path, {}) / "vectors", {"bundle": "empty_bundle"})
    assert report is not None and report["trust_registry"] is None
    declared = _declared(report)
    for trust_registry, disagrees in ((None, False), ({}, True), ({"authorization_status": None}, True)):
        root = _one_run_corpus(
            tmp_path, {"bundle": "empty_bundle", "expected": {**declared, "trust_registry": trust_registry}}
        )
        assert bool(disagreements(root)[1]) == disagrees, trust_registry
    # A report's object against a declared null: the same comparison, the other way round.
    assert differences({"trust_registry": None}, {**surface(report), "trust_registry": {}})
    assert differences({"trust_registry": None}, {**surface(report), "trust_registry": {"authorization_status": "X"}})
    assert not differences({}, {**surface(report), "trust_registry": {"authorization_status": "X"}})
    # A report without the member does not reproduce a declared null, nor a declared object.
    lacking = surface({key: value for key, value in report.items() if key != "trust_registry"})
    assert differences({"trust_registry": None}, lacking)
    assert differences({"trust_registry": {"authorization_status": None}}, lacking)
    assert not differences({"trust_registry": None}, surface(report))


def test_a_run_declared_per_intake_is_held_to_this_verifiers_intake(tmp_path: Path) -> None:
    """Only the declaration of this verifier's intake reproduces a run, and a run that declares
    none for it is a disagreement, not a match."""
    report, _ = run_once(_one_run_corpus(tmp_path, {}) / "vectors", {"bundle": "empty_bundle"})
    assert report is not None
    declared = _declared(report)
    other = {**declared, "exit_code": 99}
    cases = {
        "this intake as reported": ({INTAKE: declared, "directory_only": other}, False),
        "this intake changed": ({INTAKE: other, "directory_only": declared}, True),
        "no declaration for this intake": ({"directory_only": declared}, True),
    }
    for label, (by_intake, disagrees) in cases.items():
        root = _one_run_corpus(tmp_path, {"bundle": "empty_bundle", "expected_by_intake": by_intake})
        assert bool(disagreements(root)[1]) == disagrees, label
    root = _one_run_corpus(tmp_path, {"bundle": "empty_bundle", "expected_by_intake": cases["this intake changed"][0]})
    assert not disagreements(root, intake="directory_only")[1]


# The two negative controls below are built from runs of a corpus root named by the variable: a
# disposable corpus holds the runs and the files they read, with one declaration changed, and the
# comparison must report that run. A harness that has only been seen passing has not been shown
# to compare anything.


def _corpus_with(source: Path, target: Path, runs: dict[str, dict], files: list[str]) -> Path:
    """A corpus root at ``target`` declaring ``runs``, holding ``files`` copied from ``source``."""
    vectors = target / "vectors"
    for relative in files:
        origin, copy = source / "vectors" / relative, vectors / relative
        if origin.is_dir():
            shutil.copytree(origin, copy)
        else:
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(origin, copy)
    (vectors / "verify.json").write_text(json.dumps(runs), encoding="utf-8")
    return target


_INTAKE_CASES = ("archive_intake_absolute_name", "archive_intake_bytes_after_end_record")
_NULL_CASE = "authorization_active_with_revocation_reason_only"


@needs(bool(_roots()), NO_CORPUS)
@pytest.mark.parametrize("root", _roots() or [Path()], ids=lambda root: root.name or str(root))
def test_one_run_whose_intake_declarations_are_swapped_is_a_disagreement(root: Path, tmp_path: Path) -> None:
    """Two runs that declare an outcome per intake, the first with its two declarations swapped. A
    harness that took either declaration run by run would match both; neither fixed intake can."""
    declared = json.loads((root / "vectors" / "verify.json").read_text(encoding="utf-8"))
    runs = {name: copy.deepcopy(declared[name]) for name in _INTAKE_CASES}
    files = [run["input"] for run in runs.values()]
    faithful = _corpus_with(root, tmp_path / "faithful", runs, files)
    assert disagreements(faithful) == (2, [])
    first = runs[_INTAKE_CASES[0]]["expected_by_intake"]
    assert first["archive"] != first["directory_only"]
    first["archive"], first["directory_only"] = first["directory_only"], first["archive"]
    swapped = _corpus_with(root, tmp_path / "swapped", runs, files)
    for intake in ("archive", "directory_only"):
        count, found = disagreements(swapped, intake=intake)
        assert count == 2 and found, intake
    count, found = disagreements(swapped)
    assert [line.split(":", 1)[0] for line in found] == [_INTAKE_CASES[0]] * len(found) and found


@needs(bool(_roots()), NO_CORPUS)
@pytest.mark.parametrize("root", _roots() or [Path()], ids=lambda root: root.name or str(root))
def test_one_run_whose_trust_registry_is_declared_null_is_a_disagreement(root: Path, tmp_path: Path) -> None:
    """A run that evaluates the trust registry, declared with a trust_registry of null and every
    other member as reported: only the null tells the two apart."""
    declared = json.loads((root / "vectors" / "verify.json").read_text(encoding="utf-8"))
    run = copy.deepcopy(declared[_NULL_CASE])
    files = [f"bundles/{run['bundle']}", run["registry_entry"], run["trust_registry"], "vocabularies"]
    faithful = _corpus_with(root, tmp_path / "faithful", {_NULL_CASE: run}, files)
    assert disagreements(faithful) == (1, [])
    assert run["expected"]["trust_registry"] is not None
    run["expected"]["trust_registry"] = None
    altered = _corpus_with(root, tmp_path / "altered", {_NULL_CASE: run}, files)
    count, found = disagreements(altered)
    assert count == 1
    assert len(found) == 1 and found[0].startswith(f"{_NULL_CASE}: trust_registry is {{"), found

"""tools/check_commit_messages.py holds a message to the commit-message rules, and can fail."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools" / "check_commit_messages.py"
_spec = importlib.util.spec_from_file_location("check_commit_messages", TOOL)
assert _spec is not None and _spec.loader is not None
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

SIGN_OFF = "Signed-off-by: A Person <person@example.invalid>"


def message(subject: str, body: str = "Why the change was needed.", trailers: str = SIGN_OFF) -> str:
    return f"{subject}\n\n{body}\n\n{trailers}\n"


def test_a_message_that_follows_the_rules_holds() -> None:
    assert check.problems(message("Say what the check reads")) == []


def test_a_subject_without_a_body_holds() -> None:
    assert check.problems(f"Say what the check reads\n\n{SIGN_OFF}\n") == []


def test_each_rule_can_fail() -> None:
    cases = {
        "more than 72": message("A" * 73),
        "ends with a period": message("Say what the check reads."),
        "prefix": message("fix(ci): say what the check reads"),
        "no blank line": f"Say what the check reads\nBody\n\n{SIGN_OFF}\n",
        "body line": message("Say what the check reads", "word " * 20),
        "em dash": message("Say what the check reads", "One — two."),
        "generator": message("Say what the check reads", "Generated with a tool."),
        "0 Signed-off-by": message("Say what the check reads", trailers="Reviewed-by: B <b@example.invalid>"),
        "2 Signed-off-by": message("Say what the check reads", trailers=f"{SIGN_OFF}\n{SIGN_OFF}"),
        "other trailers: Co-authored-by": message(
            "Say what the check reads", trailers=f"{SIGN_OFF}\nCo-authored-by: B <b@example.invalid>"
        ),
    }
    for expected, text in cases.items():
        found = check.problems(text)
        assert any(expected in problem for problem in found), (expected, found)


def test_a_long_line_with_no_space_is_allowed() -> None:
    assert check.problems(message("Say what the check reads", "https://example.invalid/" + "a" * 80)) == []


def _commit(repository: Path, name: str, email: str, text: str) -> str:
    """A commit in ``repository`` by ``name`` and ``email`` with message ``text``; its SHA."""
    identity = {
        "GIT_AUTHOR_NAME": name,
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": name,
        "GIT_COMMITTER_EMAIL": email,
    }
    env = {**os.environ, **identity}
    subprocess.run(["git", "init", "-q", str(repository)], check=True)
    subprocess.run(
        ["git", "-C", str(repository), "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", text],
        check=True,
        env=env,
    )
    return subprocess.run(
        ["git", "-C", str(repository), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_only_dependabots_name_and_address_together_are_exempt(tmp_path: Path) -> None:
    """A commit that takes Dependabot's name with another address is checked like any other."""
    broken = "fix: x."
    cases = {
        "dependabot": ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com", 0),
        "name only": ("dependabot[bot]", "t@example.invalid", 1),
        "address only": ("A Person", "49699333+dependabot[bot]@users.noreply.github.com", 1),
    }
    got = {}
    for label, (name, email, _expected) in cases.items():
        repository = tmp_path / label.replace(" ", "-")
        sha = _commit(repository, name, email, broken)
        run = subprocess.run(
            [sys.executable, str(TOOL), sha], cwd=repository, capture_output=True, text=True, encoding="utf-8"
        )
        got[label] = run.returncode
    assert got == {label: expected for label, (_n, _e, expected) in cases.items()}


def test_personal_data_or_a_credential_by_its_shape_is_a_finding() -> None:
    """Each value is assembled from fragments, because the public-boundary tool scans this file."""
    cases = {
        "an email address": "".join(("Reported by jdoe", "@", "mail.example-provider.org.")),
        "a path under a user's home directory": "".join(("Run from C:", "\\Users", "\\jdoe\\repo.")),
        "a token in the form of a common service": "".join(("The token gh", "p_", "a" * 36, ".")),
    }
    others = (
        ("a path under a user's home directory", "".join(("Run from /mnt/c/Us", "ers/jdoe/repo."))),
        ("an email address", "".join(("Reported by jdoe", "@", "provider.xn--", "p1ai."))),
        ("a token in the form of a common service", "".join(("The value X_gh", "p_", "a" * 36, "."))),
    )
    for kind, body in (*cases.items(), *others):
        found = check.problems(message("Say what the check reads", body))
        assert found == [f"a line carries {kind}"], (kind, found)
        assert all(body not in problem for problem in found)


def test_a_sign_off_may_carry_its_author_address_and_published_addresses_are_cleared() -> None:
    personal = "".join(("Signed-off-by: A Person <jdoe", "@", "mail.example-provider.org>"))
    assert check.problems(message("Say what the check reads", trailers=personal)) == []
    body = "Signed off as support@github.com; reports go to security@loquitur.dev."
    assert check.problems(message("Say what the check reads", body)) == []

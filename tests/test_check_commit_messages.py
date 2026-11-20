"""tools/check_commit_messages.py holds a message to the commit-message rules, and can fail."""

from __future__ import annotations

import importlib.util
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

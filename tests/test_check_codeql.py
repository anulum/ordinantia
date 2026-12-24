# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests of the check that reads the CodeQL reports
"""A job without write access has to fail on a finding and on an incomplete analysis."""

from __future__ import annotations

import io
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from check_codeql import check_reports, main

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPLETE: dict[str, object] = {
    "tool": {"driver": {"name": "CodeQL"}},
    "invocations": [{"executionSuccessful": True}],
    "results": [],
}
PLACE = {
    "artifactLocation": {"uri": "src/ordinantia/cli.py"},
    "region": {"startLine": 7},
}
FINDING: dict[str, object] = {
    "ruleId": "py/path-injection",
    "message": {"text": "text-of-the-source"},
    "locations": [{"physicalLocation": PLACE}],
}


def _report(*runs: object) -> bytes:
    return json.dumps({"version": "2.1.0", "runs": list(runs)}).encode()


def test_complete_reports_without_a_finding_pass(tmp_path: Path) -> None:
    """Each language has its report; a further report of the same analysis is read too."""
    for name in ("python", "python.quality", "actions"):
        (tmp_path / f"{name}.sarif").write_bytes(_report(COMPLETE, COMPLETE))
    out = io.StringIO()
    assert main(["--reports", str(tmp_path), "python", "actions"], stdout=out) == 0
    assert out.getvalue() == "codeql: pass\n"


def test_a_finding_is_named_without_its_message(tmp_path: Path) -> None:
    """The log names rule, file and line, and takes over neither source nor odd signs."""
    odd = [
        FINDING | {"ruleId": "::warning::text"},
        FINDING | {"locations": list[object]()},
        FINDING | {"locations": [{"physicalLocation": {"region": {"startLine": 7}}}]},
        "text",
        FINDING | {"ruleId": None},
        FINDING | {"locations": [{"physicalLocation": PLACE | {"artifactLocation": {}}}]},
        *[
            FINDING | {"locations": [{"physicalLocation": PLACE | {"region": {"startLine": n}}}]}
            for n in (None, True, 0, -1)
        ],
    ]
    (tmp_path / "python.sarif").write_bytes(_report(COMPLETE | {"results": [FINDING, *odd]}))
    out = io.StringIO()
    assert main(["--reports", str(tmp_path), "python"], stdout=out) == 1
    assert out.getvalue().splitlines() == [
        "codeql: python.sarif: py/path-injection in src/ordinantia/cli.py, line 7",
        "codeql: python.sarif: a finding whose rule, file or line has unusual characters",
        *["codeql: python.sarif: a finding without a readable place"] * 9,
    ]


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"", "it is not a JSON document"),
        (b"1" * 5000, "it is not a JSON document"),
        (
            _report(COMPLETE | {"tool": {"driver": {"name": list[object]()}}}),
            "another tool wrote it",
        ),
        (b"\xff", "it is not a JSON document"),
        (b"[" * 100_000, "it is not a JSON document"),
        (b"[]", "the report is not an object"),
        (b'{"runs": [], "runs": []}', "a member appears twice"),
        (b'{"version": NaN}', "a number is not finite"),
        (b'{"version": "2.0.0"}', "it is not SARIF 2.1.0"),
        (b'{"version": "2.1.0"}', "runs is not a list"),
        (_report(), "it holds no run"),
        (_report(COMPLETE, None), "a run is not an object"),
        (_report(COMPLETE | {"tool": None}), "tool is not an object"),
        (_report(COMPLETE | {"tool": dict[str, object]()}), "driver is not an object"),
        (
            _report(COMPLETE | {"tool": {"driver": {"name": "Other"}}}),
            "another tool wrote it",
        ),
        (_report(COMPLETE | {"invocations": None}), "invocations is not a list"),
        (_report(COMPLETE | {"invocations": [None]}), "an invocation is not an object"),
        (
            _report(COMPLETE | {"invocations": list[object]()}),
            "no proof that the analysis ended successfully",
        ),
        (
            _report(
                COMPLETE
                | {
                    "invocations": [
                        {"executionSuccessful": True},
                        {"executionSuccessful": False},
                    ]
                }
            ),
            "no proof that the analysis ended successfully",
        ),
        (_report(COMPLETE | {"results": None}), "results is not a list"),
    ],
)
def test_an_incomplete_report_is_refused(tmp_path: Path, content: bytes, reason: str) -> None:
    """A report that proves no complete analysis never counts as one without findings."""
    (tmp_path / "python.sarif").write_bytes(content)
    assert check_reports(tmp_path, ["python"]) == (f"python.sarif: {reason}",)


@pytest.mark.parametrize(
    ("notes", "reason"),
    [
        (None, "toolExecutionNotifications is not a list"),
        ([None], "a notification is not an object"),
        ([{"level": "note"}, {"level": "error"}], "a file was not analysed"),
        ([{}, {"level": "none"}, {"level": "warning"}], ""),
    ],
)
def test_execution_notifications_apply_to_every_invocation(
    tmp_path: Path, notes: object, reason: str
) -> None:
    """Detect a file error even when the tool reported successful execution."""
    invocation = {"executionSuccessful": True, "toolExecutionNotifications": notes}
    run = COMPLETE | {"invocations": [{"executionSuccessful": True}, invocation]}
    (tmp_path / "python.sarif").write_bytes(_report(COMPLETE, run))
    expected = (f"python.sarif: {reason}",) if reason else ()
    assert check_reports(tmp_path, ["python"]) == expected


def test_a_missing_or_replaced_report_is_refused(tmp_path: Path) -> None:
    """A link, a folder in place of a file and a missing language are named."""
    kept = tmp_path / "kept"
    kept.write_bytes(_report(COMPLETE))
    reports = tmp_path / "reports"
    assert check_reports(reports, ["python"]) == ("no report for python",)
    reports.mkdir()
    (reports / "python.sarif").symlink_to(kept)
    (reports / "un usual.sarif").mkdir()
    assert check_reports(reports, ["python", "actions"]) == (
        "no report for actions",
        "python.sarif: it is not a regular file",
        "report 2: it is not a regular file",
    )
    (tmp_path / "link").symlink_to(reports)
    assert check_reports(tmp_path / "link", ["python"]) == ("the folder of the reports is a link",)


def test_the_workflow_reads_the_reports_that_it_writes(tmp_path: Path) -> None:
    """The step of the workflow, run as it stands, needs a report of the analysed language."""
    text = (REPO_ROOT / ".github/workflows/codeql.yml").read_text(encoding="utf-8")
    steps = yaml.safe_load(text)["jobs"]["analyze"]["steps"]
    started, analysed, checked = steps[-3:]
    assert analysed["with"]["upload"] == "never"
    assert analysed["with"]["upload-database"] is False
    command = shlex.split(checked["run"])
    assert command[:2] == ["python3", "-I"]
    assert command[-1:] == started["with"]["languages"].split(",")
    reports = tmp_path / analysed["with"]["output"]
    assert command[command.index("--reports") + 1] == analysed["with"]["output"]
    local = [sys.executable, "-I", str(REPO_ROOT / command[2]), *command[3:]]
    missing = subprocess.run(local, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert (missing.returncode, missing.stdout) == (1, "codeql: no report for python\n")
    reports.mkdir(parents=True)
    (reports / "python.sarif").write_bytes(_report(COMPLETE))
    passed = subprocess.run(local, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert (passed.returncode, passed.stdout) == (0, "codeql: pass\n")

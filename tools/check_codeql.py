# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — check of the CodeQL reports of a job without write access
"""Refuse CodeQL reports that hold a finding or do not prove a complete analysis.

The workflows of this repository may only read, so the analysis publishes nothing. Its reports
stay on the machine of the job and this tool decides whether the job passes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Never, TextIO, cast

DRIVERS = frozenset({"CodeQL", "CodeQL command-line toolchain"})
PLAIN_NAME = re.compile(r"[A-Za-z0-9_./-]+")


class ReportError(ValueError):
    """A report does not prove a complete analysis."""


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Refuse a repeated member before the decoder drops one of the two."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ReportError("a member appears twice")
    return result


def _refused_number(_value: str) -> Never:
    """Refuse the numbers that JSON does not have."""
    raise ReportError("a number is not finite")


def _members(value: object, name: str) -> dict[str, object]:
    """Return a value that has to be an object."""
    if not isinstance(value, dict):
        raise ReportError(f"{name} is not an object")
    return cast(dict[str, object], value)


def _entries(value: object, name: str) -> list[object]:
    """Return a value that has to be a list."""
    if not isinstance(value, list):
        raise ReportError(f"{name} is not a list")
    return cast(list[object], value)


def _place(result: object) -> str:
    """Name rule, file and line of a finding. Its message may quote source and stays out."""
    try:
        finding = _members(result, "a finding")
        first = _entries(finding.get("locations"), "locations")[0]
        physical = _members(_members(first, "a location").get("physicalLocation"), "a place")
        artifact = _members(physical.get("artifactLocation"), "a file")
        region = _members(physical.get("region"), "a region")
    except (IndexError, ReportError):
        return "a finding without a readable place"
    rule = finding.get("ruleId")
    uri = artifact.get("uri")
    line = region.get("startLine")
    if not isinstance(rule, str) or not isinstance(uri, str) or type(line) is not int or line < 1:
        return "a finding without a readable place"
    names = [rule, uri, str(line)]
    if not all(PLAIN_NAME.fullmatch(name) for name in names):
        return "a finding whose rule, file or line has unusual characters"
    return "{} in {}, line {}".format(*names)


def _completed(item: object) -> bool:
    """Require a successful invocation without extraction errors."""
    invocation = _members(item, "an invocation")
    notes = _entries(invocation.get("toolExecutionNotifications", []), "toolExecutionNotifications")
    for note in notes:
        if _members(note, "a notification").get("level") == "error":
            raise ReportError("a file was not analysed")
    return invocation.get("executionSuccessful") is True


def _run_findings(run: object) -> list[str]:
    """Return the findings of one run after checking that CodeQL ended it successfully."""
    members = _members(run, "a run")
    driver = _members(_members(members.get("tool"), "tool").get("driver"), "driver")
    name = driver.get("name")
    if not isinstance(name, str) or name not in DRIVERS:
        raise ReportError("another tool wrote it")
    invocations = _entries(members.get("invocations"), "invocations")
    ended = [_completed(item) for item in invocations]
    if not ended or not all(ended):
        raise ReportError("no proof that the analysis ended successfully")
    return [_place(result) for result in _entries(members.get("results"), "results")]


def report_findings(path: Path) -> list[str]:
    """Read one report.

    Parameters
    ----------
    path : Path
        A SARIF file that CodeQL wrote.

    Returns
    -------
    list[str]
        One text for each finding; empty when the analysis found nothing.

    Raises
    ------
    ReportError
        The file is no regular file, cannot be read, or does not prove a complete analysis.
    """
    if path.is_symlink() or not path.is_file():
        raise ReportError("it is not a regular file")
    try:
        document = json.loads(
            path.read_bytes().decode("utf-8"),
            object_pairs_hook=_unique_members,
            parse_constant=_refused_number,
        )
    except ReportError:
        raise
    except (ValueError, RecursionError):
        raise ReportError("it is not a JSON document") from None
    members = _members(document, "the report")
    if members.get("version") != "2.1.0":
        raise ReportError("it is not SARIF 2.1.0")
    runs = _entries(members.get("runs"), "runs")
    if not runs:
        raise ReportError("it holds no run")
    return [text for run in runs for text in _run_findings(run)]


def check_reports(reports: Path, languages: Sequence[str]) -> tuple[str, ...]:
    """Name everything that keeps the reports of one job from passing.

    Parameters
    ----------
    reports : Path
        The folder that the analysis wrote its reports to.
    languages : Sequence[str]
        The analysed languages; each has to have a report of its own.

    Returns
    -------
    tuple[str, ...]
        One text for each finding, missing report and incomplete report.
    """
    if reports.is_symlink():
        return ("the folder of the reports is a link",)
    paths = sorted(reports.glob("*.sarif"))
    present = {path.name for path in paths}
    problems = [f"no report for {name}" for name in languages if f"{name}.sarif" not in present]
    for number, path in enumerate(paths, start=1):
        name = path.name if PLAIN_NAME.fullmatch(path.name) else f"report {number}"
        try:
            problems.extend(f"{name}: {text}" for text in report_findings(path))
        except ReportError as exc:
            problems.append(f"{name}: {exc}")
    return tuple(problems)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the check of the CodeQL reports."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("languages", nargs="+", help="Languages that were analysed.")
    parser.add_argument("--reports", type=Path, required=True, help="Folder of the SARIF files.")
    args = parser.parse_args(argv)
    problems = check_reports(args.reports, args.languages)
    out = sys.stdout if stdout is None else stdout
    out.write("".join(f"codeql: {problem}\n" for problem in problems) or "codeql: pass\n")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

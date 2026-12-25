# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — source mutation checks for work policy
"""Run existing policy tests against isolated copies of the implementation."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path


def _exercise(folder: Path) -> list[str]:
    """Collect only the expected behavioural failures from the real test functions."""
    from tests.test_admission import test_plan_attestation
    from tests.test_registries import test_repository_default_lane
    from tests.test_validator_and_tla import test_parent_closure

    failures: list[str] = []
    for kind in ("container", "programme"):
        for reverse in (False, True):
            try:
                test_parent_closure(kind, reverse)
            except AssertionError as error:
                if error.args != ("native parent alone must block closure",):
                    raise
                failures.append(f"{kind}-{reverse}")
    try:
        test_repository_default_lane(folder)
    except AssertionError as error:
        if error.args != ("default lane permits a second repository",):
            raise
        failures.append("routing")
    try:
        test_plan_attestation(folder)
    except ValueError as error:
        frames = traceback.extract_tb(error.__traceback__)
        if str(error) != "ADMISSION_ATTESTATION_REFUSED" or not any(
            frame.name == "test_plan_attestation"
            and frame.line == "assert check() == hashlib.sha256(raw).hexdigest()"
            for frame in frames
        ):
            raise
        failures.append("admission")
    return failures


def _run(source: Path, folder: Path, expected: list[str]) -> None:
    """Use a fresh interpreter with no shared module, bytecode cache or coverage data.

    A copy with a planted fault is not the product, so its lines count for nothing.
    """
    folder.mkdir()
    unmeasured = {k: v for k, v in os.environ.items() if not k.startswith("COVERAGE_")}
    result = subprocess.run(
        [sys.executable, "-IB", str(Path(__file__).resolve()), str(source)],
        cwd=folder,
        env=unmeasured,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert json.loads(result.stdout) == expected


def test_policy_source_mutations(tmp_path: Path) -> None:
    """Reject a survivor, a missing change site and a failure outside its intended case."""
    source = tmp_path / "src"
    package = source / "ordinantia"
    shutil.copytree(
        Path(__file__).resolve().parents[1] / "src/ordinantia",
        package,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    cases = (
        (
            "validator",
            "children.setdefault(parent, []).append",
            "children.setdefault(str(row.get('id')), []).append",
            ["container-False", "container-True", "programme-False", "programme-True"],
        ),
        ("registries", "and key in bound", "and key in bound[:1]", ["routing"]),
        (
            "plan_admission",
            '"schema_version": "plan_admission_predicate.v1"',
            '"schema_version": "plan_admission_predicate.v2"',
            ["admission"],
        ),
    )
    _run(source, tmp_path / "before", [])
    for module, old, new, expected in cases:
        path = package / (module + ".py")
        original = path.read_bytes()
        needle = old.encode()
        assert original.count(needle) == 1, module
        try:
            path.write_bytes(original.replace(needle, new.encode()))
            _run(source, tmp_path / module, expected)
        finally:
            path.write_bytes(original)
    _run(source, tmp_path / "after", [])


if __name__ == "__main__":
    tree = Path(sys.argv[1])
    sys.path[:0] = [str(tree), str(Path(__file__).resolve().parents[1])]
    observed = _exercise(Path.cwd())
    for name in ("validator", "registries", "plan_admission"):
        assert Path(
            str(sys.modules["ordinantia." + name].__file__)
        ).resolve() == tree / "ordinantia" / (name + ".py")
    print(json.dumps(observed))

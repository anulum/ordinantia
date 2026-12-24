# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — the shared guard and the tests that must use it
"""Check the guard's bounds and refuse waits that ignore the load of the host."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.hang_guard import HANG_GUARD_NS, HANG_GUARD_SECONDS, hang_guard_seconds

WAITS = {"wait_for": 1, "timeout": 0, "wait": 0, "join": 0}
"""Calls that wait, with the place of their limit among the plain arguments."""


@pytest.mark.parametrize(
    ("load", "processors", "seconds"),
    [(0.0, 12, 60.0), (12.0, 12, 60.0), (24.0, 12, 120.0), (900.0, 12, 240.0), (2.0, 0, 120.0)],
)
def test_the_guard_grows_with_the_load(load: float, processors: int, seconds: float) -> None:
    """An idle host gets a minute, a busy one more, and none more than four minutes."""
    assert hang_guard_seconds(load, processors) == seconds
    assert 60 <= HANG_GUARD_SECONDS <= 240
    assert round(HANG_GUARD_SECONDS * 10**9) == HANG_GUARD_NS


def fixed_limits(source: str) -> Iterator[int]:
    """Yield the line of every wait in ``source`` whose limit is a number above one.

    Zero and one state a limit that has to expire. A limit with a name in it, such as
    the guard, is not a fixed one.
    """
    for node in ast.walk(ast.parse(source)):
        limits: list[ast.expr] = []
        if isinstance(node, ast.BinOp) and isinstance(node.left, ast.Call):
            clock = node.left.func  # A deadline of the test's own: a clock plus a number.
            if getattr(clock, "attr", getattr(clock, "id", "")) in {"monotonic", "monotonic_ns"}:
                limits = [node.right]
        elif isinstance(node, ast.Call):
            place = WAITS.get(getattr(node.func, "attr", ""), len(node.args))
            limits = [k.value for k in node.keywords if k.arg in {"timeout", "timeout_ns"}]
            limits += node.args[place : place + 1]
        else:
            continue
        for limit in limits:
            parts = list(ast.walk(limit))
            numbers = [
                part.value
                for part in parts
                if isinstance(part, ast.Constant) and isinstance(part.value, int | float)
            ]
            if (
                not any(isinstance(part, ast.Name) for part in parts)
                and max(numbers, default=0) > 1
            ):
                yield node.lineno


def test_the_check_tells_a_fixed_limit_from_the_guard() -> None:
    """Find each form of a fixed limit and pass the guard and limits that must expire."""
    fixed = """
await asyncio.wait_for(ready.wait(), 5)
async with asyncio.timeout(5): ...
assert resume.wait(10)
worker.join(3)
future.result(timeout=15)
session.begin(topic, mark, payload, timeout_ns=10**10)
deadline = monotonic() + 15
expires = time.monotonic_ns() + 60_000_000_000
"""
    assert sorted(fixed_limits(fixed)) == list(range(2, 10))
    sound = """
await asyncio.wait_for(ready.wait(), HANG_GUARD_SECONDS)
async with asyncio.timeout(0): ...
connect(path, timeout=0)
session.begin(topic, mark, payload, timeout_ns=1)
session.begin(topic, mark, payload, timeout_ns=True)
expires = monotonic_ns() + HANG_GUARD_NS
text = ", ".join(["5", "7"])
total = count() + 7
"""
    assert list(fixed_limits(sound)) == []


def test_no_test_waits_for_a_fixed_time() -> None:
    """Every test takes the shared guard where something must happen."""
    tests = Path(__file__).parent
    found = [
        f"{path.relative_to(tests)}:{line}"
        for path in sorted(tests.rglob("*.py"))
        for line in fixed_limits(path.read_text(encoding="utf-8"))
        if path != Path(__file__)
    ]
    assert found == []

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host capacity and reconnect schedule
"""Exercise byte thresholds and reconnect validation through the public host interfaces."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from dataclasses import replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import get_clock_info, monotonic
from typing import Never, cast

import pytest

from ordinantia.core_transport import CoreEndpoint
from ordinantia.service_host import (
    OperatorConnection,
    ReconnectExhausted,
    TransportLost,
    supervise_core,
)
from ordinantia.service_runtime import WorkHost
from ordinantia.service_store import ServiceVolume
from ordinantia.storage import Capacity, PressureQueue, StoragePolicy
from tests.hang_guard import HANG_GUARD_SECONDS
from tests.invalid_arguments import invalid_arguments
from tests.test_service_store import volume_root


@pytest.mark.parametrize(
    ("delays", "limit"),
    [
        ((True,), 0),
        ((-1,), 0),
        ((1, 0), 0),
        pytest.param([1], 0, id="mutable"),
        pytest.param((10**6000,), 0, id="first-overflow"),
        pytest.param((1, 10**6000, 1), 0, id="later-overflow"),
        ((), 1),
        ((1,), 2),
        ((1, 2), 3),
    ],
)
def test_connect_budget(pytestconfig: pytest.Config, delays: object, limit: int) -> None:
    """Distinguish no attempts from a first connection with no retries."""
    attempts = 0

    async def connect() -> OperatorConnection:
        nonlocal attempts
        attempts += 1
        raise TransportLost("no link")

    schedule = cast(tuple[int, ...], delays)
    if limit:
        with pytest.raises(ReconnectExhausted):
            asyncio.run(supervise_core("loop", "ABC", connect, retry_delays_ms=schedule))
    else:
        expected = ("retry_delays_ms", "milliseconds") if isinstance(delays, list) else ()
        with (
            invalid_arguments(pytestconfig, "service_host", *expected),
            pytest.raises(ValueError, match=r"^expected finite positive millisecond delays$"),
        ):
            asyncio.run(supervise_core("loop", "ABC", connect, retry_delays_ms=schedule))
    assert attempts == limit


def test_retry_uses_milliseconds() -> None:
    """A 300 ms retry takes at least one interval. A 300 s retry exceeds any guard."""
    attempts: list[float] = []

    async def connect() -> OperatorConnection:
        attempts.append(monotonic())
        raise TransportLost("no link")

    async def exercise() -> None:
        await asyncio.wait_for(
            supervise_core("loop", "ABC", connect, retry_delays_ms=(300,)),
            timeout=HANG_GUARD_SECONDS,
        )

    with pytest.raises(ReconnectExhausted):
        asyncio.run(exercise())
    first, second = attempts
    # The event loop may wake a timer one clock tick early.
    assert second - first >= 0.300 - get_clock_info("monotonic").resolution


@pytest.mark.parametrize(
    ("rate", "seconds", "journal", "index", "floor", "critical", "warning"),
    [
        (1024, 60, 100, 400, 10, 61440, 122880),
        (5, 10, 60, 40, 10, 200, 400),
        (5, 10, 60, 40, 300, 300, 400),
        (5, 10, 60, 40, 500, 500, None),
        (2**54 + 1, 3, 0, 0, 0, 3 * (2**54 + 1), 6 * (2**54 + 1)),
    ],
)
def test_write_limit_matches_idle_reading(
    rate: int,
    seconds: int,
    journal: int,
    index: int,
    floor: int,
    critical: int,
    warning: int | None,
) -> None:
    """Use exact bytes even for reserves that would lose precision as floats."""
    events: list[tuple[str, Capacity]] = []
    with closing(sqlite3.connect(":memory:")) as db:

        def sample(connection: sqlite3.Connection) -> Capacity:
            assert connection is db
            return usage

        policy = StoragePolicy(
            rate, seconds, sample, lambda code, value: events.append((code, value))
        )
        usage = Capacity(journal, index, critical, floor)
        assert policy.level(usage) == "critical"
        with pytest.raises(PermissionError, match="DISK_PRESSURE_HARD_WATERMARK"):
            policy.check(db)
        assert events == [("UWG_STORAGE_PRESSURE_WARN", usage)]
        if warning is not None:
            for free in (critical + 1, warning):
                usage = Capacity(journal, index, free, floor)
                assert policy.level(usage) == "warning"
                events.clear()
                policy.check(db)
                assert events == [("UWG_STORAGE_PRESSURE_WARN", usage)]
        usage = Capacity(journal, index, (warning or critical) + 1, floor)
        events.clear()
        assert policy.level(usage) == "normal"
        policy.check(db)
        assert events == []


@pytest.mark.parametrize("invalid", [True, False, 0, -1])
def test_nonpositive_or_boolean_reserve_rejected(invalid: int) -> None:
    """Keep boolean values distinct from integer measurements."""
    observed: list[Capacity] = []

    def sample(_: sqlite3.Connection) -> Capacity:
        usage = Capacity(0, 0, 10, 0)
        observed.append(usage)
        return usage

    policy = StoragePolicy(1, 1, sample, lambda *_: None)
    for rate, seconds in [(invalid, 1), (1, invalid)]:
        with pytest.raises(ValueError, match="invalid burst reserve"):
            replace(policy, peak_bytes_per_second=rate, autonomy_seconds=seconds)
    assert not observed
    with closing(sqlite3.connect(":memory:")) as db:
        policy.check(db)
    assert observed == [Capacity(0, 0, 10, 0)]
    if invalid != 0 or isinstance(invalid, bool):
        with pytest.raises(ValueError, match="invalid storage measurement"):
            replace(observed[0], critical_bytes=invalid)


def test_host_limits_before_journal_access() -> None:
    """Only valid settings may reach the host checkpoint provider."""
    with TemporaryDirectory(dir=volume_root()) as folder:
        exercise_host(Path(folder))


def exercise_host(tmp_path: Path) -> None:
    """Use a real service directory and stop explicitly at an absent checkpoint."""
    attempts: list[tuple[object, ...]] = []

    def unavailable(*args: object) -> Never:
        attempts.append(args)
        raise LookupError("checkpoint unavailable")

    endpoint = CoreEndpoint(
        "loop",
        "operator",
        "test",
        "0" * 64,
        unavailable,
        ConnectionError,
        unavailable,
        unavailable,
        operator_public_key=bytes(32),
    )
    host = WorkHost(
        endpoint,
        "ABC",
        ServiceVolume(tmp_path, tmp_path, "non_root_persistent", True, True),
        partial(unavailable, "checkpoint"),
        1024,
        60,
        10,
        PressureQueue(operations=unavailable, compact_cold=unavailable, audit_scratch=unavailable),
        unavailable,
        unavailable,
    )
    for invalid in (0, -1, True):
        with pytest.raises(ValueError, match="invalid burst reserve"):
            replace(host, peak_bytes_per_second=invalid)
        with pytest.raises(ValueError, match="invalid burst reserve"):
            replace(host, autonomy_seconds=invalid)
    for floor in (-1, False):
        with pytest.raises(ValueError, match="invalid storage measurement"):
            replace(host, critical_bytes=floor)
    assert replace(host, critical_bytes=0).critical_bytes == 0
    assert not any(tmp_path.iterdir()) and not attempts
    (tmp_path / "index.sqlite").touch(mode=0o600)
    with pytest.raises(ValueError, match="millisecond delays"):
        asyncio.run(host.serve_uwg(retry_delays_ms=(10**6000,)))
    assert not attempts
    with pytest.raises(LookupError, match="checkpoint unavailable"):
        asyncio.run(host.serve_uwg(retry_delays_ms=()))
    assert attempts == [("checkpoint",)]
    assert not (tmp_path / "uwg.sqlite").exists()

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — disk pressure admission for journal writers
"""Apply a host-owned reserve before new task mutations.

The host provides an authenticated request, authorised handler table and live
measurements. Alerts go to a nonblocking local queue. Compaction and scratch
audits run outside the journal transaction.
"""

from __future__ import annotations

import shutil
import sqlite3
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Literal

from .journal import Admission, Outcome, Receipt, Request, commit

type Pressure = Literal["normal", "warning", "critical"]
type Handler = Callable[[sqlite3.Connection, Request], Outcome]


def _require_bytes(value: int) -> None:
    if type(value) is not int or value < 0:
        raise ValueError("invalid storage measurement")


def validate_storage_limits(
    peak_bytes_per_second: int, autonomy_seconds: int, *, critical_bytes: int = 0
) -> None:
    """Require an integral rate and duration above zero and a nonnegative byte floor."""
    for value in (peak_bytes_per_second, autonomy_seconds):
        if type(value) is not int or value <= 0:
            raise ValueError("invalid burst reserve")
    _require_bytes(critical_bytes)


@dataclass(frozen=True)
class Capacity:
    """One observation of a shared volume with a host-defined critical floor."""

    journal_bytes: int
    index_bytes: int
    free_bytes: int
    critical_bytes: int

    def __post_init__(self) -> None:
        for n in (self.journal_bytes, self.index_bytes, self.free_bytes, self.critical_bytes):
            _require_bytes(n)


def _wal_size(path: Path) -> int:
    """Include committed pages that have not reached the main file yet."""
    try:
        return path.with_name(path.name + "-wal").stat().st_size
    except FileNotFoundError:
        return 0


def measure(db: sqlite3.Connection, index: Path, *, critical_bytes: int) -> Capacity:
    """Measure both stores including WAL files on the journal volume using the writer connection."""
    files = {name: path for _, name, path in db.execute("PRAGMA database_list")}
    journal = Path(files["main"]).resolve()
    index = index.resolve(strict=True)
    source, target = journal.stat(), index.stat()
    if (
        not stat.S_ISREG(source.st_mode)
        or not stat.S_ISREG(target.st_mode)
        or source.st_dev != target.st_dev
        or source.st_ino == target.st_ino
    ):
        raise ValueError("expected distinct stores on one volume")
    return Capacity(
        source.st_size + _wal_size(journal),
        target.st_size + _wal_size(index),
        shutil.disk_usage(journal).free,
        critical_bytes,
    )


@dataclass(frozen=True)
class StoragePolicy:
    """Trusted deployment settings, independent of request parameters."""

    peak_bytes_per_second: int
    autonomy_seconds: int
    sample: Callable[[sqlite3.Connection], Capacity]
    warn: Callable[[str, Capacity], None]

    def __post_init__(self) -> None:
        validate_storage_limits(self.peak_bytes_per_second, self.autonomy_seconds)

    def level(self, usage: Capacity) -> Pressure:
        """Classify idle and write-time observations using identical thresholds."""
        reserve = max(
            2 * (usage.journal_bytes + usage.index_bytes),
            self.peak_bytes_per_second * self.autonomy_seconds,
        )
        if usage.free_bytes <= max(reserve, usage.critical_bytes):
            return "critical"
        if usage.free_bytes <= 2 * reserve:
            return "warning"
        return "normal"

    def check(self, db: sqlite3.Connection) -> None:
        """Signal at the soft boundary and reject at either hard boundary."""
        usage = self.sample(db)
        level = self.level(usage)
        if level != "normal":
            self.warn("UWG_STORAGE_PRESSURE_WARN", usage)
        if level == "critical":
            raise PermissionError("DISK_PRESSURE_HARD_WATERMARK")


def guarded_commit(
    db: sqlite3.Connection,
    req: Request,
    now: datetime,
    handlers: Mapping[str, Handler],
    *,
    policy: StoragePolicy,
    admit: Admission | None = None,
) -> Receipt:
    """Check after retry lookup under the writer lock, before any new transition."""
    handler = handlers[req.method]

    def apply(conn: sqlite3.Connection, request: Request) -> Outcome:
        if request.method not in {
            "work.yield",
            "work.preempt",
            "work.host_reaped",
            "work.scratch_reaped",
        }:
            policy.check(conn)
        return handler(conn, request)

    return commit(db, req, now, apply, admit=admit)


@dataclass(frozen=True)
class PressureAlert:
    """A local request to reassess pressure, never authority to delete data."""

    code: str
    observation: Capacity


class PressureQueue:
    """Coalesce work for one store, retaining unacknowledged lanes in memory.

    Wire notify to StoragePolicy.warn. The host calls drain after commit or
    rollback and on retry ticks. Consumers must be idempotent and check current
    conditions before acting. Reassess storage on startup after a crash.
    """

    def __init__(
        self,
        *,
        operations: Callable[[PressureAlert], bool],
        compact_cold: Callable[[PressureAlert], bool],
        audit_scratch: Callable[[PressureAlert], bool],
    ) -> None:
        self._consumers = {
            "operations": operations,
            "compact_cold": compact_cold,
            "audit_scratch": audit_scratch,
        }
        self._pending: dict[str, PressureAlert] = {}
        self._lock = Lock()
        self._worker = Lock()

    def notify(self, code: str, observation: Capacity) -> None:
        """Keep the latest observation for each lane without calling consumers."""
        alert = PressureAlert(code, observation)
        with self._lock:
            self._pending = dict.fromkeys(self._consumers, alert)

    def retire_maintenance(self) -> None:
        """Drop pending maintenance on recovery without suppressing operations alerts."""
        with self._lock:
            self._pending.pop("compact_cold", None)
            self._pending.pop("audit_scratch", None)

    def drain(self, db: sqlite3.Connection) -> tuple[str, ...]:
        """Try each pending lane once outside the writer transaction and report retries."""
        if db.in_transaction:
            raise ValueError("storage maintenance requires a completed transaction")
        if not self._worker.acquire(blocking=False):
            raise RuntimeError("storage maintenance already running")
        try:
            with self._lock:
                batch = self._pending.copy()
            for lane, alert in batch.items():
                self._deliver(lane, alert)
            with self._lock:
                return tuple(self._pending)
        finally:
            self._worker.release()

    def _deliver(self, lane: str, alert: PressureAlert) -> None:
        try:
            accepted = self._consumers[lane](alert)
        except OSError:
            return
        if accepted is True:
            with self._lock:
                if self._pending.get(lane) is alert:
                    del self._pending[lane]


@dataclass(frozen=True)
class PressureReport:
    """Result of one observation and one bounded delivery pass."""

    level: Pressure
    observation: Capacity
    pending: tuple[str, ...]


class StorageMonitor:
    """Single-writer adapter for one open journal and a dedicated pressure queue.

    Construct on the writer thread before accepting traffic. Call poll on idle
    ticks and after writes, including refused writes. Recovery keeps operations
    alerts but retires stale maintenance requests. The host still checks each
    write independently using policy, even between ticks.
    """

    def __init__(
        self,
        db: sqlite3.Connection,
        *,
        peak_bytes_per_second: int,
        autonomy_seconds: int,
        sample: Callable[[sqlite3.Connection], Capacity],
        queue: PressureQueue,
    ) -> None:
        self._db = db
        self._queue = queue
        self.policy = StoragePolicy(peak_bytes_per_second, autonomy_seconds, sample, queue.notify)
        self._previous: Pressure = "normal"
        self.startup = self.poll()

    @property
    def connection(self) -> sqlite3.Connection:
        """Return the writer connection whose volume this monitor samples."""
        return self._db

    def poll(self) -> PressureReport:
        """Reassess before delivery, without replaying successful jobs on every tick."""
        if self._db.in_transaction:
            raise ValueError("storage sampling requires a completed transaction")
        usage = self.policy.sample(self._db)
        level = self.policy.level(usage)
        if level == "normal":
            self._queue.retire_maintenance()
        elif level != self._previous:
            self._queue.notify("UWG_STORAGE_PRESSURE_WARN", usage)
        self._previous = level
        return PressureReport(level, usage, self._queue.drain(self._db))

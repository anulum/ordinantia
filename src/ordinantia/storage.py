# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — disk pressure admission for journal writers
"""Apply a host-owned reserve before new task mutations.

The host provides an authenticated request, authorized handler table and live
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

from .journal import Outcome, Receipt, Request, commit

type Handler = Callable[[sqlite3.Connection, Request], Outcome]


@dataclass(frozen=True)
class Capacity:
    """One observation of a shared volume with a host-defined critical floor."""

    journal_bytes: int
    index_bytes: int
    free_bytes: int
    critical_bytes: int

    def __post_init__(self) -> None:
        for n in (self.journal_bytes, self.index_bytes, self.free_bytes, self.critical_bytes):
            if type(n) is not int or n < 0:
                raise ValueError("invalid storage measurement")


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
        for value in (self.peak_bytes_per_second, self.autonomy_seconds):
            if type(value) is not int or value <= 0:
                raise ValueError("invalid burst reserve")

    def check(self, db: sqlite3.Connection) -> None:
        """Signal at the soft boundary and reject at either hard boundary."""
        usage = self.sample(db)
        reserve = max(
            2 * (usage.journal_bytes + usage.index_bytes),
            self.peak_bytes_per_second * self.autonomy_seconds,
        )
        if usage.free_bytes <= max(2 * reserve, usage.critical_bytes):
            self.warn("UWG_STORAGE_PRESSURE_WARN", usage)
        if usage.free_bytes <= max(reserve, usage.critical_bytes):
            raise PermissionError("DISK_PRESSURE_HARD_WATERMARK")


def guarded_commit(
    db: sqlite3.Connection,
    req: Request,
    now: datetime,
    handlers: Mapping[str, Handler],
    *,
    policy: StoragePolicy,
) -> Receipt:
    """Check after retry lookup under the writer lock, before any new transition."""
    handler = handlers[req.method]

    def apply(conn: sqlite3.Connection, request: Request) -> Outcome:
        if request.method not in {"work.yield", "work.preempt", "work.host_reaped"}:
            policy.check(conn)
        return handler(conn, request)

    return commit(db, req, now, apply)

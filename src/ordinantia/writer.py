# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — monitored journal writer lifecycle
"""Host adapter for already authenticated and authorised offline transitions.

Use one dedicated event loop and connection. The host owns the connection,
clock, registered transitions and nonblocking maintenance request consumers.
No network listeners, credentials or dispatch permissions are created here.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime

from .journal import Admission, Receipt, Request
from .leases import configure
from .storage import Handler, StorageMonitor, guarded_commit


class JournalWriter:
    """One writer lifetime. Do not reuse a handle after leaving the context."""

    def __init__(
        self,
        handlers: Mapping[str, Handler],
        monitor: StorageMonitor,
        interval_ms: int,
        *,
        admit: Admission | None = None,
    ) -> None:
        if type(interval_ms) is not int or interval_ms <= 0:
            raise ValueError("positive monitoring interval required")
        self._admit = admit
        self._loop = asyncio.get_running_loop()
        self._db = monitor.connection
        self._handlers = dict(handlers)
        self._monitor = monitor
        self._interval = interval_ms / 1000
        self._timer: asyncio.TimerHandle | None = None
        self._pending: asyncio.Handle | None = None
        self.report = monitor.startup
        self.sample_error: str | None = None

    def _poll(self) -> None:
        """Keep monitoring errors separate from durable mutation results."""
        self._pending = None
        try:
            self.report = self._monitor.poll()
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.sample_error = type(exc).__name__
        else:
            self.sample_error = None

    def _tick(self) -> None:
        self._timer = self._loop.call_later(self._interval, self._tick)
        self._schedule()

    def _schedule(self) -> None:
        if self._pending is None:
            self._pending = self._loop.call_soon(self._poll)

    @contextmanager
    def running(self) -> Iterator[JournalWriter]:
        """Schedule idle sampling and flush the last pending notification at exit."""
        if self._timer is not None or asyncio.get_running_loop() is not self._loop:
            raise RuntimeError("writer already used or on another loop")
        configure(self._db)
        self._timer = self._loop.call_later(self._interval, self._tick)
        try:
            yield self
        finally:
            self._timer.cancel()
            if self._pending is not None:
                self._pending.cancel()
                self._poll()

    def write(self, request: Request, now: datetime) -> Receipt:
        """Admit each write independently, then schedule a check after commit or refusal."""
        if (
            self._timer is None
            or self._timer.cancelled()
            or asyncio.get_running_loop() is not self._loop
        ):
            raise RuntimeError("inactive journal writer")
        try:
            return guarded_commit(
                self._db,
                request,
                now,
                self._handlers,
                policy=self._monitor.policy,
                admit=self._admit,
            )
        finally:
            self._schedule()

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — authenticated task service adapter
"""Handle authenticated Core forwards on one monitored writer per namespace.

Only the host may supply the verified Core envelope, current binding resolver,
clock and policy. Never expose dispatch directly to a client socket. The host
must withdraw a binding on disconnect, replacement or loss of trust. No
listener, trust roots, permissions or installation are provided here.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import cast

from .journal import Outcome, Receipt, Request, seat_subject
from .seats import SeatBinding, SeatGate
from .storage import Handler, StorageMonitor
from .writer import JournalWriter

_REGISTER = "work.register_seat"


@dataclass(frozen=True)
class _Forwarded(Request):
    gate: SeatGate = field(repr=False)


def _body(frame: Mapping[str, object], method: str, namespace: str, gate: SeatGate) -> _Forwarded:
    caller = gate.binding.peer.destination.receiver
    body = frame.get("body")
    fields = {"key", "params"} if method == _REGISTER else {"key", "params", "subject"}
    if not isinstance(body, dict) or body.keys() != fields:
        raise ValueError("invalid work body")
    key, params = body["key"], body["params"]
    subject = seat_subject(namespace, caller) if method == _REGISTER else body["subject"]
    if not isinstance(key, str) or not isinstance(subject, str) or not isinstance(params, dict):
        raise ValueError("invalid work fields")
    return _Forwarded(caller, key, namespace, subject, method, params, gate)


class WorkService:
    """Share one journal across authorized seats on the same hub and namespace."""

    def __init__(
        self,
        hub: str,
        namespace: str,
        monitor: StorageMonitor,
        interval_ms: int,
        *,
        current: Callable[[str], SeatBinding | None],
        authorize: Callable[[SeatBinding, Request], bool],
        clock: Callable[[], datetime],
        claim_exec: Handler,
    ) -> None:
        self._hub = hub
        self._namespace = namespace
        self._current = current
        self._authorize = authorize
        self._clock = clock
        self._writer = JournalWriter(
            {_REGISTER: self._register, "work.claim_exec": claim_exec},
            monitor,
            interval_ms,
            admit=self._admit,
        )

    @contextmanager
    def running(self) -> Iterator[WorkService]:
        """Start idle monitoring and stop accepting writes on context exit."""
        with self._writer.running():
            yield self

    def _resolve(self, frame: Mapping[str, object]) -> SeatGate:
        identity = frame.get("identity")
        if not isinstance(identity, dict) or not isinstance(identity.get("bound_name"), str):
            raise PermissionError("missing Core identity")
        caller = identity["bound_name"]
        binding = self._current(caller)
        if (
            binding is None
            or binding.peer.destination.hub != self._hub
            or binding.peer.destination.receiver != caller
            or binding.connection_tag != frame.get("connection_tag")
            or identity.get("key_source") != "bundle"
            or identity.get("pinned_key_id") != binding.peer.pinned_key_id
        ):
            raise PermissionError("untrusted Core connection")
        return SeatGate(binding, lambda: self._current(caller), self._clock)

    def _admit(self, db: sqlite3.Connection, req: Request) -> None:
        gate = cast(_Forwarded, req).gate
        gate.admit(db, req)
        if self._authorize(gate.binding, req) is not True:
            raise PermissionError("work permission denied")
        if (
            req.method != _REGISTER
            and not db.execute(
                "SELECT 1 FROM uwg_items WHERE item_id=? AND namespace=?",
                (req.subject, req.namespace),
            ).fetchone()
        ):
            raise PermissionError("item outside service namespace")

    @staticmethod
    def _register(db: sqlite3.Connection, req: Request) -> Outcome:
        return cast(_Forwarded, req).gate.register(db, req)

    def dispatch(self, frame: Mapping[str, object]) -> Receipt:
        """Resolve an authenticated forward and recheck authority under the write lock."""
        if frame.get("type") != "service.forward" or frame.get("prefix") != "work":
            raise ValueError("invalid work route")
        verb = frame.get("method")
        if verb not in ("register_seat", "claim_exec"):
            raise ValueError("unsupported work method")
        gate = self._resolve(frame)
        req = _body(frame, f"work.{verb}", self._namespace, gate)
        return self._writer.write(req, self._clock())

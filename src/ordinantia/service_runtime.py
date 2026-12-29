# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — authenticated work service host
"""Run the trusted host on an existing, independently pinned service journal."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field, replace

from .core_transport import CoreConnector, CoreEndpoint
from .listing import ReaderSession
from .service import ExecutionService
from .service_host import OperatorConnection, supervise_core
from .service_store import ServiceVolume, capture_restart
from .storage import PressureQueue, StorageMonitor, validate_storage_limits
from .witness_recovery import RestartEvidence
from .witness_resolution import Hold


@dataclass(frozen=True)
class WorkHost:
    """Host-owned policy and transport. No RPC may supply these inputs."""

    endpoint: CoreEndpoint
    namespace: str
    volume: ServiceVolume
    restart: Callable[[], tuple[bytes, str]]
    peak_bytes_per_second: int
    autonomy_seconds: int
    critical_bytes: int
    pressure: PressureQueue
    build: Callable[[StorageMonitor], ExecutionService]
    observe: Callable[[asyncio.Event], None]

    settlement: Callable[[], RestartEvidence] | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        validate_storage_limits(
            self.peak_bytes_per_second, self.autonomy_seconds, critical_bytes=self.critical_bytes
        )

    def _evidence(self) -> RestartEvidence | None:
        """Ask the configured provider; only a host that names none starts without a check."""
        if self.settlement is None:
            return None
        evidence = self.settlement()
        if not isinstance(evidence, RestartEvidence):
            raise Hold("missing_evidence")
        return evidence

    def _service(self, monitor: StorageMonitor) -> ExecutionService:
        service = self.build(monitor)
        if (
            not isinstance(service, ExecutionService)
            or service._writer._monitor is not monitor
            or service._hub != self.endpoint.hub
            or service._namespace != self.namespace
        ):
            raise PermissionError("foreign service binding")
        readers = service._readers
        if readers is not None and (
            not isinstance(readers, ReaderSession) or readers._volume != self.volume
        ):
            raise PermissionError("foreign reader volume")
        return service

    async def serve_uwg(self, *, retry_delays_ms: tuple[int, ...]) -> None:
        """Retain exclusive directory ownership through retries, teardown and cancellation."""
        peer = self.endpoint
        peer.lease.require_binding(peer, self.namespace)
        previous: bytes | None = None
        with peer.lease.supervise(), self.volume.exclusive(), ExitStack() as resources:

            async def connect() -> OperatorConnection:
                peer.lease.require_current()
                resources.close()
                raw, pin = self.restart()
                db = resources.enter_context(self.volume.restart(raw, expected_sha256=pin))
                if previous is not None and capture_restart(db) != previous:
                    raise PermissionError("journal changed between service sessions")
                monitor = StorageMonitor(
                    db,
                    peak_bytes_per_second=self.peak_bytes_per_second,
                    autonomy_seconds=self.autonomy_seconds,
                    sample=lambda conn: self.volume.measure(
                        conn, critical_bytes=self.critical_bytes
                    ),
                    queue=self.pressure,
                )
                evidence = self._evidence()
                if evidence is not None:
                    evidence.verify(db, raw, pin)

                def build() -> ExecutionService:
                    # The peer handshake awaited network I/O. Reuse the pins, never the verdict.
                    if evidence is not None:
                        evidence.verify(db, raw, pin)
                        peer.lease.require_binding(peer, self.namespace)
                    return self._service(monitor)

                connector = CoreConnector(
                    peer.hub,
                    peer.sender,
                    peer.key_id,
                    peer.certificate_sha256,
                    peer.dial,
                    peer.closed,
                    peer.registration,
                    peer.sign,
                    build,
                    operator_public_key=peer.operator_public_key,
                    lease=peer.lease,
                )
                try:
                    conn = await connector()
                except BaseException:
                    resources.close()
                    raise

                async def close() -> None:
                    nonlocal previous
                    try:
                        previous = capture_restart(db)
                    finally:
                        try:
                            await conn.close()
                        finally:
                            resources.close()

                try:
                    session = replace(conn, close=close)
                    self.observe(session.ready)
                except BaseException:
                    await close()
                    raise
                return session

            await supervise_core(peer.hub, self.namespace, connect, retry_delays_ms=retry_delays_ms)

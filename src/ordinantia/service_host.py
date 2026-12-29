# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — Core service operator lifecycle
"""Bound reconnection of an authenticated operator without retrying RPC bodies."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field

from .listing import ReaderSession
from .service import WorkService


class TransportLost(ConnectionError):
    """Host signal for a retryable transport loss during connect, receive or send."""


class ReconnectExhausted(ConnectionError):
    """The operator consumed every configured retry delay."""


class _WireLoss(Exception):
    """Distinguish I/O loss from errors in a host callback or service cleanup."""


@dataclass(frozen=True, eq=False)
class OperatorConnection:
    """One verified Core transport and a fresh service built for its session."""

    authenticated_hub: str
    session_nonce: str
    service: WorkService
    receive: Callable[[], Awaitable[str | bytes]]
    send_signed: Callable[[dict[str, object]], Awaitable[None]]
    close: Callable[[], Awaitable[None]]
    ready: asyncio.Event = field(default_factory=asyncio.Event, init=False)

    async def _receive(self) -> str | bytes:
        try:
            return await self.receive()
        except TransportLost as exc:
            raise _WireLoss from exc

    async def _send(self, frame: dict[str, object]) -> None:
        try:
            await self.send_signed(frame)
        except TransportLost as exc:
            raise _WireLoss from exc

    async def _serve(self, hub: str, namespace: str, seen: set[str]) -> None:
        readers = self.service._readers
        if (
            self.authenticated_hub != hub
            or self.service._namespace != namespace
            or not isinstance(self.session_nonce, str)
            or not self.session_nonce.strip()
            or self.session_nonce.strip() != self.session_nonce
            or not self.session_nonce.isprintable()
            or self.session_nonce in seen
            or (readers is not None and not isinstance(readers, ReaderSession))
        ):
            await self.close()
            raise PermissionError("invalid operator session")
        seen.add(self.session_nonce)
        # Strip only the loss from a possible group of transport and producer errors.
        with suppress(_WireLoss):
            await self.service.serve_connection(
                authenticated_hub=self.authenticated_hub,
                receive=self._receive,
                send_signed=self._send,
                close=self.close,
                ready=self.ready,
            )


def _retry_seconds(milliseconds: tuple[int, ...]) -> list[float]:
    """Convert the complete schedule before the first connection attempt."""
    reason = "expected finite positive millisecond delays"
    if not isinstance(milliseconds, tuple):
        raise ValueError(reason)
    seconds: list[float] = []
    for delay in milliseconds:
        if type(delay) is not int or delay <= 0:
            raise ValueError(reason)
        try:
            seconds.append(delay / 1000)
        except OverflowError as exc:
            raise ValueError(reason) from exc
    return seconds


async def supervise_core(
    hub: str,
    namespace: str,
    connect: Callable[[], Awaitable[OperatorConnection]],
    *,
    retry_delays_ms: tuple[int, ...],
) -> None:
    """Reauthenticate after explicit transport loss with a finite host schedule.

    The host closes partial handshakes and supplies fresh authority on every
    call. A registration never replenishes the retry budget. Cancel the task
    to stop it. Never infer a retry from an arbitrary connection exception.
    """
    delays = iter(_retry_seconds(retry_delays_ms))
    seen: set[str] = set()
    while True:
        try:
            connection = await connect()
        except TransportLost:
            pass
        else:
            await connection._serve(hub, namespace, seen)
        delay = next(delays, None)
        if delay is None:
            raise ReconnectExhausted("Core reconnect budget exhausted")
        await asyncio.sleep(delay)

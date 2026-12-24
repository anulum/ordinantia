# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — operator provider admission and rotation
"""Enforce the paired Core bundles and trusted issuer expiry."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Never

import pytest

from ordinantia.core_transport import CoreEndpoint
from ordinantia.operator_provider import CoreEnrollment, CoreKey, OperatorProvider
from tests.hang_guard import HANG_GUARD_SECONDS


@dataclass(frozen=True)
class Key:
    """Public record supplied by a verified bundle."""

    key_id: str = "operator"
    public_key: bytes = bytes(range(32))
    senders: frozenset[str] = frozenset({"TEST/work"})
    revoked: bool = False
    expires_at: float | None = None


def _unexpected(*args: object) -> Never:
    raise AssertionError("credential or transport used during enrollment")


async def _dial() -> Never:
    _unexpected()


def _issue(provider: OperatorProvider, grant: CoreEnrollment) -> CoreEndpoint:
    return provider.install(
        grant, dial=_dial, closed=EOFError, registration=_unexpected, sign=_unexpected
    )


def _grant() -> CoreEnrollment:
    return CoreEnrollment(
        "loop",
        "ABC",
        "TEST/work",
        "operator",
        "a" * 64,
        datetime.now(UTC) + timedelta(minutes=5),
        {"operator": Key()},
        {"operator": Key()},
        frozenset({("work", "TEST/work", "operator")}),
    )


def test_provider_admission() -> None:
    """Reject a foreign scope, missing grant or inconsistent key before dialing."""
    provider = OperatorProvider()
    grant = _grant()
    peer = _issue(provider, grant)
    assert peer.operator_public_key == Key().public_key
    peer.lease.require_binding(peer, "ABC")
    with pytest.raises(PermissionError, match="scope"):
        peer.lease.require_binding(peer, "OTHER")
    for wrong in (
        replace(peer, hub="other"),
        replace(peer, key_id="other"),
        replace(peer, sender="other"),
        replace(peer, certificate_sha256="b" * 64),
        replace(peer, operator_public_key=bytes(32)),
    ):
        with pytest.raises(PermissionError, match="scope"):
            wrong.lease.require_binding(wrong)

    for invalid in (
        replace(grant, namespace=" "),
        replace(grant, certificate_sha256="bad"),
        replace(grant, expires_at=datetime(2026, 1, 1)),
        replace(grant, services={"operator": Key(expires_at=True)}),
    ):
        with pytest.raises(ValueError):
            _issue(provider, invalid)
    with pytest.raises(PermissionError, match="withdrawn"):
        peer.lease.require_current()
    for denied in (
        replace(grant, identities={}),
        replace(grant, services={}),
        replace(grant, grants=frozenset({("other", grant.sender, grant.key_id)})),
        replace(grant, expires_at=datetime.now(UTC) - timedelta(seconds=1)),
        replace(grant, services={"operator": Key(public_key=bytes(32))}),
    ):
        with pytest.raises(PermissionError):
            _issue(provider, denied)
    for wrong_key in (
        Key(revoked=True),
        Key(key_id="foreign"),
        Key(senders=frozenset({"other"})),
        Key(public_key=b"short"),
        Key(expires_at=1.0),
    ):
        for role in ("services", "identities"):
            records = {"operator": wrong_key}
            candidate = (
                replace(grant, services=records)
                if role == "services"
                else replace(grant, identities=records)
            )
            with pytest.raises(PermissionError):
                _issue(provider, candidate)


def test_live_rotation() -> None:
    """Never restore a retired binding through rollback of the key mapping."""
    provider = OperatorProvider()
    grant = _grant()
    records: dict[str, CoreKey] = {"operator": Key()}
    original = records["operator"]
    peer = _issue(provider, replace(grant, services=records))
    records["operator"] = Key()
    with pytest.raises(PermissionError, match="replaced"):
        peer.lease.require_current()
    records["operator"] = original
    with pytest.raises(PermissionError, match="withdrawn"):
        peer.lease.require_current()

    async def exercise() -> None:
        active = _issue(provider, grant)
        started = asyncio.Event()

        async def idle() -> None:
            with active.lease.supervise():
                started.set()
                await asyncio.Event().wait()

        task = asyncio.create_task(idle())
        await asyncio.wait_for(started.wait(), HANG_GUARD_SECONDS)
        fresh = _issue(provider, grant)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, HANG_GUARD_SECONDS)
        fresh.lease.require_current()
        provider.withdraw()
        with pytest.raises(PermissionError, match="withdrawn"):
            fresh.lease.require_current()

    asyncio.run(exercise())

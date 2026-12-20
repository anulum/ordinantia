# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — Core work operator enrollment
"""Join the host's verified Core identity, service grants and signing callbacks."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from .core_transport import CoreEndpoint, CoreSocket, OperatorLease
from .journal import Document


class CoreKey(Protocol):
    """Read-only subset of Core's EventSignatureKey."""

    @property
    def key_id(self) -> str:
        """Return the Core key identifier."""
        ...

    @property
    def public_key(self) -> bytes:
        """Return the raw public verification key."""
        ...

    @property
    def senders(self) -> frozenset[str]:
        """Return the exact authorized Core senders."""
        ...

    @property
    def revoked(self) -> bool:
        """Report whether this key has been withdrawn."""
        ...

    @property
    def expires_at(self) -> float | None:
        """Return the optional Unix expiry timestamp."""
        ...


@dataclass(frozen=True)
class CoreEnrollment:
    """Authenticated host inputs for one work operator and one namespace."""

    hub: str
    namespace: str
    sender: str
    key_id: str
    certificate_sha256: str
    expires_at: datetime
    identities: Mapping[str, CoreKey]
    services: Mapping[str, CoreKey]
    grants: frozenset[tuple[str, str, str]]

    def _key(self, records: Mapping[str, CoreKey]) -> CoreKey:
        key = records.get(self.key_id)
        if (
            key is None
            or key.key_id != self.key_id
            or key.revoked is not False
            or not isinstance(key.senders, frozenset)
            or self.sender not in key.senders
            or not isinstance(key.public_key, bytes)
            or len(key.public_key) != 32
        ):
            raise PermissionError("untrusted Core work key")
        return key

    def _pair(self) -> tuple[CoreKey, CoreKey]:
        if (
            not isinstance(self.grants, frozenset)
            or ("work", self.sender, self.key_id) not in self.grants
        ):
            raise PermissionError("missing Core work grant")
        identity = self._key(self.identities)
        service = self._key(self.services)
        if identity.public_key != service.public_key:
            raise PermissionError("different Core work keys")
        return identity, service


def _expiry(deadline: datetime, keys: tuple[CoreKey, CoreKey]) -> datetime:
    if not isinstance(deadline, datetime) or deadline.utcoffset() is None:
        raise ValueError("issuer deadline required")
    limit = deadline.astimezone(UTC)
    for key in keys:
        value = key.expires_at
        if value is not None:
            if type(value) not in (float, int):
                raise ValueError("invalid Core key deadline")
            limit = min(limit, datetime.fromtimestamp(value, UTC))
    return limit


class _EnrollmentLease(OperatorLease):
    def __init__(self, source: CoreEnrollment, guard: Callable[[], None] | None) -> None:
        self.guard = guard
        labels = (source.hub, source.namespace, source.sender, source.key_id)
        if not all(isinstance(x, str) and x and x.isprintable() and x == x.strip() for x in labels):
            raise ValueError("invalid Core operator scope")
        if not re.fullmatch("[a-f0-9]{64}", source.certificate_sha256):
            raise ValueError("invalid Core certificate digest")
        self.source = source
        self.keys = source._pair()
        self.public_key = self.keys[0].public_key
        super().__init__(expires_at=_expiry(source.expires_at, self.keys))

    def require_current(self) -> None:
        """Retire the grant permanently if either trusted record is replaced."""
        super().require_current()
        try:
            if self.guard is not None:
                self.guard()
            first, second = self.source._pair()
            if first is not self.keys[0] or second is not self.keys[1]:
                raise PermissionError("replaced Core operator key")
        except Exception:
            self.revoke()
            raise

    def require_binding(self, peer: CoreEndpoint, namespace: str | None = None) -> None:
        """Check the endpoint before dialing and the writer before serving."""
        self.require_current()
        source = self.source
        if (
            peer.hub != source.hub
            or peer.sender != source.sender
            or peer.key_id != source.key_id
            or peer.certificate_sha256 != source.certificate_sha256
            or peer.operator_public_key != self.public_key
            or namespace not in (None, source.namespace)
        ):
            raise PermissionError("foreign Core operator scope")


class OperatorProvider:
    """Own one enrollment at a time on the host event loop."""

    def __init__(self) -> None:
        self._lease: _EnrollmentLease | None = None

    def withdraw(self) -> None:
        """Retire all connections issued under the previous enrollment."""
        if self._lease is not None:
            self._lease.revoke()
            self._lease = None

    def install(
        self,
        enrollment: CoreEnrollment,
        *,
        dial: Callable[[], Awaitable[CoreSocket]],
        closed: type[Exception],
        registration: Callable[[], Document],
        sign: Callable[[Document, str, str, int], Document],
        guard: Callable[[], None] | None = None,
    ) -> CoreEndpoint:
        """Withdraw first, even when the replacement cannot be admitted."""
        self.withdraw()
        lease = _EnrollmentLease(enrollment, guard)
        lease.require_current()
        self._lease = lease
        return CoreEndpoint(
            enrollment.hub,
            enrollment.sender,
            enrollment.key_id,
            enrollment.certificate_sha256,
            dial,
            closed,
            registration,
            sign,
            operator_public_key=lease.public_key,
            lease=lease,
        )

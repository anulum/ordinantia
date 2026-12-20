# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline witness destination agreement
"""Bind a reconstructed checkpoint to independently provisioned receiver journals."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass

from .delivery import Destination
from .jcs import jcs_sha256
from .witness import Boundary, Draft, reconstruct, verify_draft
from .witness_range import Reservation, _number


@dataclass(frozen=True)
class Route:
    """A namespace and its independently configured receiver incarnation."""

    namespace: str
    destination: Destination
    generation: int


@dataclass(frozen=True)
class Manifest:
    """Complete membership under one externally retained snapshot generation."""

    generation: int
    routes: tuple[Route, ...]

    def digest(self) -> str:
        """Pin all assignments in namespace, hub and receiver order."""
        _number(self.generation)
        if not self.routes or type(self.routes) is not tuple:
            raise ValueError("missing immutable destination list")
        identities: dict[Destination, int] = {}
        rows: dict[tuple[str, str, str], int] = {}
        for route in self.routes:
            _number(route.generation)
            if not re.fullmatch("[A-Z]{2,8}", route.namespace):
                raise ValueError("invalid destination namespace")
            dest = route.destination
            if identities.setdefault(dest, route.generation) != route.generation:
                raise ValueError("conflicting receiver generation")
            key = route.namespace, dest.hub, dest.receiver
            if key in rows:
                raise ValueError("duplicate destination assignment")
            rows[key] = route.generation
        return jcs_sha256(
            {
                "schema": "uwg.destinations.draft1",
                "generation": self.generation,
                "routes": [[*key, rows[key]] for key in sorted(rows)],
            }
        )


@dataclass(frozen=True)
class Agreement:
    """Local comparison result usable only during the host's fenced read."""

    draft: Draft
    generation: int
    policy_sha256: str
    destinations_sha256: str
    active: Callable[[], bool]

    def matches(self, record: Reservation) -> bool:
        """Check membership and exact draft alongside the host's other fences."""
        return (
            type(record.generation) is int
            and record.generation == self.generation
            and record.policy_sha256 == self.policy_sha256
            and record.destinations_sha256 == self.destinations_sha256
            and record.draft == self.draft
            and self.active() is True
        )


@contextmanager
def compare(
    source: sqlite3.Connection,
    previous: Boundary,
    through: int,
    *,
    policy_sha256: str,
    manifest: Manifest,
    expected_sha256: str,
    readers: Mapping[tuple[Destination, int], sqlite3.Connection],
    current: Callable[[], bool],
) -> Iterator[Agreement]:
    """Compare each affected receiver once before entering any sender transaction.

    The host supplies authenticated receiver handles and holds membership,
    policy and journal snapshots stable until the scope ends. The synchronous
    current callback must also check any invalidation of those snapshots.
    """
    digest = manifest.digest()
    if digest != expected_sha256:
        raise ValueError("destination manifest pin mismatch")
    live = True

    def active() -> bool:
        return live and current() is True

    def check() -> None:
        if not active():
            raise PermissionError("stale destination snapshot")

    check()
    draft = reconstruct(source, previous, through, policy_sha256)
    affected = set(json.loads(draft.frame)["payload"]["namespaces"])
    required = [route for route in manifest.routes if route.namespace in affected]
    if not affected or affected != {route.namespace for route in required}:
        raise ValueError("missing destination namespace")
    seen = {source}
    endpoints = dict.fromkeys((route.destination, route.generation) for route in required)
    for endpoint in endpoints:
        check()
        reader = readers.get(endpoint)
        if reader is None or reader in seen:
            raise ValueError("missing or reused destination reader")
        seen.add(reader)
        verify_draft(reader, previous, through, policy_sha256, draft.frame)
    check()
    try:
        yield Agreement(draft, manifest.generation, policy_sha256, digest, active)
        check()
    finally:
        live = False

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — settled witness restart verification
"""Recheck the final resolved delivery against an offline service restart."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .delivery import Destination
from .leases import transaction
from .service_store import _decode_restart, capture_restart
from .witness import Boundary
from .witness_destinations import Manifest, compare
from .witness_range import Head, Reservation
from .witness_resolution import Hold, Resolver


def verify_restart(
    source: sqlite3.Connection,
    log: sqlite3.Connection,
    resolver: Resolver,
    record: Reservation,
    *,
    raw: bytes,
    restart_sha256: str,
    previous: Boundary,
    tip: Head,
    policy_sha256: str,
    manifest: Manifest,
    destinations_sha256: str,
    readers: Mapping[tuple[Destination, int], sqlite3.Connection],
    current: Callable[[], bool],
) -> bytes:
    """Return the recorded resolution only at a fully settled, independently pinned tip.

    Hold the host fence across all stores throughout verification. Supply the
    restart digest, predecessor, tip and configuration from independent custody.
    This comparison never finishes pending attempts or grants live authority.
    """
    stores = (source, log, resolver.ledger.db, resolver.floor, resolver.review)
    if (
        len(set(stores)) != len(stores)
        or any(db.in_transaction for db in stores)
        or set(stores).intersection(readers.values())
    ):
        raise Hold("invalid_stores")
    head, _ = _decode_restart(raw, restart_sha256)
    with compare(
        source,
        previous,
        head.last,
        policy_sha256=policy_sha256,
        manifest=manifest,
        expected_sha256=destinations_sha256,
        readers=readers,
        current=current,
    ) as agreement:
        if (
            not agreement.matches(record)
            or head.root != agreement.draft.boundary.root
            or capture_restart(source) != raw
        ):
            raise Hold("restart_mismatch")
        resolver._check(record)
        with (
            resolver.ledger.read(record, tip) as proof,
            transaction(log),
            transaction(resolver.floor),
        ):
            retained = resolver.floor.execute(
                "SELECT 1 FROM witness_floor WHERE n=? AND id=?",
                (tip.witness_seq, record.reservation_id),
            ).fetchone()
            if retained is None or resolver.position() != tip or proof.snapshot.tip != tip:
                raise Hold("stale_witness")
            result = resolver._existing(log, record, proof.delivery)
            if result is None:
                raise Hold("missing_evidence")
            # The delivered interval can still be valid while its successor
            # is waiting in the sender log and has no ledger entry yet.
            journal = record.draft.boundary.journal_instance
            if log.execute(
                "SELECT 1 FROM witness_pending WHERE journal=? "
                "UNION ALL SELECT 1 FROM witness_attempts WHERE journal=? AND id>"
                "(SELECT attempt_id FROM witness_resolutions WHERE id=?) LIMIT 1",
                (journal, journal, record.reservation_id),
            ).fetchone():
                raise Hold("stale_witness")
            resolver._retained(record, proof.delivery, proof.registration)
            proof.snapshot.check()
            return result


@dataclass(frozen=True, kw_only=True)
class RestartEvidence:
    """Host-owned evidence for a single offline connection attempt."""

    log: sqlite3.Connection
    resolver: Resolver
    record: Reservation
    previous: Boundary
    tip: Head
    policy_sha256: str
    manifest: Manifest
    destinations_sha256: str
    readers: Mapping[tuple[Destination, int], sqlite3.Connection]
    current: Callable[[], bool]

    def verify(self, source: sqlite3.Connection, raw: bytes, pin: str) -> None:
        """Require settlement against this attempt's original independent pins."""
        try:
            verify_restart(
                source,
                self.log,
                self.resolver,
                self.record,
                raw=raw,
                restart_sha256=pin,
                previous=self.previous,
                tip=self.tip,
                policy_sha256=self.policy_sha256,
                manifest=self.manifest,
                destinations_sha256=self.destinations_sha256,
                readers=self.readers,
                current=self.current,
            )
        except sqlite3.Error as exc:
            raise Hold("missing_evidence") from exc
        except (PermissionError, ValueError) as exc:
            # Preserve existing Hold reasons and chain the original local diagnostic.
            reason = {
                "stale destination snapshot": "stale_fence",
                "lost witness snapshot": "stale_fence",
                "witness authority lost": "stale_fence",
                "missing ledger position": "missing_evidence",
                "missing registration": "missing_evidence",
                "missing delivery": "missing_evidence",
                "independent tip mismatch": "stale_witness",
                "wrong witness tip": "stale_witness",
            }.get(str(exc), "untrusted_proof")
            raise Hold(reason) from exc

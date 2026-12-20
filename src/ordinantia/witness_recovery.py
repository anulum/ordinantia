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
            resolver._retained(record, proof.delivery, proof.registration)
            proof.snapshot.check()
            return result

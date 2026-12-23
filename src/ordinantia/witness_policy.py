# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline policy comparison
"""Prepare consecutive unsigned payloads for independent structural review."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass

from .jcs import canonicalise_jcs
from .witness import Boundary, Draft, reconstruct
from .witness_destinations import Agreement


@dataclass(frozen=True)
class PolicyPair:
    """Canonical payload bytes with no authorisation or adoption semantics."""

    prior: bytes
    offered: bytes


def _payload(draft: Draft) -> bytes:
    return canonicalise_jcs(json.loads(draft.frame)["payload"]).encode()


def policy_pair(
    source: sqlite3.Connection,
    agreement: Agreement,
    *,
    prior_start: Boundary,
    trusted: Boundary,
    active_policy_sha256: str,
) -> PolicyPair:
    """Reconstruct the retained interval and compare its successor inside the receiver fence.

    Supply both boundaries and the active policy pin from independent storage.
    The host must keep those pins and all snapshots stable through review.
    """
    if agreement.active() is not True:
        raise PermissionError("expired receiver agreement")
    prior = reconstruct(source, prior_start, trusted.seq, active_policy_sha256)
    if prior.boundary != trusted or agreement.draft.previous != trusted:
        raise ValueError("policy predecessor mismatch")
    offered = reconstruct(source, trusted, agreement.draft.boundary.seq, agreement.policy_sha256)
    if offered != agreement.draft:
        raise ValueError("policy offer mismatch")
    pair = PolicyPair(_payload(prior), _payload(offered))
    if agreement.active() is not True:
        raise PermissionError("expired receiver agreement")
    return pair

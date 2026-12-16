# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — blind review commitments
"""Commit to the independent replay before disclosing its result digest."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from datetime import UTC

from . import leases
from .jcs import jcs_sha256
from .journal import Outcome, Request
from .seats import SeatBinding, SeatGate

type AttestationCheck = Callable[[SeatBinding, str, int, str], bool]


def commitment(
    namespace: str,
    item: str,
    seat: str,
    epoch: int,
    definition: str,
    candidate: str,
    result: str,
    nonce: str,
) -> str:
    """Bind the independent result to one grant. Use a fresh random 32-byte nonce."""
    return jcs_sha256(
        ["work.blind_commit.v1", namespace, item, seat, epoch, definition, candidate, result, nonce]
    )


def transition(
    db: sqlite3.Connection, req: Request, gate: SeatGate, check: AttestationCheck | None
) -> Outcome:
    """Require trusted reviewer attestation of the commitment on both writes.

    The host validates the reviewer DSSE, key scope and freshness locally.
    Never expose the nonce, transcript or attestation in public events.
    """
    reveal = req.method == "work.blind_reveal"
    fields = {"result_sha256", "nonce"} if reveal else {"blind_commit_sha256"}
    epoch = req.params.get("epoch")
    if (
        type(epoch) is not int
        or req.params.keys() != fields | {"epoch"}
        or any(
            not isinstance(req.params[k], str)
            or not re.fullmatch("[a-f0-9]{64}", str(req.params[k]))
            for k in fields
        )
    ):
        raise ValueError("invalid blind review fields")
    leases.require_holder(db, req.subject, "review", req.caller, epoch, gate.clock())
    row = db.execute(
        "SELECT r.definition_sha256,r.candidate_bundle_sha256,r.blind_commit_sha256,"
        "r.blind_committed_at_utc FROM uwg_review_grants r JOIN uwg_items i USING(item_id) "
        "JOIN uwg_leases l USING(item_id) WHERE i.namespace=? AND i.item_id=? "
        "AND i.state='review_claimed' AND r.grant_epoch=? AND r.blind=1 "
        "AND r.definition_sha256=i.definition_sha256 AND l.vendor=? AND l.capability='review'",
        (req.namespace, req.subject, epoch, gate.binding.vendor),
    ).fetchone()
    if row is None:
        raise PermissionError("inactive blind review")
    if reveal:
        digest = commitment(
            req.namespace,
            req.subject,
            req.caller,
            epoch,
            row[0],
            row[1],
            str(req.params["result_sha256"]),
            str(req.params["nonce"]),
        )
        if digest != row[2]:
            raise PermissionError("blind commitment mismatch")
    else:
        if row[2] is not None:
            raise PermissionError("already committed")
        digest = str(req.params["blind_commit_sha256"])
    if check is None or check(gate.binding, req.subject, epoch, digest) is not True:
        raise PermissionError("unverified reviewer attestation")
    gate.admit(db, req)
    now = gate.clock()
    leases.require_holder(db, req.subject, "review", req.caller, epoch, now)
    stamp = now.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    data: dict[str, object] = {"blind_commit_sha256": digest}
    if reveal:
        if stamp <= row[3]:
            raise PermissionError("reveal must follow commitment")
        db.execute(
            "UPDATE uwg_review_grants SET revealed_at_utc=?,result_sha256=?,opening_nonce=? "
            "WHERE item_id=? AND grant_epoch=?",
            (stamp, req.params["result_sha256"], req.params["nonce"], req.subject, epoch),
        )
        db.execute("UPDATE uwg_items SET state='revealed' WHERE item_id=?", (req.subject,))
        data.update(
            state="revealed", revealed_at_utc=stamp, result_sha256=req.params["result_sha256"]
        )
    else:
        db.execute(
            "UPDATE uwg_review_grants SET blind_committed_at_utc=?,blind_commit_sha256=? "
            "WHERE item_id=? AND grant_epoch=?",
            (stamp, digest, req.subject, epoch),
        )
        data.update(state="review_claimed", blind_committed_at_utc=stamp)
    return Outcome(epoch, data, {"item": req.subject, "epoch": epoch, **data})

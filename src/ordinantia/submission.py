# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed candidate handoff
"""Pin a candidate and its transcript under the writer lock before review."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import leases
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Outcome, Request
from .seats import SeatBinding, SeatGate

type EvidenceCheck = Callable[[SeatBinding, str, int, str, str], bool]
_DIGESTS = ("definition_sha256", "candidate_bundle_sha256", "transcript_sha256")


def statement(req: Request, registration: str) -> dict[str, object]:
    """Sign the current registration, retry key, grant, definition and both digests."""
    return {
        "type": "work.submit.v1",
        "registration_sha256": registration,
        "seat": req.caller,
        "namespace": req.namespace,
        "item": req.subject,
        "key": req.key,
        "epoch": req.params["epoch"],
        **{key: req.params[key] for key in _DIGESTS},
    }


def submit(
    db: sqlite3.Connection, req: Request, gate: SeatGate, check: EvidenceCheck | None
) -> Outcome:
    """Require the host to confirm a retained bundle and matching registered transcript.

    The evidence resolver reads local verified metadata only. Never perform
    transfers or execute candidate content inside this transaction.
    """
    epoch = req.params.get("epoch")
    signature = req.params.get("signature")
    if (
        req.params.keys() != {"epoch", "signature", *_DIGESTS}
        or type(epoch) is not int
        or not isinstance(signature, str)
        or not re.fullmatch("[0-9a-f]{128}", signature)
        or any(
            not isinstance(req.params[k], str)
            or not re.fullmatch("[0-9a-f]{64}", str(req.params[k]))
            for k in _DIGESTS
        )
    ):
        raise ValueError("invalid submission fields")
    leases.require_holder(db, req.subject, "exec", req.caller, epoch, gate.clock())
    definition, candidate, transcript = (str(req.params[k]) for k in _DIGESTS)
    row = db.execute(
        "SELECT s.registration_sha256 FROM uwg_build_history h "
        "JOIN uwg_items i USING(item_id) JOIN uwg_registered_seats s ON s.seat_id=h.seat_id "
        "WHERE h.item_id=? AND h.grant_epoch=? AND h.seat_id=? AND h.vendor=? "
        "AND h.definition_sha256=? AND i.definition_sha256=h.definition_sha256 "
        "AND i.namespace=? AND i.state IN ('claimed','in_progress')",
        (req.subject, epoch, req.caller, gate.binding.vendor, definition, req.namespace),
    ).fetchone()
    if row is None:
        raise PermissionError("unmatched build grant or definition")
    signed = canonicalise_jcs(statement(req, row[0]))
    try:
        Ed25519PublicKey.from_public_bytes(gate.binding.public_key).verify(
            bytes.fromhex(signature), signed.encode()
        )
    except InvalidSignature as exc:
        raise PermissionError("invalid submission signature") from exc
    if check is None or check(gate.binding, req.subject, epoch, candidate, transcript) is not True:
        raise PermissionError("unverified candidate or transcript")
    gate.admit(db, req)
    leases.release(db, req.subject, "exec", req.caller, epoch, gate.clock())
    db.execute(
        "INSERT INTO uwg_submissions(item_id,grant_epoch,candidate_bundle_sha256,"
        "statement_jcs,signature,registration_jcs,registration_signature) VALUES (?,?,?,?,?,?,?)",
        (req.subject, epoch, candidate, signed, signature, *_registration(db, req, gate)),
    )
    db.execute("UPDATE uwg_items SET state='submitted' WHERE item_id=?", (req.subject,))
    return Outcome(
        epoch + 1,
        {
            "state": "submitted",
            "definition_sha256": definition,
            "candidate_bundle_sha256": candidate,
            "statement_sha256": jcs_sha256(statement(req, row[0])),
        },
        {"item": req.subject, "epoch": epoch + 1, "candidate_bundle_sha256": candidate},
    )


def _registration(db: sqlite3.Connection, req: Request, gate: SeatGate) -> tuple[str, str]:
    """Preserve the signed registration even after the next connection replaces it."""
    issued, expires, scope, signature = db.execute(
        "SELECT registered_at_utc,expires_at_utc,request_sha256,signature "
        "FROM uwg_registered_seats WHERE seat_id=?",
        (req.caller,),
    ).fetchone()
    return canonicalise_jcs(gate.binding.statement(issued, expires, scope)), str(signature)

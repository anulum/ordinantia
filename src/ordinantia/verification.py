# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed independent review decisions
"""Verify retained review evidence before accepting a reviewer disposition."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC

from . import leases, receipts
from .crypto import verify_hybrid_dsse
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Outcome, Request
from .seats import SeatBinding, SeatGate

DOMAIN = "application/vnd.anulum.ordinantia.review.v1+json"


@dataclass(frozen=True)
class ReviewEvidence:
    """Trusted resolver output. Never deserialise this authority from a frame.

    Resolve the delegated reviewer key for the current seat, including
    revocations, transcript provenance and disposition policy for this item.
    Read the exact retained record and envelope from local immutable storage.
    """

    record: dict[str, object]
    envelope: dict[str, object]
    reviewer_key: dict[str, object]
    required_disposition: str
    # Supply the approved work item for qualified decisions only, never a client field.
    definition: dict[str, object] | None = None


type Resolver = Callable[[SeatBinding, str, int, str], ReviewEvidence | None]


def statement(req: Request, registration: str) -> bytes:
    """Bind the review record digest to the registration and exact RPC."""
    return canonicalise_jcs(
        {
            "type": "work.verify.v1",
            "registration_sha256": registration,
            "namespace": req.namespace,
            "item": req.subject,
            "seat": req.caller,
            "key": req.key,
            "epoch": req.params["epoch"],
            "review_record_sha256": req.params["review_record_sha256"],
        }
    ).encode()


def _valid_transcript(ref: object, model: str) -> bool:
    return (
        isinstance(ref, dict)
        and ref.keys() == {"provider", "model_id", "session_id", "transcript_sha256"}
        and ref["model_id"] == model
        and len(model) >= 2
        and isinstance(ref["provider"], str)
        and len(ref["provider"].strip()) >= 2
        and isinstance(ref["session_id"], str)
        and len(ref["session_id"].strip()) >= 4
        and isinstance(ref["transcript_sha256"], str)
        and re.fullmatch("[0-9a-f]{64}", ref["transcript_sha256"]) is not None
    )


def _check_record(proof: ReviewEvidence, definition: str, candidate: str, model: str) -> str:
    record = proof.record
    refs = record.get("transcripts")
    if (
        record.keys()
        != {
            "definition_sha256",
            "candidate_bundle_sha256",
            "disposition",
            "qualification",
            "transcripts",
        }
        or record["definition_sha256"] != definition
        or record["candidate_bundle_sha256"] != candidate
        or not isinstance(refs, list)
        or not refs
        or not all(_valid_transcript(ref, model) for ref in refs)
    ):
        raise PermissionError("review evidence mismatch")
    disposition = record["disposition"]
    qualification = record["qualification"]
    if (
        not isinstance(disposition, str)
        or disposition not in {"verified_exact", "verified_qualified", "verified_interface"}
        or disposition != proof.required_disposition
        or (
            disposition == "verified_qualified"
            and not (isinstance(qualification, str) and qualification.strip())
        )
        or (disposition != "verified_qualified" and qualification is not None)
    ):
        raise PermissionError("review disposition not authorised")
    return disposition


def verify(
    db: sqlite3.Connection, req: Request, gate: SeatGate, resolver: Resolver | None
) -> Outcome:
    """Accept one current, independently signed result for the pinned candidate."""
    epoch = req.params.get("epoch")
    digest = req.params.get("review_record_sha256")
    if (
        req.params.keys() != {"epoch", "review_record_sha256"}
        or type(epoch) is not int
        or not isinstance(digest, str)
        or not re.fullmatch("[0-9a-f]{64}", digest)
    ):
        raise ValueError("invalid verification fields")
    leases.require_holder(db, req.subject, "review", req.caller, epoch, gate.clock())
    row = db.execute(
        "SELECT r.definition_sha256,r.candidate_bundle_sha256,r.revealed_at_utc,"
        "s.registration_sha256 "
        "FROM uwg_review_grants r JOIN uwg_items i USING(item_id) JOIN uwg_leases l USING(item_id) "
        "JOIN uwg_registered_seats s ON s.seat_id=l.seat_id "
        "WHERE i.item_id=? AND i.namespace=? AND r.grant_epoch=? AND l.vendor=? "
        "AND l.capability='review' AND i.definition_sha256=r.definition_sha256 "
        "AND ((r.blind=0 AND i.state='review_claimed') OR "
        "(r.blind=1 AND i.state='revealed' AND r.result_sha256=?))",
        (req.subject, req.namespace, epoch, gate.binding.vendor, digest),
    ).fetchone()
    if row is None:
        raise PermissionError("review grant or opening mismatch")
    proof = resolver(gate.binding, req.subject, epoch, digest) if resolver else None
    if proof is None or jcs_sha256(proof.record) != digest:
        raise PermissionError("missing or altered review record")
    disposition = _check_record(proof, row[0], row[1], gate.binding.model_id)
    verified = verify_hybrid_dsse(proof.envelope, proof.reviewer_key, expected_role="reviewer")
    if verified.payload_type != DOMAIN or verified.payload != statement(req, row[3]):
        raise PermissionError("review signature scope mismatch")
    if disposition == "verified_qualified":
        receipts.check_qualified_review(proof.definition, req.subject, row[0])
    gate.admit(db, req)
    now = gate.clock()
    stamp = now.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if row[2] is not None and stamp <= row[2]:
        raise PermissionError("verification must follow reveal")
    leases.release(db, req.subject, "review", req.caller, epoch, now)
    db.execute(
        "INSERT INTO uwg_verifications(item_id,grant_epoch,review_record_sha256,"
        "record_jcs,envelope_jcs,verified_at_utc,disposition) VALUES (?,?,?,?,?,?,?)",
        (
            req.subject,
            epoch,
            digest,
            canonicalise_jcs(proof.record),
            canonicalise_jcs(proof.envelope),
            stamp,
            disposition,
        ),
    )
    db.execute("UPDATE uwg_items SET state='verified' WHERE item_id=?", (req.subject,))
    data: dict[str, object] = {
        "state": "verified",
        "disposition": disposition,
        "verified_definition_sha256": row[0],
        "candidate_bundle_sha256": row[1],
        "review_record_sha256": digest,
        "verified_at_utc": stamp,
    }
    return Outcome(epoch + 1, data, {"item": req.subject, "epoch": epoch + 1, **data})

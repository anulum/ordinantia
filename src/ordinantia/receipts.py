# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — local landing receipt synthesis
"""Record already landed code. Never perform Git writes or publish anything."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
from typing import cast

from . import blind, journal, landing, leases
from .crypto import parse_dsse_keyid, verify_hybrid_dsse
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Document, Outcome, Request
from .schema_validation import validate_instance
from .seats import SeatBinding, SeatGate

DOMAIN = "application/vnd.in-toto+json"
PREDICATE = "https://anulum.li/schemas/ordinantia/completion_receipt/v1"
_ENDS = {
    "work.submit": "submitted",
    "work.lease_expire": "lease_expired",
    "work.preempt": "preempted",
    "work.yield": "quota_yield",
    "work.host_reaped": "host_reaped",
}


@dataclass(frozen=True)
class Execution:
    """Verified host measurements and registered transcript references for a grant."""

    host: str
    transcripts: tuple[Document, ...]
    resources: Document


@dataclass(frozen=True)
class LocalEvidence:
    """Host-only proof for local code with no release, deployment or publication.

    Resolve the signed definition, all mandatory gates, verified transcript
    commitments, frozen targets and the current delegated service key locally.
    Sign only via a dedicated service handle. No client-provided receipt fields.
    """

    action: str
    sources: dict[str, landing.Inspection]
    check_signature: landing.SignatureCheck
    executions: dict[int, Execution]
    lander_transcripts: tuple[Document, ...]
    gates: tuple[str, ...]
    remaining_bytes: int
    service_key: Document
    sign: Callable[[bytes], Document]
    definition: Document


type Resolver = Callable[[SeatBinding, landing.Permit, int], LocalEvidence | None]


def _segments(
    events: dict[tuple[str, int], Document], facts: dict[int, Execution]
) -> list[Document]:
    grants = sorted(epoch for kind, epoch in events if kind == "work.claim_exec")
    if not grants or set(grants) != facts.keys():
        raise PermissionError("missing execution measurements")
    segments: list[Document] = []
    for epoch in grants:
        start = events["work.claim_exec", epoch]
        ends = [
            (reason, events[kind, epoch + 1])
            for kind, reason in _ENDS.items()
            if (kind, epoch + 1) in events
        ]
        # Tuple unpacking requires exactly one terminal event per grant.
        [(reason, end)] = ends
        identity = cast(Document, start["data"])
        measured = facts[epoch]
        segments.append(
            dict(
                seat=identity["seat"],
                vendor=cast(Document, identity["result"])["vendor"],
                host=measured.host,
                transcripts=list(measured.transcripts),
                measured_resources=measured.resources,
                started_at_utc=start["time"],
                ended_at_utc=end["time"],
                ended_by=reason,
            )
        )
    return segments


@dataclass(frozen=True)
class _ReviewRecord:
    epoch: int
    digest: str | None
    committed: str | None
    revealed: str | None
    report: str
    verified: str
    disposition: str
    blind: int
    opened: str | None
    nonce: str | None


def _review_timeline(
    events: dict[tuple[str, int], Document],
    permit: landing.Permit,
    seat: str,
    record: _ReviewRecord,
) -> None:
    """Reconcile private review evidence with audited public events before signing."""
    seal = events.get(("work.blind_commit", record.epoch))
    opening = events.get(("work.blind_reveal", record.epoch))
    if not record.blind:
        evidence = (
            seal,
            opening,
            record.digest,
            record.committed,
            record.revealed,
            record.opened,
            record.nonce,
        )
        if any(value is not None for value in evidence):
            raise PermissionError("unexpected blind review evidence")
        return
    if not (
        seal
        and opening
        and record.nonce
        and record.committed
        and record.revealed
        and record.committed < record.revealed < record.verified
    ):
        raise PermissionError("incomplete blind review timeline")
    expected = blind.commitment(
        permit.item.partition("-")[0],
        permit.item,
        seat,
        record.epoch,
        permit.definition_sha256,
        permit.candidate_bundle_sha256,
        permit.review_record_sha256,
        record.nonce,
    )
    if (record.digest, record.opened) != (expected, permit.review_record_sha256):
        raise PermissionError("blind review opening mismatch")
    for event, details in (
        (seal, dict(state="review_claimed", blind_committed_at_utc=record.committed)),
        (
            opening,
            dict(state="revealed", revealed_at_utc=record.revealed, result_sha256=record.opened),
        ),
    ):
        data = cast(Document, event["data"])
        if (data["seat"], data["result"]) != (seat, {"blind_commit_sha256": expected, **details}):
            raise PermissionError("blind review event mismatch")


def _review(
    db: sqlite3.Connection,
    permit: landing.Permit,
    epoch: int,
    events: dict[tuple[str, int], Document],
) -> Document:
    row = db.execute(
        "SELECT r.grant_epoch,r.blind_commit_sha256,r.blind_committed_at_utc,r.revealed_at_utc,"
        "v.record_jcs,v.verified_at_utc,v.disposition,r.blind,r.result_sha256,r.opening_nonce "
        "FROM uwg_landing_grants g "
        "JOIN uwg_review_grants r ON r.item_id=g.item_id AND r.grant_epoch=g.review_epoch "
        "JOIN uwg_verifications v ON v.item_id=r.item_id AND v.grant_epoch=r.grant_epoch "
        "JOIN uwg_items i ON i.item_id=g.item_id WHERE g.item_id=? AND g.grant_epoch=? "
        "AND i.state='verified' AND i.definition_sha256=? "
        "AND r.definition_sha256=i.definition_sha256 "
        "AND r.candidate_bundle_sha256=? AND v.review_record_sha256=? AND g.targets_jcs=?",
        (
            permit.item,
            epoch,
            permit.definition_sha256,
            permit.candidate_bundle_sha256,
            permit.review_record_sha256,
            canonicalise_jcs(landing._manifest(permit)),
        ),
    ).fetchone()
    if row is None:
        raise PermissionError("stale landing approval")
    record = _ReviewRecord(*row)
    report = json.loads(record.report)
    decision = cast(Document, events["work.verify", record.epoch + 1]["data"])
    reviewer = cast(Document, events["work.claim_review", record.epoch]["data"])
    grant = cast(Document, reviewer["result"])
    if (
        record.disposition not in ("verified_exact", "verified_qualified")
        or record.disposition != permit.required_disposition
        or jcs_sha256(report) != permit.review_record_sha256
        or report["disposition"] != record.disposition
        or report["candidate_bundle_sha256"] != permit.candidate_bundle_sha256
        or report["definition_sha256"] != permit.definition_sha256
    ):
        raise PermissionError("invalid final review")
    expected = dict(
        state="verified",
        disposition=record.disposition,
        verified_definition_sha256=permit.definition_sha256,
        candidate_bundle_sha256=permit.candidate_bundle_sha256,
        review_record_sha256=permit.review_record_sha256,
        verified_at_utc=record.verified,
    )
    if (
        decision["seat"] != reviewer["seat"]
        or decision["result"] != expected
        or grant["blind"] is not bool(record.blind)
        or grant["definition_sha256"] != permit.definition_sha256
        or grant["candidate_bundle_sha256"] != permit.candidate_bundle_sha256
    ):
        raise PermissionError("review evidence mismatch")
    _review_timeline(events, permit, str(reviewer["seat"]), record)
    return dict(
        seat=decision["seat"],
        vendor=grant["vendor"],
        diversity_status="cross_vendor",
        blind_commit_sha256=record.digest,
        blind_committed_at_utc=record.committed,
        revealed_at_utc=record.revealed,
        verified_at_utc=record.verified,
        disposition=record.disposition,
        qualification=report["qualification"],
        transcripts=report["transcripts"],
        review_record_sha256=permit.review_record_sha256,
    )


def verify_receipt(receipt: Document, service_key: Document) -> None:
    """Authenticate the persisted statement against an independently trusted service key."""
    if validate_instance("completion_receipt.v1", receipt):
        raise ValueError("invalid synthesized receipt")
    envelope = cast(Document, receipt["dsse_envelope"])
    signatures = cast(list[dict[str, str]], envelope["signatures"])
    if any(parse_dsse_keyid(s["keyid"]).alg != s["algorithm"] for s in signatures):
        raise PermissionError("receipt algorithm mismatch")
    raw = {**envelope, "signatures": [{"keyid": s["keyid"], "sig": s["sig"]} for s in signatures]}
    verified = verify_hybrid_dsse(raw, service_key, expected_role="uwg_service")
    if (
        verified.payload_type != DOMAIN
        or verified.payload != canonicalise_jcs(receipt["statement"]).encode()
    ):
        raise PermissionError("receipt signature scope mismatch")


def _gate_index(rows: object) -> dict[str, Document]:
    """Require a unique, nonempty identity for every declared or recorded check."""
    if not isinstance(rows, list) or not rows:
        raise PermissionError("missing acceptance evidence")
    index: dict[str, Document] = {}
    for row in rows:
        name = row.get("gate_id") if isinstance(row, dict) else None
        if not isinstance(name, str) or not name.strip() or name in index:
            raise PermissionError("invalid acceptance gate")
        index[name] = row
    return index


def check_acceptance(definition: Document, predicate: Document) -> None:
    """Bind the host's local pass records to the current approved work item."""
    required = _gate_index(definition.get("acceptance"))
    recorded = _gate_index(predicate.get("gates"))
    if not required.keys() <= recorded.keys() or any(
        row.get("status") != "pass" for row in recorded.values()
    ):
        raise PermissionError("unsatisfied acceptance gate")
    reviews = predicate.get("reviews")
    if not isinstance(reviews, list) or len(reviews) != 1 or not isinstance(reviews[0], dict):
        raise PermissionError("missing final acceptance review")
    _review_threshold(required, reviews[0].get("disposition"))


def _review_threshold(required: dict[str, Document], final: object) -> None:
    allowed = (
        ("verified_qualified", "verified_exact")
        if final == "verified_exact"
        else ("verified_qualified",)
    )
    if final not in ("verified_exact", "verified_qualified") or any(
        row.get("required_verification", "verified_qualified") not in allowed
        for row in required.values()
    ):
        raise PermissionError("insufficient acceptance review")


def check_qualified_review(source: Document | None, item: str, digest: str) -> None:
    """Do not consume a final review grant if any signed gate requires exact proof."""
    if not isinstance(source, dict):
        raise PermissionError("missing acceptance definition")
    definition = _approved_definition(source, item, digest)
    _review_threshold(_gate_index(definition.get("acceptance")), "verified_qualified")


def _approved_definition(source: Document, item: str, digest: str) -> Document:
    definition = {k: v for k, v in source.items() if k != "definition_sha256"}
    pin = jcs_sha256(definition)
    if definition.get("id") != item or pin != digest or source.get("definition_sha256", pin) != pin:
        raise PermissionError("stale acceptance definition")
    return definition


def _seal(statement: Document, proof: LocalEvidence) -> Document:
    envelope = proof.sign(canonicalise_jcs(statement).encode())
    signatures = cast(list[dict[str, str]], envelope["signatures"])
    annotated = [{**s, "algorithm": parse_dsse_keyid(s["keyid"]).alg} for s in signatures]
    receipt: Document = {
        "schema_version": "completion_receipt.v1",
        "statement": statement,
        "dsse_envelope": {**envelope, "signatures": annotated},
    }
    verify_receipt(receipt, proof.service_key)
    return receipt


def land(
    db: sqlite3.Connection,
    req: Request,
    gate: SeatGate,
    policy: landing.Policy | None,
    resolve: Resolver | None,
) -> Outcome:
    """Verify all local targets and store one receipt with the fenced transition."""
    epoch = req.params.get("epoch")
    if req.params.keys() != {"epoch"} or type(epoch) is not int:
        raise ValueError("only a landing epoch is accepted")
    leases.require_holder(db, req.subject, "exec", req.caller, epoch, gate.clock())
    permit = policy(db, gate.binding, req.subject) if policy else None
    if (
        permit is None
        or permit.item != req.subject
        or permit.seat != req.caller
        or not db.execute(
            "SELECT 1 FROM uwg_leases WHERE item_id=? AND capability='land' AND vendor=?",
            (req.subject, gate.binding.vendor),
        ).fetchone()
    ):
        raise PermissionError("designated landing grant required")
    proof = resolve(gate.binding, permit, epoch) if resolve else None
    if (
        proof is None
        or proof.action != "local_code"
        or type(proof.remaining_bytes) is not int
        or proof.remaining_bytes != 0
        or not proof.gates
        or not all(isinstance(g, str) and g.strip() for g in proof.gates)
    ):
        raise PermissionError("local evidence unavailable")
    tips = journal.audit(db)
    events: dict[tuple[str, int], Document] = {}
    for (raw,) in db.execute(
        "SELECT payload_jcs FROM uwg_events WHERE namespace=? AND subject=? ORDER BY uwgseq",
        (req.namespace, req.subject),
    ):
        event = json.loads(raw)
        events[event["type"].removeprefix("li.anulum.uwg."), event["epoch"]] = event
    seq = db.execute(
        "SELECT MAX(uwgseq) FROM uwg_events WHERE namespace=?", (req.namespace,)
    ).fetchone()[0]
    review = _review(db, permit, epoch, events)
    gates = [{"gate_id": g, "status": "pass"} for g in proof.gates]
    check_acceptance(
        _approved_definition(proof.definition, permit.item, permit.definition_sha256),
        {"gates": gates, "reviews": [review]},
    )
    work = landing.inspect_work(permit, proof.sources, proof.check_signature)
    stamp = gate.clock().astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    statement: Document = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": PREDICATE,
        "subject": [{"name": req.subject, "digest": {"sha256": permit.candidate_bundle_sha256}}],
        "predicate": {
            "item_id": req.subject,
            "work": work,
            "artifacts": [],
            "publications": [],
            "segments": _segments(events, proof.executions),
            "reviews": [review],
            "delivery": None,
            "event_chain_head": tips[req.namespace],
            "gates": gates,
            "landing": {
                "lander_seat": req.caller,
                "landed_at_utc": stamp,
                "remote_sync_status": "local_only",
                "scratch_reaped_bytes_remaining": 0,
                "transcripts": list(proof.lander_transcripts),
            },
        },
    }
    receipt = _seal(statement, proof)
    gate.admit(db, req)
    now = gate.clock()
    if now >= permit.expires or policy is None or policy(db, gate.binding, req.subject) != permit:
        raise PermissionError("landing authority changed")
    leases.release(db, req.subject, "exec", req.caller, epoch, now)
    digest = jcs_sha256(receipt)
    db.execute(
        "INSERT INTO uwg_receipts VALUES (?,?,?,?,?)",
        (req.subject, epoch, seq, digest, canonicalise_jcs(receipt)),
    )
    db.execute("UPDATE uwg_items SET state='landed' WHERE item_id=?", (req.subject,))
    return Outcome(
        epoch + 1,
        {"state": "landed", "receipt_sha256": digest, "prior_seq": seq},
        {"item": req.subject, "epoch": epoch + 1, "receipt_sha256": digest},
    )

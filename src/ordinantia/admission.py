# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host-side checks for reviewed work delivery
"""Join an operator-bound recipient to a signed review without trusting source claims."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Final, cast

from ordinantia.context import Record, receive
from ordinantia.crypto import (
    CUSTODY_SCOPE_NOTICE,
    AnchoredTime,
    compute_key_stem,
    decode_strict_base64,
    parse_utc_timestamp,
    verify_delegation_chain,
    verify_hybrid_dsse,
)
from ordinantia.jcs import canonicalise_jcs, jcs_sha256

REVIEW_TYPE: Final = "application/vnd.ordinantia.reviewed-brief-binding.v1+json"
type Document = Mapping[str, object]


@dataclass(frozen=True)
class HostDecision:
    """A trusted host snapshot, never deserialised from the document or CLI."""

    bound_name: str
    pinned_key_id: str
    identity_posture: str
    recipient_stem: str
    reviewer_stem: str
    root_digest: str
    revocations_digest: str
    review_sha256: str
    anchor: AnchoredTime
    expires_utc: str


@dataclass(frozen=True)
class ReviewEvidence:
    """Public signed evidence presented to the host-side verifier."""

    root: Document
    recipient_chain: Sequence[Document]
    reviewer_chain: Sequence[Document]
    revocations: Document
    approval: Document


def binding_payload(decision: HostDecision) -> bytes:
    """Canonical reviewer statement covering one exact record and delivery identity."""
    return canonicalise_jcs(
        {
            "audience": decision.bound_name,
            "pinned_key_id": decision.pinned_key_id,
            "recipient_stem": decision.recipient_stem,
            "review_sha256": decision.review_sha256,
            "reviewer_stem": decision.reviewer_stem,
        }
    ).encode("utf-8")


def _active(decision: HostDecision | None) -> HostDecision:
    if decision is None or decision.identity_posture != "operator":
        raise ValueError("current operator binding required")
    if not decision.pinned_key_id.strip() or "*" in decision.bound_name:
        raise ValueError("exact recipient required")
    now = datetime.now(UTC)
    if not decision.anchor.datetime_utc <= now < parse_utc_timestamp(decision.expires_utc):
        raise ValueError("inactive host decision")
    return decision


def verify_window(
    root: Document,
    revocations: Document,
    certificates: Sequence[Document],
    anchor: AnchoredTime,
    expires_utc: str,
) -> None:
    """Require global withdrawals and certificate lifetimes covering the host decision."""
    root_key = cast(Document, root["root_key_bundle"])
    signed_list = verify_hybrid_dsse(revocations, root_key, expected_role="root")
    listing = json.loads(signed_list.payload)
    if (
        listing["delegation_scope"] != "*"
        or parse_utc_timestamp(listing["issued_at_utc"]) > anchor.datetime_utc
    ):
        raise ValueError("current global list required")

    deadline = parse_utc_timestamp(expires_utc)
    stems = {root["root_stem"]}
    limits = [parse_utc_timestamp(str(root["not_after_utc"]))]
    for envelope in certificates:
        cert = json.loads(decode_strict_base64(str(envelope["payload"]), field_name="payload"))
        limits.append(parse_utc_timestamp(cert["not_after_utc"]))
        stems.add(cert["subject_stem"])
    if min(limits) < deadline:
        raise ValueError("host decision outlives delegation")
    for entry in cast(list[dict[str, str]], listing["entries"]):
        if (
            entry["revoked_stem"] in stems
            and parse_utc_timestamp(entry["effective_at_utc"]) < deadline
        ):
            raise ValueError("withdrawal within host decision")


def _verify(decision: HostDecision, proof: ReviewEvidence) -> None:
    if jcs_sha256(proof.root) != decision.root_digest:
        raise ValueError("unexpected trust anchor")
    if jcs_sha256(proof.revocations) != decision.revocations_digest:
        raise ValueError("revocation state changed")

    def leaf(chain: Sequence[Document], role: str, stem: str) -> Record:
        bundle = verify_delegation_chain(
            proof.root,
            chain,
            leaf_role=role,
            target_scope=decision.bound_name,
            anchored_time=decision.anchor,
            revocation_lists=[(proof.revocations, ())],
        )
        if compute_key_stem(bundle) != stem:
            raise ValueError("unexpected delegated identity")
        return bundle

    leaf(proof.recipient_chain, "committer_seat", decision.recipient_stem)
    reviewer = leaf(proof.reviewer_chain, "reviewer", decision.reviewer_stem)
    verify_window(
        proof.root,
        proof.revocations,
        (*proof.recipient_chain, *proof.reviewer_chain),
        decision.anchor,
        decision.expires_utc,
    )
    approval = verify_hybrid_dsse(proof.approval, reviewer, expected_role="reviewer")
    if approval.payload_type != REVIEW_TYPE or approval.payload != binding_payload(decision):
        raise ValueError("review binding mismatch")


def admit(
    source: Path | BinaryIO,
    *,
    review: Path,
    evidence: ReviewEvidence,
    current: Callable[[], HostDecision | None],
) -> Record:
    """Verify the host decision twice and never fall back to an unsigned review."""
    decision = _active(current())
    _verify(decision, evidence)
    result = receive(
        source, review=review, pin=decision.review_sha256, audience=decision.bound_name
    )
    if parse_utc_timestamp(decision.expires_utc) > parse_utc_timestamp(str(result["expires_utc"])):
        raise ValueError("host decision outlives review")
    result["custody_notice"] = CUSTODY_SCOPE_NOTICE
    result["host_expires_utc"] = decision.expires_utc
    result["anchor_digest"] = decision.anchor.anchor_digest
    if len(canonicalise_jcs(result).encode("utf-8")) + 1 > 8192:
        raise ValueError("admitted brief exceeds budget")
    if _active(current()) != decision:
        raise ValueError("host decision changed")
    return result

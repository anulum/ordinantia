# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host-pinned operator credential verification
"""Authenticate an offline operator enrollment without loading a signing key."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from .admission import verify_window
from .core_transport import CoreEndpoint, CoreSocket
from .crypto import (
    AnchoredTime,
    decode_key_bundle_pubkeys,
    verify_delegation_chain,
    verify_hybrid_dsse,
)
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Document
from .operator_provider import CoreEnrollment, OperatorProvider

DOMAIN = "application/vnd.anulum.ordinantia.operator-enrollment.v1+json"


@dataclass(frozen=True)
class OperatorDecision:
    """Current decision held outside the operator process and its restart volume."""

    generation: int
    issuer_stem: str
    anchor: AnchoredTime
    statement_sha256: str


@dataclass(frozen=True)
class OperatorEvidence:
    """Public evidence accompanying a delegated work service's signature."""

    root: Document
    revocations: Document
    chain: Sequence[Document]
    envelope: Document


def operator_statement(
    enrollment: CoreEnrollment,
    *,
    generation: int,
    issuer_stem: str,
    anchor: AnchoredTime,
    root: Document,
    revocations: Document,
) -> bytes:
    """Return the canonical bytes for independent approval and external signing."""
    if type(generation) is not int or not 0 < generation < 2**53:
        raise ValueError("invalid operator generation")
    if enrollment.expires_at.utcoffset() is None or "*" in enrollment.sender:
        raise ValueError("expected an exact operator and aware expiry")
    identity, service = enrollment._pair()
    return canonicalise_jcs(
        {
            "schema": "uwg.operator-enrollment.v1",
            "generation": generation,
            "issuer_stem": issuer_stem,
            "anchor": {
                "timestamp": anchor.timestamp_utc,
                "source": anchor.source,
                "digest": anchor.anchor_digest,
            },
            "root_sha256": jcs_sha256(root),
            "revocations_sha256": jcs_sha256(revocations),
            "hub": enrollment.hub,
            "namespace": enrollment.namespace,
            "prefix": "work",
            "sender": enrollment.sender,
            "key_id": enrollment.key_id,
            "public_key_hex": identity.public_key.hex(),
            "identity_expires_at": identity.expires_at,
            "service_expires_at": service.expires_at,
            "certificate_sha256": enrollment.certificate_sha256,
            "expires_at": enrollment.expires_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        }
    ).encode()


def _verify(
    enrollment: CoreEnrollment, decision: OperatorDecision, proof: OperatorEvidence
) -> None:
    statement = operator_statement(
        enrollment,
        generation=decision.generation,
        issuer_stem=decision.issuer_stem,
        anchor=decision.anchor,
        root=proof.root,
        revocations=proof.revocations,
    )
    if hashlib.sha256(statement).hexdigest() != decision.statement_sha256:
        raise PermissionError("operator decision mismatch")
    if not decision.anchor.datetime_utc <= datetime.now(UTC) < enrollment.expires_at:
        raise PermissionError("inactive operator decision")
    issuer = verify_delegation_chain(
        proof.root,
        proof.chain,
        leaf_role="uwg_service",
        target_scope=enrollment.sender,
        anchored_time=decision.anchor,
        revocation_lists=[(proof.revocations, ())],
    )
    verify_window(
        proof.root,
        proof.revocations,
        proof.chain,
        decision.anchor,
        enrollment.expires_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
    )
    signed = verify_hybrid_dsse(proof.envelope, issuer, expected_role="uwg_service")
    if (
        signed.stem != decision.issuer_stem
        or signed.payload_type != DOMAIN
        or signed.payload != statement
        or decode_key_bundle_pubkeys(issuer)["ed25519"] == enrollment._pair()[0].public_key
    ):
        raise PermissionError("invalid operator endorsement")


def install_signed(
    provider: OperatorProvider,
    enrollment: CoreEnrollment,
    proof: OperatorEvidence,
    *,
    current: Callable[[], OperatorDecision | None],
    dial: Callable[[], Awaitable[CoreSocket]],
    closed: type[Exception],
    registration: Callable[[], Document],
    sign: Callable[[Document, str, str, int], Document],
) -> CoreEndpoint:
    """Retire the old grant before verifying against an independent retained decision."""
    provider.withdraw()
    decision = current()
    if decision is None:
        raise PermissionError("missing operator decision")
    keys = enrollment._pair()
    pinned = replace(
        enrollment, identities={enrollment.key_id: keys[0]}, services={enrollment.key_id: keys[1]}
    )
    _verify(pinned, decision, proof)

    def guard() -> None:
        if current() is not decision:
            raise PermissionError("operator decision replaced")

        first, second = enrollment._pair()
        if first is not keys[0] or second is not keys[1]:
            raise PermissionError("operator keys changed during verification")

    return provider.install(
        enrollment, dial=dial, closed=closed, registration=registration, sign=sign, guard=guard
    )

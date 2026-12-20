# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed work operator trust boundary
"""Check signed issuance, restart replay and withdrawal with disposable credentials."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from ordinantia.core_transport import CoreEndpoint
from ordinantia.journal import Document
from ordinantia.operator_issuer import (
    DOMAIN,
    OperatorDecision,
    OperatorEvidence,
    install_signed,
    operator_statement,
)
from ordinantia.operator_provider import CoreEnrollment, CoreKey, OperatorProvider
from tests.test_admission import Pilot, Signer
from tests.test_operator_provider import Key, _dial, _grant, _unexpected


def test_signed_enrollment(tmp_path: Path) -> None:
    """Trust a retained decision, never the candidate's own generation or signing key."""
    pilot = Pilot(tmp_path)
    issuer = Signer("uwg_service")
    grant = _grant()
    root = dict(pilot.proof.root)
    initial_revocations = dict(pilot.proof.revocations)
    anchor = pilot.decision.anchor
    chain = [pilot.certificate(issuer, scope=grant.sender)]

    def approve(
        candidate: CoreEnrollment = grant,
        generation: int = 7,
        revocations: Document = initial_revocations,
    ) -> tuple[OperatorDecision, OperatorEvidence]:
        raw = operator_statement(
            candidate,
            generation=generation,
            issuer_stem=issuer.stem,
            anchor=anchor,
            root=root,
            revocations=revocations,
        )
        return (
            OperatorDecision(generation, issuer.stem, anchor, hashlib.sha256(raw).hexdigest()),
            OperatorEvidence(root, revocations, chain, issuer.sign(DOMAIN, raw)),
        )

    provider = OperatorProvider()
    pin, proof = approve()
    active: list[OperatorDecision | None] = [pin]

    def issue(
        candidate: CoreEnrollment = grant, evidence: OperatorEvidence = proof
    ) -> CoreEndpoint:
        return install_signed(
            provider,
            candidate,
            evidence,
            current=lambda: active[0],
            dial=_dial,
            closed=EOFError,
            registration=_unexpected,
            sign=_unexpected,
        )

    peer = issue()
    peer.lease.require_current()
    active[0] = replace(pin)
    with pytest.raises(PermissionError, match="replaced"):
        peer.lease.require_current()
    active[0] = pin
    with pytest.raises(PermissionError, match="withdrawn"):
        peer.lease.require_current()
    live = issue()
    active[0] = None
    with pytest.raises(PermissionError, match="missing"):
        issue()
    with pytest.raises(PermissionError, match="withdrawn"):
        live.lease.require_current()

    provider = OperatorProvider()
    active[0], new = approve(generation=8)
    with pytest.raises(PermissionError, match="endorsement"):
        issue()
    issue(evidence=new)
    active[0] = pin
    for changed in (
        replace(grant, hub="foreign"),
        replace(grant, namespace="XYZ"),
        replace(grant, certificate_sha256="f" * 64),
        replace(grant, expires_at=grant.expires_at + timedelta(seconds=1)),
        replace(grant, identities={"operator": Key(expires_at=1.0)}),
        replace(grant, services={"operator": Key(expires_at=1.0)}),
    ):
        with pytest.raises(PermissionError, match="mismatch"):
            issue(changed)
    with pytest.raises(ValueError, match="generation"):
        approve(generation=True)
    with pytest.raises(ValueError, match="aware"):
        approve(replace(grant, expires_at=grant.expires_at.replace(tzinfo=None)))

    expired = replace(grant, expires_at=pilot.now - timedelta(seconds=1))
    active[0], old = approve(expired)
    with pytest.raises(PermissionError, match="inactive"):
        issue(expired, old)

    active[0] = pin
    with pytest.raises(ValueError):
        issue(evidence=replace(proof, chain=[pilot.certificate(issuer, scope="TEST/other")]))
    with pytest.raises(PermissionError, match="endorsement"):
        issue(evidence=replace(proof, envelope=issuer.sign("other", b"invalid")))
    withdrawn = pilot.revocations(
        entries=(
            dict(
                revoked_stem=issuer.stem,
                revoked_scope=grant.sender,
                reason="withdrawn",
                effective_at_utc=pilot.at(30),
            ),
        )
    )
    active[0], revoked = approve(revocations=withdrawn)
    with pytest.raises(ValueError, match="withdrawal"):
        issue(evidence=revoked)

    shared = Key(public_key=issuer.ed.public_key().public_bytes_raw())
    reused = replace(grant, identities={"operator": shared}, services={"operator": shared})
    active[0], bad = approve(reused)
    with pytest.raises(PermissionError, match="endorsement"):
        issue(reused, bad)

    records: dict[str, CoreKey] = {"operator": Key()}
    moving = replace(grant, identities=records)
    calls = 0

    def change_key() -> OperatorDecision:
        nonlocal calls
        calls += 1
        if calls == 2:
            records["operator"] = Key()
        return pin

    with pytest.raises(PermissionError, match="keys changed"):
        install_signed(
            provider,
            moving,
            proof,
            current=change_key,
            dial=_dial,
            closed=EOFError,
            registration=_unexpected,
            sign=_unexpected,
        )

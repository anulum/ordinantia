# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host decision recovery
"""Exercise signed operator rotation through work-volume rollback and restart."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from ordinantia.core_transport import CoreEndpoint
from ordinantia.operator_issuer import (
    DOMAIN,
    OperatorDecision,
    OperatorEvidence,
    install_signed,
    operator_statement,
)
from ordinantia.operator_provider import OperatorProvider
from ordinantia.operator_recovery import OperatorAuthority, operator_checkpoint
from tests.test_admission import Pilot, Signer
from tests.test_operator_provider import _dial, _grant, _unexpected


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def test_host_recovery(tmp_path: Path) -> None:
    """A retained withdrawal survives restart and prevents old signed enrollment."""
    pilot = Pilot(tmp_path)
    issuer = Signer("uwg_service")
    root = dict(pilot.proof.root)
    revocations = dict(pilot.proof.revocations)
    anchor = pilot.decision.anchor
    grant = _grant()
    chain = [pilot.certificate(issuer, scope=grant.sender)]
    slot = "TEST/work"

    def approve(generation: int) -> tuple[OperatorDecision, OperatorEvidence]:
        raw = operator_statement(
            grant,
            generation=generation,
            issuer_stem=issuer.stem,
            anchor=anchor,
            root=root,
            revocations=revocations,
        )
        return OperatorDecision(generation, issuer.stem, anchor, _digest(raw)), OperatorEvidence(
            root, revocations, chain, issuer.sign(DOMAIN, raw)
        )

    def issue(evidence: OperatorEvidence) -> CoreEndpoint:
        return install_signed(
            provider,
            grant,
            evidence,
            current=authority.current,
            dial=_dial,
            closed=EOFError,
            registration=_unexpected,
            sign=_unexpected,
        )

    first, old = approve(7)
    third, fresh = approve(9)
    initial = operator_checkpoint(slot, 7, first)
    absent = operator_checkpoint(slot, 8, None)
    latest = operator_checkpoint(slot, 9, third)
    provider = OperatorProvider()
    authority = OperatorAuthority(provider, slot, initial, pin=_digest(initial))
    peer = issue(old)
    authority.advance(absent, pin=_digest(absent))
    with pytest.raises(PermissionError, match="withdrawn"):
        peer.lease.require_current()
    store = tmp_path / "authority"
    store.write_bytes(absent)
    pin = _digest(absent)
    provider = OperatorProvider()
    with pytest.raises(ValueError, match="pin"):
        OperatorAuthority(provider, slot, initial, pin=pin)
    authority = OperatorAuthority(provider, slot, store.read_bytes(), pin=pin)
    with pytest.raises(PermissionError, match="missing"):
        issue(old)
    authority.advance(latest, pin=_digest(latest))
    with pytest.raises(PermissionError, match="endorsement"):
        issue(old)
    peer = issue(fresh)
    peer.lease.require_current()
    authority.close()
    with pytest.raises(PermissionError, match="withdrawn"):
        peer.lease.require_current()

    for invalid in (initial, latest, b"{}", absent + b" "):
        authority = OperatorAuthority(provider, slot, initial, pin=_digest(initial))
        peer = issue(old)
        with pytest.raises((PermissionError, ValueError)):
            authority.advance(invalid, pin=_digest(invalid))
        assert authority.current() is None
        with pytest.raises(PermissionError, match="withdrawn"):
            peer.lease.require_current()
        with pytest.raises(PermissionError, match="closed"):
            authority.advance(absent, pin=pin)

    with pytest.raises(ValueError, match="slot"):
        OperatorAuthority(provider, "other", initial, pin=_digest(initial))
    with pytest.raises(ValueError, match="generation"):
        operator_checkpoint(slot, True, None)
    with pytest.raises(ValueError, match="slot"):
        operator_checkpoint("", 1, None)
    with pytest.raises(ValueError, match="issuer"):
        operator_checkpoint(slot, 7, replace(first, issuer_stem=""))
    with pytest.raises(ValueError, match="approval"):
        operator_checkpoint(slot, 8, first)
    with pytest.raises(ValueError, match="approval"):
        operator_checkpoint(slot, 1, replace(first, generation=True))

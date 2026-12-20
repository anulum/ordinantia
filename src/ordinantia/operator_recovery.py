# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — operator recovery and withdrawal
"""Follow independently committed operator decisions on one host event loop."""

from __future__ import annotations

import hashlib
import json
import re

from .crypto import AnchoredTime
from .jcs import canonicalise_jcs
from .operator_issuer import OperatorDecision
from .operator_provider import OperatorProvider


def operator_checkpoint(slot: str, generation: int, decision: OperatorDecision | None) -> bytes:
    """Encode an approval or an explicit withdrawal for an independent host store."""
    if type(generation) is not int or not 0 < generation < 2**53:
        raise ValueError("invalid checkpoint generation")
    if not isinstance(slot, str) or not slot or not slot.isprintable() or slot.strip() != slot:
        raise ValueError("invalid operator slot")
    approval = None
    if decision is not None:
        if not isinstance(decision.issuer_stem, str) or not decision.issuer_stem:
            raise ValueError("invalid issuer")
        if (
            type(decision.generation) is not int
            or decision.generation != generation
            or not re.fullmatch("[a-f0-9]{64}", decision.statement_sha256)
        ):
            raise ValueError("mismatched approval")
        approval = [
            decision.issuer_stem,
            decision.anchor.timestamp_utc,
            decision.anchor.source,
            decision.anchor.anchor_digest,
            decision.statement_sha256,
        ]
    return canonicalise_jcs(["uwg.operator-checkpoint.v1", slot, generation, approval]).encode()


def _restore(slot: str, raw: bytes, pin: str) -> tuple[int, OperatorDecision | None]:
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("invalid operator checkpoint pin")
    try:
        _, _, generation, approval = json.loads(raw)
        decision = None
        if approval is not None:
            stem, timestamp, source, digest, statement = approval
            decision = OperatorDecision(
                generation, stem, AnchoredTime(timestamp, source, digest), statement
            )
        canonical = operator_checkpoint(slot, generation, decision)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("invalid operator checkpoint") from exc
    if raw != canonical:
        raise ValueError("wrong slot or noncanonical operator checkpoint")
    return generation, decision


class OperatorAuthority:
    """Retire existing connections before accepting any host authority change."""

    def __init__(self, provider: OperatorProvider, slot: str, raw: bytes, *, pin: str) -> None:
        provider.withdraw()
        self._provider = provider
        self._slot = slot
        self._generation, self._decision = _restore(slot, raw, pin)
        self._closed = False

    def current(self) -> OperatorDecision | None:
        """Return the stable decision for install_signed, or None while withdrawn."""
        return self._decision

    def close(self) -> None:
        """Retire this follower permanently on loss of the authority feed."""
        self._closed = True
        self._decision = None
        self._provider.withdraw()

    def advance(self, raw: bytes, *, pin: str) -> None:
        """Accept the next committed generation only, requiring recovery on failure."""
        if self._closed:
            raise PermissionError("operator authority closed")
        self.close()
        generation, decision = _restore(self._slot, raw, pin)
        if generation != self._generation + 1:
            raise PermissionError("expected next operator generation")
        self._generation, self._decision = generation, decision
        self._closed = False

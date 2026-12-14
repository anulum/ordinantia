# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host-side conformance attestation verifier
"""Verify a detached hybrid statement using an independently pinned host decision."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from ordinantia.admission import Document, verify_window
from ordinantia.crypto import (
    AnchoredTime,
    compute_key_stem,
    parse_utc_timestamp,
    verify_delegation_chain,
    verify_hybrid_dsse,
)
from ordinantia.jcs import jcs_sha256


@dataclass(frozen=True)
class ReleaseDecision:
    """Bind one regenerated statement to a repository and a delegated signing role."""

    scope: str
    repository: str
    revision: str
    statement_sha256: str
    signer_stem: str
    root_digest: str
    revocations_digest: str
    anchor: AnchoredTime
    expires_utc: str


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("ambiguous compatibility or release JSON")
    return result


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite release number")
    return value


#: Deepest nesting of arrays and objects a release document may have.
MAX_RELEASE_NESTING = 128


def _nesting(text: str) -> int:
    """Return the deepest array or object nesting, ignoring brackets inside strings."""
    depth = deepest = 0
    in_string = escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif character in "]}":
            depth -= 1
    return deepest


def release_object(data: bytes) -> dict[str, object]:
    """Read one UTF-8 object, rejecting ambiguous values at every depth.

    The nesting is bounded before decoding. The decoder's own recursion limit is not a
    bound: newer interpreters decode very deep documents without raising.
    """
    text = data.decode()
    if _nesting(text) > MAX_RELEASE_NESTING:
        raise ValueError("release JSON nesting limit")
    value = json.loads(
        text,
        object_pairs_hook=_object,
        parse_constant=_finite_number,
        parse_float=_finite_number,
    )
    if not isinstance(value, dict):
        raise ValueError("expected a release JSON object")
    return value


def _active(current: Callable[[], ReleaseDecision | None]) -> ReleaseDecision:
    decision = current()
    if decision is None or "*" in decision.scope:
        raise ValueError("exact host decision required")
    if (
        not decision.anchor.datetime_utc
        <= datetime.now(UTC)
        < parse_utc_timestamp(decision.expires_utc)
    ):
        raise ValueError("inactive release decision")
    return decision


def _check_subject(payload: bytes, decision: ReleaseDecision) -> None:
    if hashlib.sha256(payload).hexdigest() != decision.statement_sha256:
        raise ValueError("unexpected statement digest")
    statement = release_object(payload)
    if (
        statement.get("_type") != "https://in-toto.io/Statement/v1"
        or statement.get("predicateType") != "https://anulum.li/attestations/conformance/v1"
    ):
        raise ValueError("unexpected statement type")
    predicate = statement.get("predicate")
    if (
        not isinstance(predicate, dict)
        or predicate.get("repository") != decision.repository
        or predicate.get("revision") != decision.revision
    ):
        raise ValueError("unexpected release subject")


@dataclass(frozen=True)
class ReleaseVerifier:
    """Provide the trusted verification callback for a separate release renderer."""

    root: Document
    chain: Sequence[Document]
    revocations: Document
    current: Callable[[], ReleaseDecision | None]

    def __call__(self, envelope: bytes) -> tuple[str, bytes]:
        """Return verified media and bytes only while the pinned decision remains current."""
        decision = _active(self.current)
        if (
            jcs_sha256(self.root) != decision.root_digest
            or jcs_sha256(self.revocations) != decision.revocations_digest
        ):
            raise ValueError("release trust state changed")
        signer = verify_delegation_chain(
            self.root,
            self.chain,
            leaf_role="rigor_gate",
            target_scope=decision.scope,
            anchored_time=decision.anchor,
            revocation_lists=[(self.revocations, ())],
        )
        if compute_key_stem(signer) != decision.signer_stem:
            raise ValueError("unexpected release signer")
        verify_window(
            self.root, self.revocations, self.chain, decision.anchor, decision.expires_utc
        )
        signed = verify_hybrid_dsse(
            release_object(envelope),
            signer,
            expected_role="rigor_gate",
        )
        if signed.payload_type != "application/vnd.in-toto+json":
            raise ValueError("unexpected release media")
        _check_subject(signed.payload, decision)
        if decision != _active(self.current):
            raise ValueError("release decision changed")
        return signed.payload_type, signed.payload

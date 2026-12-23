# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline witness ledger verification
"""Compare signed delivery evidence without dispatch or removal of a pending hold."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Protocol

from .jcs import IJSON_MAX_INTEGER, canonicalise_jcs, jcs_sha256
from .witness import Draft, genesis

_HEX = re.compile("[0-9a-f]{64}")
_REG = "uwg.witness.registration.v1"
_DEL = "uwg.witness.delivery.v1"
_BASE = re.compile(rb'\{"base":\{"ledger_head_sha256":"([0-9a-f]{64})",')
_ENTRY = re.compile(
    rb'\{"binding_sha256":"[0-9a-f]{64}","ledger_id":"([0-9a-f]{64})",'
    rb'(?:"registration_sha256":"[0-9a-f]{64}","schema":"uwg\.witness\.entry\.delivery'
    rb'|"schema":"uwg\.witness\.entry\.registration)'
    rb'\.v1","witness_seq":([1-9][0-9]{0,15})\}'
)


def _encode(value: object) -> bytes:
    return canonicalise_jcs(value).encode()


def _number(value: int, minimum: int = 1, maximum: int = IJSON_MAX_INTEGER) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid witness counter")


def _digest(value: str) -> None:
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise ValueError("invalid witness digest")


@dataclass(frozen=True)
class Head:
    """An independent ledger position or a position authenticated by a witness."""

    ledger_id: str
    witness_seq: int
    ledger_head_sha256: str

    def __post_init__(self) -> None:
        _number(self.witness_seq, 0)
        _digest(self.ledger_id)
        _digest(self.ledger_head_sha256)
        if self.witness_seq == 0:
            initial = hashlib.sha256(b"uwg.witness.genesis.v1\x00" + bytes.fromhex(self.ledger_id))
            if initial.hexdigest() != self.ledger_head_sha256:
                raise ValueError("wrong ledger genesis")


@dataclass(frozen=True)
class Observation:
    """An independently authenticated statement's head and exact expected ledger entry."""

    head: Head
    entry: bytes


@dataclass(frozen=True)
class Snapshot:
    """Host pins and a synchronous check of the read lease and witness roster."""

    floor: Head
    tip: Head
    current: Callable[[], bool]
    max_entries: int = 65536

    def check(self) -> None:
        """Reject loss of the independent fence, including during verification."""
        if self.current() is not True:
            raise PermissionError("lost witness snapshot")


def _start(raw: bytes, ledger: str, seq: int) -> tuple[Head, int]:
    match = _BASE.match(raw)
    if match is None:
        raise ValueError("invalid witness base")
    base = Head(ledger, seq, match[1].decode())
    prefix = b'{"base":' + _encode(asdict(base)) + b',"entries":['
    if not raw.startswith(prefix):
        raise ValueError("noncanonical or misplaced witness base")
    return base, len(prefix)


def _step(raw: bytes, offset: int, previous: Head) -> tuple[Head, bytes, int]:
    match = _ENTRY.match(raw, offset)
    seq = previous.witness_seq + 1
    if match is None or match[1].decode() != previous.ledger_id or int(match[2]) != seq:
        raise ValueError("invalid witness entry")
    entry = match[0]
    digest = hashlib.sha256(bytes.fromhex(previous.ledger_head_sha256) + entry).hexdigest()
    return Head(previous.ledger_id, seq, digest), entry, match.end()


def verify_range(
    raw: bytes, snapshot: Snapshot, registration: Observation, delivery: Observation
) -> None:
    """Check inclusion and continuity against externally authenticated positions.

    Only the range bytes are untrusted here. Use verify_delivery to authenticate
    the two statements first. Auxiliary storage is independent of range length.
    """
    snapshot.check()
    floor, tip = snapshot.floor, snapshot.tip
    r, d = registration.head.witness_seq, delivery.head.witness_seq
    if type(raw) is not bytes or not (0 < r < d <= tip.witness_seq and floor.witness_seq <= d):
        raise ValueError("invalid witness interval")
    base = min(floor.witness_seq, r - 1)
    _number(snapshot.max_entries)
    if tip.witness_seq - base > snapshot.max_entries:
        raise ValueError("over budget witness range")
    head, offset = _start(raw, tip.ledger_id, base)
    expected = {r: registration, d: delivery}
    entry = b""
    while True:
        if head.witness_seq == floor.witness_seq and head != floor:
            raise ValueError("forked witness ledger")
        observation = expected.get(head.witness_seq)
        if observation is not None and observation != Observation(head, entry):
            raise ValueError("witness inclusion mismatch")
        if head.witness_seq == tip.witness_seq:
            break
        if head.witness_seq != base:
            if not raw.startswith(b",", offset):
                raise ValueError("incomplete witness range")
            offset += 1
        head, entry, offset = _step(raw, offset, head)
    suffix = b'],"schema":"uwg.witness.range.v1","tip":' + _encode(asdict(tip)) + b"}"
    if head != tip or len(raw) != offset + len(suffix) or not raw.endswith(suffix):
        raise ValueError("wrong witness tip")
    snapshot.check()


class WitnessRoster(Protocol):
    """RIGOR VerificationTrustStore restricted to approved, disjoint witness keys."""

    def verify(
        self,
        *,
        key_id: str,
        algorithm: str,
        signature_domain: str,
        payload_digest: str,
        signature_hex: str,
    ) -> bool:
        """Verify with the independent roster and RIGOR v1 domain framing."""
        ...


@dataclass(frozen=True)
class Reservation:
    """Exact original draft and reservation fields retained by the fenced writer."""

    draft: Draft
    reservation_id: str
    attempt: int
    tick: int
    generation: int
    policy_sha256: str
    destinations_sha256: str

    def binding(self) -> dict[str, object]:
        """Build the expected statement binding from trusted local inputs."""
        end = self.draft.boundary
        genesis(end.journal_instance, end.epoch)
        _number(end.seq)
        _number(self.attempt, 1, 3)
        _number(self.tick, 0)
        _number(self.generation)
        for value in (
            self.reservation_id,
            self.policy_sha256,
            self.destinations_sha256,
            self.draft.previous.sha256,
        ):
            _digest(value)
        payload = json.loads(self.draft.frame)["payload"]
        if (
            payload["policy_sha256"] != self.policy_sha256
            or jcs_sha256(payload) != end.sha256
            or payload["journal_instance"] != end.journal_instance
            or payload["epoch"] != end.epoch
            or payload["seq"] != end.seq
            or payload["root"] != end.root
            or payload["first"] != self.draft.previous.seq + 1
            or self.draft.previous.journal_instance != end.journal_instance
            or self.draft.previous.epoch != end.epoch
            or payload["previous_sha256"] != self.draft.previous.sha256
        ):
            raise ValueError("wrong draft pins")
        return dict(
            tuple=dict(journal_instance=end.journal_instance, epoch=end.epoch, seq=end.seq),
            reservation_id=self.reservation_id,
            attempt=self.attempt,
            tick=self.tick,
            previous_sha256=self.draft.previous.sha256,
            frame_sha256=hashlib.sha256(self.draft.frame).hexdigest(),
            policy_sha256=self.policy_sha256,
            generation=self.generation,
            destinations_sha256=self.destinations_sha256,
        )


def _observe(
    raw: bytes, ledger: str, roster: WitnessRoster, binding: dict[str, object], prior: bytes | None
) -> Observation:
    if type(raw) is not bytes or len(raw) > 65536:
        raise ValueError("invalid witness envelope size")
    try:
        envelope = json.loads(raw)
        offered = envelope["statement"]
        head = Head(ledger, offered["witness_seq"], offered["ledger_head_sha256"])
        key, signature = envelope["key_id"], envelope["signature_hex"]
        if not re.fullmatch("[ -~]+", key) or not re.fullmatch("[0-9a-f]{128}", signature):
            raise ValueError("invalid signature fields")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ValueError("invalid witness envelope") from exc
    schema = _REG if prior is None else _DEL
    extra = {} if prior is None else {"registration_sha256": hashlib.sha256(prior).hexdigest()}
    statement = dict(
        schema=schema,
        binding=binding,
        witness_seq=head.witness_seq,
        ledger_head_sha256=head.ledger_head_sha256,
        **extra,
    )
    if raw != _encode(dict(statement=statement, key_id=key, signature_hex=signature)):
        raise ValueError("unexpected witness statement")
    if (
        roster.verify(
            key_id=key,
            algorithm="ed25519",
            signature_domain=schema,
            payload_digest=jcs_sha256(statement),
            signature_hex=signature,
        )
        is not True
    ):
        raise PermissionError("untrusted witness signature")
    entry = dict(
        schema=schema.replace("witness.", "witness.entry."),
        ledger_id=ledger,
        witness_seq=head.witness_seq,
        binding_sha256=jcs_sha256(binding),
        **extra,
    )
    return Observation(head, _encode(entry))


def verify_delivery(
    reservation: Reservation,
    snapshot: Snapshot,
    roster: WitnessRoster,
    *,
    registration: bytes,
    delivery: bytes,
    evidence: bytes,
) -> None:
    """Check both proofs and the range without advancing a floor or authorising a write."""
    snapshot.check()
    binding = reservation.binding()
    ledger = snapshot.tip.ledger_id
    first = _observe(registration, ledger, roster, binding, None)
    second = _observe(delivery, ledger, roster, binding, registration)
    verify_range(evidence, snapshot, first, second)

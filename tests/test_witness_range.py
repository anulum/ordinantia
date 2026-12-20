# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed witness ledger tests
"""Verify independent registration, delivery and suffix evidence over a real journal."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, replace

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.witness_range import (
    Head,
    Observation,
    Reservation,
    Snapshot,
    verify_delivery,
    verify_range,
)
from tests.test_witness import PIN, pair

LEDGER = "1" * 64


def encode(value: object) -> bytes:
    """Encode the exact canonical bytes."""
    return canonicalise_jcs(value).encode()


def message(domain: str, digest: str) -> bytes:
    """Frame the RIGOR v1 signing message."""
    return (
        b"RIGOR-FOUNDRY-ED25519\0v1\0"
        + len(domain).to_bytes(2, "big")
        + domain.encode()
        + bytes.fromhex(digest)
    )


class Issuer:
    """Test issuer that independently constructs and signs both wire statements."""

    def __init__(self, reservation: Reservation) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.binding = reservation.binding()
        self.heads = [
            Head(
                LEDGER,
                0,
                hashlib.sha256(b"uwg.witness.genesis.v1\0" + bytes.fromhex(LEDGER)).hexdigest(),
            )
        ]
        self.entries: list[dict[str, object]] = []

    def append(self, prior: bytes | None = None) -> bytes:
        """Append one immutable entry before signing its resulting head."""
        seq = len(self.heads)
        kind = "registration" if prior is None else "delivery"
        extra = {} if prior is None else {"registration_sha256": hashlib.sha256(prior).hexdigest()}
        entry: dict[str, object] = dict(
            ledger_id=LEDGER,
            witness_seq=seq,
            binding_sha256=jcs_sha256(self.binding),
            schema=f"uwg.witness.entry.{kind}.v1",
            **extra,
        )
        self.entries.append(entry)
        digest = hashlib.sha256(
            bytes.fromhex(self.heads[-1].ledger_head_sha256) + encode(entry)
        ).hexdigest()
        self.heads.append(Head(LEDGER, seq, digest))
        schema = f"uwg.witness.{kind}.v1"
        stmt = dict(
            schema=schema, binding=self.binding, witness_seq=seq, ledger_head_sha256=digest, **extra
        )
        signature = self.key.sign(message(schema, jcs_sha256(stmt)))
        return encode(dict(statement=stmt, key_id="witness", signature_hex=signature.hex()))

    def verify(
        self,
        *,
        key_id: str,
        algorithm: str,
        signature_domain: str,
        payload_digest: str,
        signature_hex: str,
    ) -> bool:
        """Authenticate using only the independent test key."""
        assert key_id == "witness" and algorithm == "ed25519"
        try:
            self.key.public_key().verify(
                bytes.fromhex(signature_hex), message(signature_domain, payload_digest)
            )
        except InvalidSignature:
            return False
        return True

    def evidence(self) -> bytes:
        """Serialize the complete range starting at genesis."""
        return encode(
            dict(
                schema="uwg.witness.range.v1",
                base=asdict(self.heads[0]),
                entries=self.entries,
                tip=asdict(self.heads[-1]),
            )
        )


def test_signed_range() -> None:
    """Reject substitutions without changing the reconstructed journal."""
    with closing(sqlite3.connect(":memory:")) as db:
        _, draft = pair(db)
        before = tuple(db.iterdump())
        record = Reservation(draft, "b" * 64, 1, 0, 2, PIN, "f" * 64)
        signer = Issuer(record)
        reg = signer.append()
        delivery = signer.append(reg)
        raw = signer.evidence()
        view = Snapshot(signer.heads[0], signer.heads[-1], lambda: True)

        def check(
            first: bytes = reg, second: bytes = delivery, expected: Reservation = record
        ) -> None:
            verify_delivery(
                expected, view, signer, registration=first, delivery=second, evidence=raw
            )

        check()
        for invalid in (
            b"{}",
            b"x" * 65537,
            reg + b" ",
            reg.replace(b'"witness"', b'""'),
            delivery,
            reg.replace(b'"tick":0', b'"tick":0,"tick":0'),
        ):
            with pytest.raises(ValueError):
                check(invalid)
        for changed in (
            replace(record, attempt=True),
            replace(record, tick=1),
            replace(record, generation=3),
            replace(record, policy_sha256="0" * 64),
            replace(record, reservation_id="bad"),
            replace(record, destinations_sha256="a" * 64),
        ):
            with pytest.raises(ValueError):
                check(expected=changed)
        bad = json.loads(delivery)
        bad["signature_hex"] = "0" * 128
        with pytest.raises(PermissionError):
            check(second=encode(bad))
        with pytest.raises(ValueError):
            check(second=signer.append(b"unrelated"))
        assert tuple(db.iterdump()) == before


def test_authenticated_positions() -> None:
    """Check final fence, inclusion, canonical encoding and floor consistency."""
    with closing(sqlite3.connect(":memory:")) as db:
        signer = Issuer(Reservation(pair(db)[1], "b" * 64, 2, 1, 2, PIN, "f" * 64))
    signer.append(signer.append())
    raw = signer.evidence()
    base, r, d = signer.heads
    reg = Observation(r, encode(signer.entries[0]))
    delivery = Observation(d, encode(signer.entries[1]))
    view = Snapshot(d, d, lambda: True)
    verify_range(raw, view, reg, delivery)
    checks = iter([True, False])
    with pytest.raises(PermissionError):
        verify_range(raw, replace(view, current=lambda: next(checks)), reg, delivery)
    for invalid in (
        b"",
        raw + b" ",
        raw.replace(b'"witness_seq":0', b'"witness_seq":1'),
        raw.replace(b"},{", b" {"),
        raw.replace(b'"witness_seq":2', b'"witness_seq":true'),
        raw.replace(base.ledger_head_sha256.encode(), b"a" * 64),
    ):
        with pytest.raises(ValueError):
            verify_range(invalid, view, reg, delivery)
    with pytest.raises(ValueError, match="forked"):
        verify_range(
            raw, replace(view, floor=replace(d, ledger_head_sha256="2" * 64)), reg, delivery
        )
    with pytest.raises(ValueError, match="inclusion"):
        verify_range(raw, view, replace(reg, entry=b"other"), delivery)
    with pytest.raises(ValueError, match="interval"):
        verify_range(raw, view, delivery, reg)
    with pytest.raises(ValueError, match="incomplete"):
        verify_range(raw.split(b"},{")[0] + b"}", view, reg, delivery)
    with pytest.raises(ValueError, match="budget"):
        verify_range(raw, replace(view, max_entries=1), reg, delivery)
    signer.binding["reservation_id"] = "e" * 64
    later = signer.append()
    signer.append(later)
    suffix = json.loads(signer.evidence())
    suffix["base"] = asdict(d)
    suffix["entries"] = signer.entries[2:]
    verify_range(
        encode(suffix),
        replace(view, tip=signer.heads[-1]),
        Observation(signer.heads[3], encode(signer.entries[2])),
        Observation(signer.heads[4], encode(signer.entries[3])),
    )
    with pytest.raises(ValueError, match="interval"):
        verify_range(
            signer.evidence(),
            Snapshot(signer.heads[3], signer.heads[4], lambda: True),
            reg,
            delivery,
        )

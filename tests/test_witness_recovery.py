# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — settled restart integration tests
"""Check offline restart against two independent namespace journals."""

from __future__ import annotations

import sqlite3
from contextlib import ExitStack, closing
from dataclasses import replace
from hashlib import sha256

import pytest

from ordinantia import delivery, journal, witness
from ordinantia import witness_outbox as outbox
from ordinantia.service_store import capture_restart
from ordinantia.witness_ledger import commission
from ordinantia.witness_recovery import verify_restart
from ordinantia.witness_resolution import (
    Hold,
    Resolver,
    commission_floor,
    commission_review,
    install,
)
from tests.test_journal import NOW, REQ, claim
from tests.test_witness import PIN, pair
from tests.test_witness_destinations import PLAN, A, B
from tests.test_witness_ledger import _ledger
from tests.test_witness_range import LEDGER, Issuer


def test_restart() -> None:
    """Require fresh evidence and exact settled state even on a local replay."""
    with ExitStack() as stack:
        source, left, right, log, db, floor, review = [
            stack.enter_context(closing(sqlite3.connect(":memory:"))) for _ in range(7)
        ]
        one, _ = pair(source)
        draft = witness.reconstruct(source, one.previous, 3, PIN)
        source.executescript(delivery.SCHEMA)
        source.backup(left)
        source.backup(right)
        raw = capture_restart(source)
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        install(log)
        commission(db, LEDGER)
        commission_floor(floor, LEDGER)
        commission_review(review)
        writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
        rec = outbox.reserve(
            log,
            writer,
            draft,
            tick=3,
            generation=8,
            policy_sha256=PIN,
            destinations_sha256=PLAN.digest(),
        )
        issuer = Issuer(rec)
        ledger = _ledger(db, issuer)
        ack = ledger.register(rec)
        outbox.acknowledge(log, writer, rec, ack, issuer)
        meta = outbox.claim(log, writer, rec, ack, issuer, consume=ledger.consume)
        proof = ledger.accept(rec, meta)
        resolver = Resolver(ledger, floor, review, 8, 12, lambda r, f: r == rec and f == 12)
        tip = ledger._tip()

        def check(
            sender: sqlite3.Connection = log,
            bundle: bytes = raw,
            active: Resolver = resolver,
        ) -> bytes:
            return verify_restart(
                source,
                sender,
                active,
                rec,
                raw=bundle,
                restart_sha256=sha256(bundle).hexdigest(),
                previous=draft.previous,
                tip=tip,
                policy_sha256=PIN,
                manifest=PLAN,
                destinations_sha256=PLAN.digest(),
                readers={(A, 3): left, (B, 4): right},
                current=lambda: True,
            )

        with pytest.raises(Hold, match="stale_witness"):
            check()
        backup = stack.enter_context(closing(sqlite3.connect(":memory:")))
        log.backup(backup)
        result = resolver.resolve(log, rec, offered=proof)
        with pytest.raises(Hold, match="missing_evidence"):
            check(backup)
        with pytest.raises(Hold, match="invalid_stores"):
            check(left)
        with pytest.raises(Hold, match="restart_mismatch"):
            check(bundle=raw.replace(draft.boundary.root.encode(), PIN.encode()))
        with pytest.raises(Hold, match="stale_fence"):
            check(active=replace(resolver, fence=13))
        assert check() == result
        with pytest.raises(PermissionError):
            check(active=replace(resolver, ledger=replace(ledger, roster=Issuer(rec))))
        from ordinantia.journal import verified_digests
        from ordinantia.recovery import Watermark

        mark = Watermark(1, next(iter(verified_digests(source)))[1])
        assert delivery.record_ack(
            source, "work.event_published", mark, destination=A, authenticated=A
        )
        with pytest.raises(Hold, match="restart_mismatch"):
            check()
        assert check(bundle=capture_restart(source)) == result

        # Restore the old source while the sender still retains a newer interval.
        later = stack.enter_context(closing(sqlite3.connect(":memory:")))
        source.backup(later)
        with later:
            later.execute(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES ('ABC-3','ABC','ready',?)",
                ("a" * 64,),
            )
        journal.commit(later, replace(REQ, key="next", subject="ABC-3"), NOW, claim)
        successor = witness.reconstruct(later, draft.boundary, 4, PIN)
        current = capture_restart(source)
        other = witness.reconstruct(later, witness.genesis("other", 1), 4, PIN)
        for frame in (other, successor):
            outbox.reserve(
                log,
                writer,
                frame,
                tick=4,
                generation=8,
                policy_sha256=PIN,
                destinations_sha256=PLAN.digest(),
            )
            if frame is other:
                assert check(bundle=current) == result
        with pytest.raises(Hold, match="stale_witness"):
            check(bundle=current)
        newer = outbox.recover(log, successor)
        assert newer.draft == successor

        # Settle it, then restore every store but the sender to the earlier interval.
        kept = [stack.enter_context(closing(sqlite3.connect(":memory:"))) for _ in range(3)]
        for store, copy in zip((db, floor, review), kept, strict=True):
            store.backup(copy)
        ack = ledger.register(newer)
        outbox.acknowledge(log, writer, newer, ack, issuer)
        meta = outbox.claim(log, writer, newer, ack, issuer, consume=ledger.consume)
        proof = ledger.accept(newer, meta)
        replace(resolver, current=lambda r, f: r == newer).resolve(log, newer, offered=proof)
        earlier = replace(resolver, ledger=replace(ledger, db=kept[0]), floor=kept[1])
        with pytest.raises(Hold, match="stale_witness"):
            check(bundle=current, active=replace(earlier, review=kept[2]))

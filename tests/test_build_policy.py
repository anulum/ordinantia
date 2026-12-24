# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed prerequisite checks
"""Exercise the strict host policy on a signed repository and service journal."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ordinantia import delivery, seats, service_store, work_graph
from ordinantia.build_policy import require_completed_inputs
from ordinantia.service import BuildPermit, BuildPolicy, ResourceBudget
from tests.test_admission import Signer
from tests.test_publication import snapshot
from tests.test_work_graph import definition


def test_build_inputs(tmp_path: Path) -> None:
    """Only current clean prerequisites with the exact definition release a consumer."""
    signer = Signer("uwg_service")
    rows = {
        "ABC-1": definition("ABC-1", edges=[{"kind": "blocks", "target": "ABC-2"}]),
        "ABC-2": definition("ABC-2"),
    }
    source = snapshot(tmp_path / "work.git", rows)
    proof = signer.sign(work_graph.DOMAIN, source.statement())
    seat = seats.SeatBinding(
        delivery.SessionIdentity(delivery.Destination("loop", "ABC/worker"), "key", "operator"),
        "connection",
        "project",
        "vendor",
        "model",
        "host",
        "a" * 64,
        b"a" * 32,
    )
    permit = BuildPermit(
        "ABC/worker",
        "ABC-2",
        str(rows["ABC-2"]["definition_sha256"]),
        "standard",
        1,
        datetime.now(UTC) + timedelta(minutes=10),
        (ResourceBudget(32, 4, 24, 0, 8),),
    )
    allowed: BuildPermit | None = permit

    def policy(current: Callable[[], work_graph.Snapshot | None]) -> BuildPolicy:
        return require_completed_inputs(
            lambda *_: allowed, source, proof, signer.bundle, current=current
        )

    resolve = policy(lambda: source)
    changing = policy(iter([source, None]).__next__)
    with service_store.open_journal(tmp_path / "journal.db", provision=True) as db:
        with pytest.raises(PermissionError, match="inactive"):
            resolve(db, seat, "ABC-2")
        with db:
            db.execute(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES ('ABC-1','ABC','done',?)",
                ("0" * 64,),
            )
            with pytest.raises(PermissionError, match="prerequisite"):
                resolve(db, seat, "ABC-2")
            db.execute(
                "UPDATE uwg_items SET definition_sha256=?", (rows["ABC-1"]["definition_sha256"],)
            )
            assert resolve(db, seat, "ABC-2") is permit
            with pytest.raises(PermissionError, match="withdrawn"):
                changing(db, seat, "ABC-2")
            with pytest.raises(PermissionError, match="stale"):
                resolve(db, seat, "ABC-1")
            db.execute("INSERT INTO uwg_cleanup VALUES ('ABC-1',1,'worker')")
            with pytest.raises(PermissionError, match="prerequisite"):
                resolve(db, seat, "ABC-2")
            allowed = None
            assert resolve(db, seat, "ABC-2") is None

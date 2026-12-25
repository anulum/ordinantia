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

from ordinantia import delivery, landing, seats, service_store, work_graph
from ordinantia.build_policy import InputProof, pipeline_inputs, require_completed_inputs
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.service import BuildPermit, BuildPolicy, ResourceBudget
from tests.hang_guard import HANG_GUARD_NS, HANG_GUARD_SECONDS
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


@pytest.mark.parametrize(
    ("kind", "minimum", "extra", "releases"),
    [
        ("needs_artifact", "verified_interface", [], True),
        (
            "needs_artifact",
            "verified_interface",
            [{"kind": "constrains_only", "target": "ABC-1"}],
            True,
        ),
        (
            "needs_artifact",
            "verified_interface",
            [{"kind": "depends_on", "target": "ABC-1"}],
            False,
        ),
        ("depends_on", "verified_interface", [], False),
        ("blocks", "landed", [], True),
        ("depends_on", "landed", [], True),
        (
            "needs_artifact",
            "landed",
            [{"kind": "depends_on", "target": "ABC-1", "min_disposition": "done"}],
            False,
        ),
    ],
)
def test_pipeline(
    tmp_path: Path, kind: str, minimum: str, extra: list[dict[str, str]], releases: bool
) -> None:
    """Exercise paired policies against journal projections and signed edge declarations."""
    signer = Signer("uwg_service")
    consumer = {"kind": kind, "target": "ABC-1", "min_disposition": minimum}
    reverse = {"kind": "blocks", "target": "ABC-2", "min_disposition": minimum}
    rows = {
        "ABC-1": definition("ABC-1", edges=[reverse] if kind == "blocks" else []),
        "ABC-2": definition("ABC-2", edges=[] if kind == "blocks" else [consumer, *extra]),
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
    upstream = rows["ABC-1"]["definition_sha256"]
    finish = landing.Permit(
        permit.seat,
        permit.item,
        permit.definition_sha256,
        "a" * 64,
        "b" * 64,
        "verified_exact",
        (),
        permit.expires,
    )
    interface = minimum == "verified_interface"
    state, epoch = ("verified", 2) if interface else ("landed", 4)
    review = {
        "definition_sha256": upstream,
        "candidate_bundle_sha256": "c" * 64,
        "disposition": "verified_interface" if interface else "verified_exact",
    }
    receipt = {"item_id": "ABC-1"}
    digest = jcs_sha256(review if interface else receipt)
    pair = ("ABC-2", "ABC-1")
    approvals: dict[tuple[str, str], InputProof] = {pair: InputProof(epoch, digest)}

    def install() -> tuple[BuildPolicy, landing.Policy]:
        return pipeline_inputs(
            lambda *_: permit,
            lambda *_: finish,
            source,
            proof,
            signer.bundle,
            current=lambda: source,
            approved=approvals,
        )

    build, land = install()
    approvals.clear()
    strict, _ = install()
    approvals[pair] = InputProof(epoch + 1, digest)
    stale, _ = install()
    with service_store.open_journal(tmp_path / "journal.db", provision=True) as db, db:
        db.execute(
            "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256,current_epoch) "
            "VALUES('ABC-1','ABC',?,?,?)",
            (state, upstream, epoch),
        )
        db.execute(
            "INSERT INTO uwg_review_grants(item_id,grant_epoch,"
            "definition_sha256,candidate_bundle_sha256,blind) VALUES('ABC-1',1,?,?,0)",
            (upstream, "c" * 64),
        )
        db.execute(
            "INSERT INTO uwg_verifications VALUES('ABC-1',1,?,?,'{}','stamp',?)",
            (jcs_sha256(review), canonicalise_jcs(review), review["disposition"]),
        )
        if not interface:
            db.execute("INSERT INTO uwg_landing_grants VALUES('ABC-1',3,1,'[]')")
            db.execute(
                "INSERT INTO uwg_receipts VALUES('ABC-1',3,1,?,?)",
                (digest, canonicalise_jcs(receipt)),
            )
        for guard, expected in [
            (build, releases),
            (land, releases and not interface),
            (strict, False),
            (stale, False),
        ]:
            if expected:
                assert guard(db, seat, "ABC-2") is not None
            else:
                with pytest.raises(PermissionError, match="prerequisite"):
                    guard(db, seat, "ABC-2")
        if interface:
            db.execute("UPDATE uwg_verifications SET disposition='verified_exact'")
            with pytest.raises(PermissionError, match="prerequisite"):
                build(db, seat, "ABC-2")
            db.execute(
                "UPDATE uwg_verifications SET disposition='verified_interface',record_jcs='{}'"
            )
        else:
            db.execute("UPDATE uwg_receipts SET receipt_jcs='{}'")
        with pytest.raises(PermissionError, match="prerequisite"):
            build(db, seat, "ABC-2")
        db.execute("UPDATE uwg_items SET state='done'")
        assert land(db, seat, "ABC-2") is finish


def test_scheduler_permits(tmp_path: Path) -> None:
    """One signed policy controls both what the channel sends and what can interrupt."""
    import io
    import json
    from dataclasses import replace
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission
    from ordinantia.build_policy import (
        bind_board_permits,
        bind_preemption_permit,
        export_retry_item,
    )
    from ordinantia.cli import main
    from ordinantia.journal import Request
    from ordinantia.service import Preemption
    from tests.test_service_store import _append

    rows = {"ABC-2": definition("ABC-2")}
    source = snapshot(tmp_path / "work.git", rows)
    signer = Signer("uwg_service")
    proof = signer.sign(work_graph.DOMAIN, source.statement())
    peer = delivery.SessionIdentity(delivery.Destination("loop", "ABC/worker"), "key", "operator")
    seat = seats.SeatBinding(peer, "tag", "ABC", "vendor", "model", "host", "a" * 64, b"a" * 32)
    digest = str(rows["ABC-2"]["definition_sha256"])
    now = datetime.now(UTC)
    permit = BuildPermit(
        "ABC/worker",
        "ABC-2",
        digest,
        "standard",
        1,
        now + timedelta(seconds=HANG_GUARD_SECONDS),
        (ResourceBudget(32, 4, 24, 0, 8),),
    )
    allowed: BuildPermit | None = permit
    resolve = require_completed_inputs(
        lambda *_: allowed, source, proof, signer.bundle, current=lambda: source
    )
    interrupt = Preemption("ABC-2", "P0", "P1", now + timedelta(seconds=2 * HANG_GUARD_SECONDS))
    req = Request("other", "stop", "ABC", "ABC-1", "work.preempt", {"contender": "ABC-2"})
    with service_store.open_journal(tmp_path / "journal.db", provision=True) as db:
        mark = _append(db, "init")
        base = BoardAdmission(
            "ABC", mark, {"ABC-2": digest}, frozenset({"ABC-2"}), monotonic_ns() + 2 * HANG_GUARD_NS
        )
        with pytest.raises(PermissionError, match="inactive"):
            bind_board_permits(db, resolve, seat, base)
        with db:
            db.execute("BEGIN")
            with pytest.raises(PermissionError, match="stale scheduler"):
                bind_board_permits(db, resolve, seat, replace(base, mark=replace(mark, uwgseq=2)))
            with pytest.raises(PermissionError, match="stale scheduler"):
                bind_board_permits(
                    db, resolve, seat, replace(base, mark=replace(mark, event_sha256="f" * 64))
                )
            with pytest.raises(PermissionError, match="missing contender"):
                bind_preemption_permit(db, resolve, seat, interrupt)
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256,"
                "unclean_attempt_count) "
                "VALUES (?,'ABC',?,?,?)",
                [("ABC-1", "in_progress", "b" * 64, 0), ("ABC-2", "ready", digest, 2)],
            )
            for invalid in (None, replace(permit, expires=now), replace(permit, seat="wrong")):
                allowed = invalid
                with pytest.raises(PermissionError):
                    bind_board_permits(db, resolve, seat, base)
            allowed = permit
            with pytest.raises(ValueError, match="digest"):
                bind_board_permits(
                    db, resolve, seat, replace(base, definition_pins={"ABC-2": "c" * 64})
                )

        def enqueue(attempt: delivery.DeliveryAttempt, wire: bytes) -> bool:
            assert attempt.payload_sha256 == jcs_sha256(json.loads(wire))
            sent.append(wire)
            return True

        offline: dict[str, object] = {
            "id": "ABC-2",
            "definition_sha256": digest,
            "state": "ready",
            "owner_group": "ABC",
            "kind": "task",
            "class": "feature",
            "severity": "P1",
            "intake": "sarif:1",
            "estimate_hours": 1,
            "segments": [
                {"ended_by": reason} for reason in ("lease_expired", "quota_yield", "lease_expired")
            ],
        }
        sent: list[bytes] = []
        for cap in (1, 2):
            allowed = replace(permit, max_unclean_attempts=cap)
            with db:
                db.execute("BEGIN")
                grant = bind_board_permits(db, resolve, seat, base)
                priority = bind_preemption_permit(db, resolve, seat, interrupt)
                assert priority.protected_from == permit.expires
                assert grant.expires_ns < base.expires_ns
                if cap == 1:
                    with pytest.raises(PermissionError, match="denied"):
                        priority.check(db, req, now)
                else:
                    priority.check(db, req, now)
            exported = export_retry_item(db, offline, current=iter([grant, grant]).__next__)
            assert exported["max_unclean_attempts"] == cap
            assert exported["segments"] is not offline["segments"]
            assert "max_unclean_attempts" not in offline
            assert "max_unclean_attempts" not in rows["ABC-2"]
            path = tmp_path / "retry.json"
            path.write_text(canonicalise_jcs({"items": [exported]}), encoding="utf-8")
            output = io.StringIO()
            args = [
                "validate",
                "--offline",
                "--root",
                str(tmp_path),
                "--bundle",
                str(path),
                "--json",
            ]
            assert main(args, stdout=output) == (2 if cap == 1 else 0)
            findings = json.loads(output.getvalue())["issues"]
            assert [f["rule"] for f in findings] == (["VAL-11"] if cap == 1 else [])
            channel = delivery.BoardChannel(
                peer, "session", "ABC", current=lambda *_, bound=grant: bound
            )
            channel.dispatch(db, list(rows.values()), enqueue=enqueue)
            channel.close()
        assert json.loads(sent[0])["records"] == []
        assert [r["id"] for r in json.loads(sent[1])["records"]] == ["ABC-2"]
        assert all(b"attempt_caps" not in wire for wire in sent)

        def project(value: dict[str, object], *decisions: BoardAdmission | None) -> None:
            export_retry_item(db, value, current=iter(decisions).__next__)

        for bad in (
            None,
            base,
            replace(grant, admitted=frozenset()),
            replace(grant, expires_ns=0),
            replace(grant, definition_pins={}),
            replace(grant, mark=replace(mark, uwgseq=2)),
        ):
            with pytest.raises(PermissionError):
                project(offline, bad, bad)
        with pytest.raises(PermissionError, match="withdrawn"):
            project(offline, grant, replace(grant))
        changes: tuple[dict[str, object], ...] = (
            {"segments": None},
            {"segments": [{}]},
            {"segments": []},
            {"max_unclean_attempts": True},
            {"max_unclean_attempts": 1},
            {"state": "done"},
            {"definition_sha256": "b" * 64},
        )
        for change in changes:
            with pytest.raises(ValueError):
                project({**offline, **change}, grant, grant)
        with db:
            db.execute("INSERT INTO uwg_cleanup VALUES ('ABC-2',1,'worker')")
            with pytest.raises(PermissionError, match="dedicated"):
                project(offline, grant, grant)
        with pytest.raises(PermissionError, match="stale"):
            project(offline, grant, grant)

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — journal provisioning and restart checks
"""Exercise service startup with on-disk journals."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from ordinantia import delivery, importers, journal, recovery
from ordinantia.service_store import ServiceVolume, open_journal
from tests.hang_guard import HANG_GUARD_NS, HANG_GUARD_SECONDS


def test_restart(tmp_path: Path) -> None:
    """Retain admission fences and reapply connection settings after shutdown."""
    path = tmp_path / "journal?#1.db"
    with pytest.raises(sqlite3.OperationalError), open_journal(path):
        pytest.fail("restart created a store")
    assert not path.exists()
    with open_journal(path, provision=True) as db:
        with db:
            db.execute("INSERT INTO uwg_publications VALUES ('first','a','b','c')")
        db.execute("INSERT INTO uwg_publications VALUES ('unfinished','a','b','c')")
    with pytest.raises(ValueError, match="already initialised"), open_journal(path, provision=True):
        pytest.fail("existing journal accepted")
    with open_journal(path) as db:
        assert db.execute("SELECT changeset_id FROM uwg_publications").fetchall() == [("first",)]
        assert db.execute("PRAGMA foreign_keys").fetchone() == (1,)
        assert db.execute("PRAGMA recursive_triggers").fetchone() == (1,)
        assert db.execute("PRAGMA synchronous").fetchone() == (2,)
        assert db.execute("SELECT * FROM uwg_delivery_v2").fetchall() == []
        db.execute("DROP TRIGGER immutable_events")
    with pytest.raises(ValueError, match="incompatible"), open_journal(path):
        pytest.fail("missing event fence accepted")
    with closing(sqlite3.connect(path)) as check:
        assert not check.execute(
            "SELECT 1 FROM sqlite_schema WHERE name='immutable_events'"
        ).fetchall()
        assert check.execute("SELECT count(*) FROM uwg_publications").fetchone() == (1,)


def _append(db: sqlite3.Connection, key: str) -> recovery.Watermark:
    request = journal.Request("worker-a", key, "ABC", "ABC-1", "work.claim_exec", {})
    journal.commit(
        db,
        request,
        datetime(2026, 12, 15, tzinfo=UTC),
        lambda _db, _req: journal.Outcome(1, {"state": "claimed"}, {"epoch": 1}),
    )
    return recovery.Watermark(
        *db.execute(
            "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
        ).fetchone()
    )


def test_restart_checks_history_and_external_pin(tmp_path: Path) -> None:
    """A valid older copy cannot satisfy a later independently retained checkpoint."""
    path = tmp_path / "active.db"
    older = tmp_path / "older.db"
    with open_journal(path, provision=True) as db:
        first = _append(db, "one")
        with closing(sqlite3.connect(older)) as backup:
            db.backup(backup)
        _append(db, "two")
        checkpoints = (recovery.capture_dry_run(db),)
        pin = recovery.manifest_digest(checkpoints)
        _append(db, "three")
        with pytest.raises(ValueError, match="startup transaction"):
            recovery.verify_restart(db, checkpoints, pin)
    with open_journal(path, checkpoints=checkpoints, expected_manifest_sha256=pin) as db:
        assert not db.in_transaction
        assert _append(db, "four").uwgseq == 4
    with (
        pytest.raises(ValueError, match="truncated"),
        open_journal(older, checkpoints=checkpoints, expected_manifest_sha256=pin),
    ):
        pytest.fail("accepted rollback")
    with open_journal(older) as db:
        assert journal.audit(db) == {"ABC": first.event_sha256}
    with (
        pytest.raises(ValueError, match="missing recovery"),
        open_journal(path, checkpoints=checkpoints),
    ):
        pytest.fail("unbound checkpoint accepted")
    with (
        pytest.raises(ValueError, match="manifest"),
        open_journal(path, expected_manifest_sha256=pin),
    ):
        pytest.fail("missing manifest accepted")


def test_restart_reconciles_all_routes(tmp_path: Path) -> None:
    """Validate independent receiver positions, including namespace boards."""
    path = tmp_path / "delivery.db"
    with open_journal(path, provision=True) as db:
        first = _append(db, "one")
        second = _append(db, "two")
        for receiver in ("a", "b"):
            dest = delivery.Destination("hub", receiver)
            for mark in (first, second):
                assert delivery.record_ack(
                    db, "work.event_published", mark, destination=dest, authenticated=dest
                )
        assert delivery.record_ack(
            db, "work.board_summary", first, destination=dest, authenticated=dest
        )
        with db:
            db.execute(
                "INSERT INTO uwg_board_delivery VALUES ('hub','a','ABC',2,?)",
                (second.event_sha256,),
            )
    with open_journal(path) as db, db:
        db.execute("UPDATE uwg_board_delivery SET event_sha256=?", ("0" * 64,))
    with pytest.raises(ValueError, match="does not match"), open_journal(path):
        pytest.fail("board digest mismatch accepted")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE uwg_board_delivery SET event_sha256=?", (second.event_sha256,))
        db.execute("DELETE FROM uwg_delivery_v2 WHERE receiver='a'")
    with pytest.raises(ValueError, match="board ahead"), open_journal(path):
        pytest.fail("board ahead of receiver accepted")


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        ("INSERT INTO uwg_cleanup VALUES ('ABC-1',1,'seat')", "orphaned"),
        ("UPDATE sqlite_sequence SET seq=123 WHERE name='uwg_events'", "sequence disagrees"),
        (
            "INSERT INTO uwg_events SELECT 2,'other',specversion,type,source,subject,"
            "time_utc,namespace,payload_jcs,prevsha256,'other' FROM uwg_events",
            "integrity failure",
        ),
    ],
)
def test_restart_refuses_inconsistent_store(tmp_path: Path, statement: str, reason: str) -> None:
    """Refuse damage without silently repairing or advancing the journal."""
    path = tmp_path / "broken.db"
    with open_journal(path, provision=True) as db:
        _append(db, "original")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(statement)
    before = path.read_bytes()
    with pytest.raises(ValueError, match=reason), open_journal(path):
        pytest.fail("inconsistent journal accepted")
    assert path.read_bytes() == before


def test_volume_policy_precedes_any_sqlite_write(tmp_path: Path) -> None:
    """Host tags alone cannot admit a system device or a redirected directory."""
    volume = ServiceVolume(tmp_path, tmp_path, "non_root_persistent", True, True)
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    for rejected in (
        replace(volume, storage_class="other"),
        replace(volume, os_root_device_excluded=False),
        replace(volume, ramfs_tmpfs_excluded=False),
        replace(volume, root=alias),
        replace(volume, directory=alias),
        replace(volume, root=Path("/"), directory=Path("/")),
        replace(volume, root=Path("/dev/shm"), directory=Path("/dev/shm")),
    ):
        with pytest.raises(ValueError), rejected.open():
            pytest.fail("unsafe volume admitted")
    assert not (tmp_path / "uwg.sqlite").exists()


def volume_root() -> Path:
    """Return a folder on persistent storage that the repository checks and Git pass over.

    Another test may copy or check the whole repository at the same time.
    """
    own = os.environ.get("ORDINANTIA_TEST_VOLUME")
    root = Path(own) if own else Path(__file__).resolve().parents[1] / ".tool-cache"
    root.mkdir(exist_ok=True)
    return root


@pytest.fixture
def service_path() -> Iterator[Path]:
    """Use a disposable directory on storage accepted by the actual service policy.

    The volume may forbid execution. A namespace repository needs its push refusal to run, so tests
    keep such a repository elsewhere, as a host does.
    """
    root = volume_root()
    root = importers.validate_non_root_scratch_root(root, allowed_scratch_roots=(root,))
    with TemporaryDirectory(dir=root, prefix=".ordinantia-service-") as directory:
        yield Path(directory)


def test_service_volume_files_and_monitor(service_path: Path) -> None:
    """Exercise the service and volume monitor against real SQLite files."""
    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    with pytest.raises(ValueError, match="existing service index"), volume.open(provision=True):
        pytest.fail("missing index accepted")
    index = service_path / "index.sqlite"
    with closing(sqlite3.connect(index)) as db:
        db.execute("CREATE TABLE items(id INTEGER)")
    alias = service_path / "uwg.sqlite-wal"
    alias.symlink_to(index)
    with pytest.raises(ValueError, match="unsafe service file"), volume.open(provision=True):
        pytest.fail("unsafe WAL accepted")
    alias.unlink()
    alias.hardlink_to(index)
    with pytest.raises(ValueError, match="unsafe service file"), volume.open(provision=True):
        pytest.fail("shared inode accepted")
    alias.unlink()
    assert not (service_path / "uwg.sqlite").exists()
    with volume.open(provision=True) as db:
        first = _append(db, "first")
        dest = delivery.Destination("hub", "reader")
        assert delivery.record_ack(
            db, "work.event_published", first, destination=dest, authenticated=dest
        )
        positions = delivery.capture_positions(db)
        capacity = volume.measure(db, critical_bytes=1000)
        assert capacity.index_bytes == index.stat().st_size and capacity.journal_bytes > 0
        checkpoints = (recovery.capture_dry_run(db),)
    with (
        pytest.raises(ValueError, match="position pin"),
        volume.open(positions=positions, expected_positions_sha256=delivery.position_digest(())),
    ):
        pytest.fail("volume ignored the supplied receipt pin")
    with volume.open(
        positions=positions,
        expected_positions_sha256=delivery.position_digest(positions),
        checkpoints=checkpoints,
        expected_manifest_sha256=recovery.manifest_digest(checkpoints),
    ) as db:
        assert _append(db, "second").uwgseq == 2
    with (
        open_journal(service_path / "other.db", provision=True) as other,
        pytest.raises(ValueError, match="different service journal"),
    ):
        volume.measure(other, critical_bytes=1000)
    with (
        pytest.raises(ValueError, match="crosses the allowed volume"),
        replace(volume, root=Path("/"), directory=Path("/proc")).open(),
    ):
        pytest.fail("nested foreign mount accepted")


def test_receipt_commits_while_reader_holds_snapshot(tmp_path: Path) -> None:
    """A reader must neither delay a receipt commit nor see a partial position."""
    path = tmp_path / "snapshot.sqlite"
    dest = delivery.Destination("hub", "reader")
    query = "SELECT uwgseq,event_sha256 FROM uwg_delivery_v2"
    with open_journal(path, provision=True) as writer:
        mark = _append(writer, "first")
        writer.execute("PRAGMA busy_timeout=0")
        with closing(sqlite3.connect(path)) as reader:
            reader.execute("BEGIN")
            assert reader.execute(query).fetchall() == []
            assert delivery.record_ack(
                writer, "work.event_published", mark, destination=dest, authenticated=dest
            )
            assert reader.execute(query).fetchall() == []
            reader.rollback()
            assert reader.execute(query).fetchall() == [(mark.uwgseq, mark.event_sha256)]
    with open_journal(path) as reopened:
        assert reopened.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert reopened.execute(query).fetchall() == [(mark.uwgseq, mark.event_sha256)]


def test_restart_rejects_rollback_journal_without_conversion(tmp_path: Path) -> None:
    """A mode change requires operator action even when the event chain is intact."""
    path = tmp_path / "legacy.sqlite"
    with open_journal(path, provision=True) as db:
        first = _append(db, "first")
    with closing(sqlite3.connect(path)) as legacy:
        assert legacy.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="WAL"), open_journal(path):
        pytest.fail("rollback journal accepted")
    with pytest.raises(ValueError, match="already initialised"), open_journal(path, provision=True):
        pytest.fail("existing store converted during provisioning")
    assert path.read_bytes() == before
    with closing(sqlite3.connect(path)) as check:
        assert check.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert journal.audit(check) == {"ABC": first.event_sha256}


def test_receipt_floor_survives_backup_and_forward_progress(tmp_path: Path) -> None:
    """A backup can have the right event head but lack a committed acknowledgement."""
    live, stale = tmp_path / "live.db", tmp_path / "stale.db"
    reader = delivery.Destination("hub", "reader")
    with open_journal(live, provision=True) as db:
        first = _append(db, "one")
        second = _append(db, "two")
        assert delivery.record_ack(
            db, "work.event_published", first, destination=reader, authenticated=reader
        )
        with closing(sqlite3.connect(stale)) as backup:
            db.backup(backup)
        assert delivery.record_ack(
            db, "work.event_published", second, destination=reader, authenticated=reader
        )
        checkpoints = (recovery.capture_dry_run(db),)
        pin = recovery.manifest_digest(checkpoints)
        positions = delivery.capture_positions(db)
        digest = delivery.position_digest(positions)
        assert len(positions) == 1 and positions[0].mark == second
        third = _append(db, "three")
        assert delivery.record_ack(
            db, "work.event_published", third, destination=reader, authenticated=reader
        )

    with open_journal(stale, checkpoints=checkpoints, expected_manifest_sha256=pin) as old:
        assert delivery.capture_positions(old)[0].mark == first
    with (
        pytest.raises(ValueError, match="delivery position regressed"),
        open_journal(
            stale,
            checkpoints=checkpoints,
            expected_manifest_sha256=pin,
            positions=positions,
            expected_positions_sha256=digest,
        ),
    ):
        pytest.fail("older receipt accepted")
    with open_journal(
        live,
        checkpoints=checkpoints,
        expected_manifest_sha256=pin,
        positions=positions,
        expected_positions_sha256=digest,
    ) as current:
        assert delivery.capture_positions(current)[0].mark == third
    with pytest.raises(ValueError, match="position pin"), open_journal(live, positions=positions):
        pytest.fail("unpinned delivery positions accepted")
    with (
        pytest.raises(ValueError, match="position pin"),
        open_journal(live, expected_positions_sha256=digest),
    ):
        pytest.fail("omitted delivery positions accepted")


def test_board_positions_cannot_move_between_namespaces(tmp_path: Path) -> None:
    """A legacy receipt and another namespace cannot replace an admitted board receipt."""
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission

    path = tmp_path / "channels.db"
    dest = delivery.Destination("hub", "reader")
    peer = delivery.SessionIdentity(dest, "reader-key", "operator")
    with open_journal(path, provision=True) as db:
        mark = _append(db, "first")
        assert delivery.record_ack(
            db, "work.event_published", mark, destination=dest, authenticated=dest
        )
        assert delivery.record_ack(
            db, "work.board_summary", mark, destination=dest, authenticated=dest
        )
        grant = BoardAdmission("ABC", mark, {}, frozenset(), monotonic_ns() + HANG_GUARD_NS)
        channel = delivery.BoardChannel(peer, "session", "ABC", current=lambda *_: grant)
        attempts: list[delivery.DeliveryAttempt] = []

        def write(attempt: delivery.DeliveryAttempt, wire: bytes) -> bool:
            attempts.append(attempt)
            return bool(wire)

        channel.dispatch(db, [], enqueue=write)
        assert channel.acknowledge(
            db, verified_session=peer, verified_nonce="session", body=attempts[0].acknowledgement()
        )
        positions = delivery.capture_positions(db)
        assert positions == (
            delivery.Position(dest, "work.board_summary", mark),
            delivery.Position(dest, "work.board_summary", mark, "ABC"),
            delivery.Position(dest, "work.event_published", mark),
        )
        pin = delivery.position_digest(positions)
        with pytest.raises(ValueError, match="startup transaction"):
            delivery.verify_positions(db, positions, pin)
    with open_journal(path, positions=positions, expected_positions_sha256=pin) as db, db:
        db.execute("UPDATE uwg_board_delivery SET namespace='DEF'")
    before = path.read_bytes()
    with (
        pytest.raises(ValueError, match="position regressed"),
        open_journal(path, positions=positions, expected_positions_sha256=pin),
    ):
        pytest.fail("unrelated board acknowledgement accepted")
    assert path.read_bytes() == before
    changed = (positions[0], replace(positions[1], namespace="DEF"), positions[2])
    with (
        pytest.raises(ValueError, match="position pin"),
        open_journal(path, positions=changed, expected_positions_sha256=pin),
    ):
        pytest.fail("changed manifest accepted")
    invalid = (replace(positions[2], namespace="ABC"),)
    with (
        pytest.raises(ValueError, match="position route"),
        open_journal(
            path, positions=invalid, expected_positions_sha256=delivery.position_digest(invalid)
        ),
    ):
        pytest.fail("namespace-specific event accepted")


def test_restart_bundle(service_path: Path) -> None:
    """One externally pinned snapshot survives a restart and subsequent progress."""
    import hashlib
    import json

    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    with closing(sqlite3.connect(service_path / "index.sqlite")) as index:
        index.execute("CREATE TABLE items(id INTEGER)")
    dest = delivery.Destination("hub", "reader")
    with volume.open(provision=True) as db:
        with pytest.raises(ValueError, match="no new committed events"):
            capture_restart(db)
        first = _append(db, "first")
        empty = capture_restart(db)
        assert delivery.record_ack(
            db, "work.event_published", first, destination=dest, authenticated=dest
        )
        with closing(sqlite3.connect(service_path / "uwg.sqlite", timeout=0)) as other:
            blocked = []

            def compete(statement: str) -> None:
                if "FROM uwg_delivery_v2" in statement:
                    try:
                        other.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as exc:
                        blocked.append(exc.sqlite_errorcode)

            db.set_trace_callback(compete)
            raw = capture_restart(db)
            db.set_trace_callback(None)
            assert blocked == [sqlite3.SQLITE_BUSY] * 2
            other.execute("BEGIN IMMEDIATE")
            other.rollback()
        assert raw == capture_restart(db)
        pin = hashlib.sha256(raw).hexdigest()
        path = service_path / "offline.json"
        path.write_bytes(raw)
        second = _append(db, "second")
        assert delivery.record_ack(
            db, "work.event_published", second, destination=dest, authenticated=dest
        )
    with volume.restart(path.read_bytes(), expected_sha256=pin) as db:
        assert delivery.capture_positions(db)[0].mark == second
        with db:
            db.execute("DELETE FROM uwg_delivery_v2")
    with (
        pytest.raises(ValueError, match="position regressed"),
        volume.restart(raw, expected_sha256=pin),
    ):
        pytest.fail("lost receipt accepted")
    with pytest.raises(ValueError, match="restart pin"), volume.restart(empty, expected_sha256=pin):
        pytest.fail("older bundle accepted")
    with volume.restart(empty, expected_sha256=hashlib.sha256(empty).hexdigest()) as db:
        assert delivery.capture_positions(db) == ()
    duplicate = json.loads(raw)
    duplicate["positions"] *= 2
    for malformed in (
        b"{}",
        raw.replace(b'"through":"1"', b'"through":"0"'),
        raw.replace(b'null,"1"', b'null,"2"'),
        raw.replace(b'null,"1"', b'"ABC","1"'),
        json.dumps(duplicate, separators=(",", ":")).encode(),
        raw + b" ",
        raw.replace(b"unsigned_pre_k2_dry_run", b"signed"),
        b"unexpected",
    ):
        with (
            pytest.raises(ValueError, match="invalid restart"),
            volume.restart(malformed, expected_sha256=hashlib.sha256(malformed).hexdigest()),
        ):
            pytest.fail("invalid restart bytes accepted")


def test_replay_after_disconnect(service_path: Path) -> None:
    """Persist only confirmed progress across retries and recheck the session on every reply."""
    import hashlib

    from ordinantia.jcs import canonicalise_jcs
    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    with closing(sqlite3.connect(service_path / "index.sqlite")) as index:
        index.execute("CREATE TABLE items(id INTEGER)")
    with volume.open(provision=True) as db:
        first = _append(db, "first")
        raw = capture_restart(db)
        pin = hashlib.sha256(raw).hexdigest()
        second = _append(db, "second")
        third = _append(db, "third")
    peer = delivery.SessionIdentity(delivery.Destination("hub", "reader"), "key", "operator")
    seen: list[delivery.DeliveryAttempt] = []
    mode = "disconnect"

    def exchange(
        attempt: delivery.DeliveryAttempt, wire: bytes
    ) -> tuple[delivery.SessionIdentity, str, dict[str, object]]:
        with closing(sqlite3.connect(service_path / "uwg.sqlite", timeout=0)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            writer.rollback()
        assert (
            wire
            == canonicalise_jcs(
                {
                    "type": "work.event_published",
                    "uwgseq": attempt.mark.uwgseq,
                    "event_sha256": attempt.mark.event_sha256,
                }
            ).encode()
        )
        assert hashlib.sha256(wire).hexdigest() == attempt.payload_sha256
        seen.append(attempt)
        if mode == "disconnect" and attempt.mark == second:
            raise ConnectionError("lost reply")
        if mode == "stale":
            return peer, "new", seen[1].acknowledgement()
        return peer, ("old" if mode == "wrong" else "new"), attempt.acknowledgement()

    def replay(limit: int = 100, digest: str = pin) -> recovery.NotificationPlan:
        return volume.replay_events(
            raw,
            expected_sha256=digest,
            peer=peer,
            session_nonce="new",
            exchange=exchange,
            timeout_ns=HANG_GUARD_NS,
            limit=limit,
            namespace="ABC",
        )

    with pytest.raises(ValueError, match="restart pin"):
        replay(digest="0" * 64)
    with pytest.raises(ValueError, match="notification limit"):
        replay(101)
    assert seen == []
    with pytest.raises(ConnectionError, match="lost reply"):
        replay()
    assert [a.mark for a in seen] == [first, second]
    mode = "stale"
    with pytest.raises(ValueError, match="body"):
        replay()
    mode = "wrong"
    with pytest.raises(ValueError, match="inactive"):
        replay()
    mode = "ok"
    batch = replay(1)
    assert batch.events == (second,) and batch.board_refresh is None
    assert batch.history.pinned_through == 1 and batch.history.observed_through == 3
    assert len({a.attempt_id for a in seen}) == len(seen) == 5
    last = replay()
    assert last.events == (third,) and last.board_refresh == third
    assert replay().events == () and len(seen) == 6
    with volume.restart(raw, expected_sha256=pin) as db:
        assert delivery.capture_positions(db) == (
            delivery.Position(peer.destination, "work.event_published", third),
        )
    # A bad reference outside the requested page must prevent any transport call.
    with closing(sqlite3.connect(service_path / "uwg.sqlite")) as writer, writer:
        writer.execute("DELETE FROM uwg_delivery_v2")
        writer.execute(
            "INSERT INTO uwg_events SELECT 4,'other',specversion,type,source,subject,"
            "time_utc,namespace,payload_jcs,prevsha256,'other' FROM uwg_events WHERE uwgseq=1"
        )
    with pytest.raises(ValueError, match="integrity failure"):
        replay(1)
    assert len(seen) == 6


def test_pending_rechecks_transaction_after_lazy_checkpoints(tmp_path: Path) -> None:
    """Materialising the checkpoint source must not admit an uncommitted journal."""
    with open_journal(tmp_path / "lazy.db", provision=True) as db:
        _append(db, "original")
        checkpoint = recovery.capture_dry_run(db)

        def intervals() -> Iterator[recovery.Checkpoint]:
            db.execute("BEGIN")
            yield checkpoint

        with pytest.raises(ValueError, match="fresh committed snapshot"):
            delivery.pending(
                db,
                intervals(),
                destination=delivery.Destination("hub", "reader"),
                expected_manifest_sha256=recovery.manifest_digest((checkpoint,)),
            )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            "INSERT INTO uwg_delivery_v2 SELECT hub,receiver,'other',uwgseq,event_sha256 "
            "FROM uwg_delivery_v2",
            "unknown delivery topic",
        ),
        ("UPDATE uwg_board_delivery SET namespace='*'", "invalid board namespace"),
        ("UPDATE uwg_delivery_v2 SET uwgseq=0", "invalid acknowledgement sequence"),
        ("UPDATE uwg_delivery_v2 SET hub=' hub'", "invalid delivery identity"),
        ("UPDATE uwg_delivery_v2 SET uwgseq=2", "does not match journal"),
        ("UPDATE uwg_board_delivery SET hub='other'", "board ahead"),
        ("UPDATE uwg_board_delivery SET receiver='other'", "board ahead"),
    ],
)
def test_receipt_snapshot_rejects_damaged_routes(tmp_path: Path, change: str, reason: str) -> None:
    """A corrupt route cannot disappear from a snapshot or survive a restart."""
    path = tmp_path / "routes.db"
    with open_journal(path, provision=True) as db:
        mark = _append(db, "one")
        dest = delivery.Destination("hub", "seat")
        delivery.record_ack(db, "work.event_published", mark, destination=dest, authenticated=dest)
        with db:
            db.execute(
                "INSERT INTO uwg_board_delivery VALUES ('hub','seat','ABC',1,?)",
                (mark.event_sha256,),
            )
    with closing(sqlite3.connect(path)) as db:
        with db:
            db.execute("PRAGMA ignore_check_constraints=ON")
            db.execute(change)
        with pytest.raises(ValueError, match=reason):
            delivery.capture_positions(db)
    with pytest.raises(ValueError, match=f"{reason}|orphaned journal"), open_journal(path):
        pytest.fail("damaged delivery route accepted")


def test_board_recovery_after_disconnect(service_path: Path) -> None:
    """Require event progress, fresh authority and a receipt on the original connection."""
    import hashlib
    import json
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission
    from ordinantia.jcs import jcs_sha256
    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    with closing(sqlite3.connect(service_path / "index.sqlite")) as index:
        index.execute("CREATE TABLE items(id INTEGER)")
    peer = delivery.SessionIdentity(delivery.Destination("hub", "reader"), "key", "operator")
    items: list[dict[str, object]] = [
        {"id": "ABC-1", "claimable": True, "kind": "task", "severity": "P1"},
        {"id": "DEF-2", "claimable": True, "kind": "task", "severity": "P2"},
    ]
    pins = {str(item["id"]): jcs_sha256(item) for item in items}
    with volume.open(provision=True) as db:
        with db:
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,?,'ready',?)",
                [(uid, uid[:3], digest) for uid, digest in pins.items()],
            )
        first = _append(db, "first")
        raw = capture_restart(db)
    pin = hashlib.sha256(raw).hexdigest()
    deadline = monotonic_ns() + HANG_GUARD_NS
    grant = BoardAdmission("ABC", first, pins, frozenset({"ABC-1"}), deadline)
    sent: list[delivery.DeliveryAttempt] = []
    mode = "normal"

    def current(identity: delivery.SessionIdentity, namespace: str) -> BoardAdmission | None:
        assert identity == peer and namespace == grant.namespace
        return None if mode == "missing" else grant

    def exchange(
        attempt: delivery.DeliveryAttempt, wire: bytes
    ) -> tuple[delivery.SessionIdentity, str, dict[str, object]]:
        nonlocal grant
        with closing(sqlite3.connect(service_path / "uwg.sqlite", timeout=0)) as other:
            other.execute("BEGIN IMMEDIATE")
            other.rollback()
        payload = json.loads(wire)
        assert attempt.payload_sha256 == jcs_sha256(payload)
        if attempt.topic == "work.board_summary":
            sent.append(attempt)
            assert payload["namespace"] == grant.namespace
            assert [record["id"] for record in payload["records"]] == sorted(grant.admitted)
            if mode == "disconnect":
                raise ConnectionError
            if mode == "replace":
                grant = replace(grant)
            if mode == "replay":
                return peer, "session", sent[0].acknowledgement()
        return peer, "wrong" if mode == "nonce" else "session", attempt.acknowledgement()

    def events() -> recovery.NotificationPlan:
        return volume.replay_events(
            raw,
            expected_sha256=pin,
            peer=peer,
            session_nonce="session",
            namespace="ABC",
            timeout_ns=HANG_GUARD_NS,
            exchange=exchange,
        )

    def refresh(scope: str = "ABC", digest: str = pin) -> bool:
        return volume.replay_board(
            raw,
            expected_sha256=digest,
            peer=peer,
            session_nonce="session",
            namespace=scope,
            items=items,
            current=current,
            exchange=exchange,
        )

    with pytest.raises(ValueError, match="invalid board namespace"):
        refresh("*")
    with pytest.raises(ValueError, match="restart pin"):
        refresh(digest="0" * 64)
    with pytest.raises(ValueError, match="event catch-up"):
        refresh()
    assert events().board_refresh == first
    with volume.open() as db:
        second = _append(db, "second")
    with pytest.raises(ValueError, match="event catch-up"):
        refresh()
    assert events().board_refresh == second
    with pytest.raises(ValueError, match="changed board replay grant"):
        refresh()
    grant = replace(grant, mark=second)
    mode = "missing"
    with pytest.raises(ValueError, match="missing"):
        refresh()
    assert not sent
    mode = "disconnect"
    with pytest.raises(ConnectionError):
        refresh()
    for failure, reason in (
        ("nonce", "no matching"),
        ("replace", "permission changed"),
        ("replay", "unexpected acknowledgement body"),
    ):
        mode = failure
        with pytest.raises(ValueError, match=reason):
            refresh()
        assert events().board_refresh == second
    mode = "normal"
    assert refresh()
    assert not refresh()
    assert events().board_refresh is None
    grant = BoardAdmission("DEF", second, pins, frozenset({"DEF-2"}), deadline)
    assert refresh("DEF")
    assert not refresh("DEF")
    assert len(sent) == len({attempt.attempt_id for attempt in sent}) == 6
    with volume.restart(raw, expected_sha256=pin) as db:
        assert delivery.capture_positions(db) == (
            delivery.Position(peer.destination, "work.board_summary", second, "ABC"),
            delivery.Position(peer.destination, "work.board_summary", second, "DEF"),
            delivery.Position(peer.destination, "work.event_published", second),
        )


def test_ranked_listing(service_path: Path) -> None:
    """Walk tied ranks in both filters and fence readers on change or replacement."""
    import hashlib
    from time import monotonic_ns

    from ordinantia.jcs import jcs_sha256
    from ordinantia.listing import ListedItem, ReadGrant, rebuild_index
    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    index = service_path / "index.sqlite"
    index.touch()
    items: list[dict[str, object]] = [
        {"id": f"ABC-{n}", "severity": "P2", "estimate_hours": n % 3 + 1} for n in range(1, 311)
    ]
    items.append(
        {"id": "DEF-1", "severity": "P0", "edges": [{"kind": "depends_on", "target": "ABC-301"}]}
    )
    pins = {str(row["id"]): jcs_sha256(row) for row in items}
    states = {uid: "draft" if n % 4 == 0 else "ready" for n, uid in enumerate(pins)}
    with volume.open(provision=True) as db:
        with db:
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) VALUES (?,?,?,?)",
                [(uid, uid[:3], states[uid], digest) for uid, digest in pins.items()]
                + [("XYZ-2", "XYZ", "draft", "f" * 64)],
            )
        mark = _append(db, "one")
        raw = capture_restart(db)
    pin = hashlib.sha256(raw).hexdigest()
    visible = frozenset(f"ABC-{i}" for i in range(1, 304))
    with pytest.raises(PermissionError, match="derived priority"):
        ReadGrant("ABC", mark, pins, visible, monotonic_ns() + HANG_GUARD_NS)
    grant = ReadGrant(
        "ABC", mark, pins, visible, monotonic_ns() + HANG_GUARD_NS, allow_derived_priority=True
    )
    with rebuild_index(
        volume, raw, expected_sha256=pin, items=items, current=lambda: grant
    ) as reader:
        page = reader.list_items("ABC")
        assert page.mark == mark and len(page.items) == 100 and page.cursor
        assert page.items[0].item_id == "ABC-301" and page.items[0].inherited_band == "P0"
        token = page.cursor
        for state in (None, "ready", "draft", "absent"):
            cursor = None
            seen: list[ListedItem] = []
            while True:
                result = reader.list_items("ABC", state=state, cursor=cursor, limit=17)
                assert len(result.items) <= 17
                seen.extend(result.items)
                cursor = result.cursor
                if cursor is None:
                    break
            expected = {uid for uid in visible if state is None or states[uid] == state}
            assert {row.item_id for row in seen} == expected and len(seen) == len(expected)
            assert seen == sorted(
                seen, key=lambda row: (row.inherited_band, -row.wsjf_score, row.item_id)
            )
            assert all(row.state == states[row.item_id] for row in seen)
        for limit in (0, 101, True):
            with pytest.raises(ValueError, match="limit"):
                reader.list_items("ABC", limit=limit)
        with pytest.raises(ValueError, match="scope"):
            reader.list_items("DEF")
        with pytest.raises(ValueError, match="scope"):
            reader.list_items("ABC", state="")
        with pytest.raises(ValueError, match="malformed"):
            reader.list_items("ABC", cursor="bad")
        with pytest.raises(ValueError, match="unknown"):
            reader.list_items("ABC", cursor=token, state="ready")
        with rebuild_index(
            volume, raw, expected_sha256=pin, items=items, current=lambda: grant
        ) as newer:
            with pytest.raises(ValueError, match="unknown"):
                newer.list_items("ABC", cursor=token)
            with pytest.raises(ValueError, match="snapshot changed"):
                reader.list_items("ABC")
            with volume.open() as writer:
                _append(writer, "two")
            with pytest.raises(ValueError, match="snapshot changed"):
                newer.list_items("ABC")
    with (
        pytest.raises(ValueError, match="stale"),
        rebuild_index(volume, raw, expected_sha256=pin, items=items, current=lambda: grant),
    ):
        pytest.fail("stale watermark accepted")


def test_listing_refusal_and_rollback(service_path: Path) -> None:
    """A failed rebuild cannot erase an older generation or authorise a partial view."""
    import hashlib
    from time import monotonic_ns

    from ordinantia.jcs import jcs_sha256
    from ordinantia.listing import ReadGrant, rebuild_index
    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    index = service_path / "index.sqlite"
    index.touch()
    items: list[dict[str, object]] = [{"id": "ABC-1"}]
    digest = jcs_sha256(items[0])
    with volume.open(provision=True) as db:
        with db:
            db.execute(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES ('ABC-1','ABC','ready',?)",
                (digest,),
            )
        mark = _append(db, "one")
        raw = capture_restart(db)
    pin = hashlib.sha256(raw).hexdigest()
    grant = ReadGrant(
        "ABC", mark, {"ABC-1": digest}, frozenset({"ABC-1"}), monotonic_ns() + HANG_GUARD_NS
    )
    with pytest.raises(ValueError, match="invalid listing grant"):
        replace(grant, visible=frozenset({"DEF-2"}))

    def refuse(reason: str, decision: ReadGrant | None, data: list[dict[str, object]]) -> None:
        with (
            pytest.raises(ValueError, match=reason),
            rebuild_index(volume, raw, expected_sha256=pin, items=data, current=lambda: decision),
        ):
            pytest.fail("unexpected listing")

    refuse("missing listing grant", None, items)
    refuse("inactive", replace(grant, expires_ns=0), items)
    refuse("incomplete", grant, items + items)
    refuse("changed listing", grant, [dict(items[0], definition_sha256="a" * 64)])
    dep: dict[str, object] = dict(items[0], edges=[{"kind": "depends_on", "target": "DEF-2"}])
    refuse("unresolved", replace(grant, definition_pins={"ABC-1": jcs_sha256(dep)}), [dep])
    with rebuild_index(
        volume, raw, expected_sha256=pin, items=items, current=lambda: grant
    ) as reader:
        assert reader.list_items("ABC", limit=1).cursor is None
    decisions = iter([grant, replace(grant)])

    def withdraw() -> ReadGrant:
        return next(decisions, grant) if started else grant

    started = False
    with rebuild_index(volume, raw, expected_sha256=pin, items=items, current=withdraw) as scoped:
        started = True
        with pytest.raises(ValueError, match="inactive"):
            scoped.list_items("ABC")
        with pytest.raises(ValueError, match="retired"):
            scoped.list_items("ABC")
    missing: dict[str, object] = {"id": "ABC-2"}
    refuse(
        "missing listing item",
        replace(
            grant,
            definition_pins={"ABC-1": digest, "ABC-2": jcs_sha256(missing)},
            allow_derived_priority=True,
        ),
        items + [missing],
    )
    with closing(sqlite3.connect(index)) as check:
        assert check.execute("SELECT count(*) FROM uwg_items_index").fetchone() == (2,)
    changed: dict[str, object] = dict(items[0], severity="P1")
    refuse("disagrees", replace(grant, definition_pins={"ABC-1": jcs_sha256(changed)}), [changed])
    with volume.open() as db, db:
        db.execute("UPDATE uwg_items SET namespace='DEF' WHERE item_id='ABC-1'")
    refuse("listing disagrees with journal", grant, items)
    with volume.open() as db, db:
        db.execute("UPDATE uwg_items SET namespace='ABC',state=''")
    refuse("invalid listing row", grant, items)
    with closing(sqlite3.connect(index)) as check:
        check.execute("CREATE TABLE unexpected(x)")
    refuse("incompatible", grant, items)


@pytest.mark.parametrize("namespace", ["A", "AB", "ABCDEFGH", "ABCDEFGHI"])
def test_replay_namespace_limits(service_path: Path, namespace: str) -> None:
    """Reject out-of-range names before reading the pin or opening either database."""
    import hashlib
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission
    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    peer = delivery.SessionIdentity(delivery.Destination("hub", "reader"), "key", "operator")
    sent: list[str] = []

    def exchange(
        attempt: delivery.DeliveryAttempt, wire: bytes
    ) -> tuple[delivery.SessionIdentity, str, dict[str, object]]:
        sent.append(attempt.topic)
        return peer, "session", attempt.acknowledgement()

    def events() -> recovery.NotificationPlan:
        return volume.replay_events(
            raw,
            expected_sha256=pin,
            peer=peer,
            session_nonce="session",
            namespace=namespace,
            exchange=exchange,
            timeout_ns=HANG_GUARD_NS,
        )

    def board() -> bool:
        return volume.replay_board(
            raw,
            expected_sha256=pin,
            peer=peer,
            session_nonce="session",
            namespace=namespace,
            exchange=exchange,
            items=[],
            current=lambda *_: grant,
        )

    raw = b""
    pin = "0" * 64
    grant = None
    if namespace in {"A", "ABCDEFGHI"}:
        with pytest.raises(ValueError, match="invalid board namespace"):
            events()
        with pytest.raises(ValueError, match="invalid board namespace"):
            board()
        assert not sent and not list(service_path.iterdir())
        return
    (service_path / "index.sqlite").touch()
    with volume.open(provision=True) as db:
        mark = _append(db, "one")
        raw = capture_restart(db)
    pin = hashlib.sha256(raw).hexdigest()
    grant = BoardAdmission(namespace, mark, {}, frozenset(), monotonic_ns() + HANG_GUARD_NS)
    assert events().board_refresh == mark
    assert board()
    assert events().board_refresh is None
    assert sent == ["work.event_published", "work.board_summary"]


def test_authenticated_reader_pool(service_path: Path) -> None:
    """Interleave signed seats and replace one grant without resetting another cursor."""
    import asyncio
    import hashlib
    from collections.abc import AsyncIterator
    from time import monotonic_ns
    from typing import Any

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ordinantia.jcs import canonicalise_jcs, jcs_sha256
    from ordinantia.listing import ReaderHost, ReaderPool, ReadGrant, rebuild_pool
    from ordinantia.seats import SeatBinding, registration_scope
    from ordinantia.service import ExecutionService
    from ordinantia.service_store import capture_restart
    from ordinantia.storage import PressureQueue, StorageMonitor

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    index = service_path / "index.sqlite"
    index.touch()
    seats: dict[str, SeatBinding] = {}
    now = datetime(2026, 12, 15, tzinfo=UTC)

    def frame(name: str, **params: object) -> dict[str, object]:
        return dict(
            type="service.forward",
            prefix="work",
            method="list_items",
            token_id="1" * 48,
            identity=dict(bound_name=name, key_source="bundle", pinned_key_id=name),
            connection_tag=name,
            body=dict(key="same", subject="ABC", params=params),
        )

    def join(name: str) -> dict[str, object]:
        key = Ed25519PrivateKey.generate()
        seat = SeatBinding(
            delivery.SessionIdentity(delivery.Destination("hub", name), name, "operator"),
            name,
            "project",
            "vendor",
            "model",
            "host",
            "a" * 64,
            key.public_key().public_bytes_raw(),
        )
        seats[name] = seat
        req = journal.Request(
            name, "reg", "ABC", journal.seat_subject("ABC", name), "work.register_seat", {}
        )
        start, end = "2026-12-15T00:00:00Z", "2026-12-15T01:00:00Z"
        stmt = seat.statement(start, end, registration_scope(req))
        sig = key.sign(canonicalise_jcs(stmt).encode()).hex()
        return dict(
            frame(name),
            method="register_seat",
            body=dict(key="reg", params=dict(issued=start, expires=end, signature=sig)),
        )

    items: list[dict[str, object]] = [{"id": f"ABC-{i}"} for i in range(1, 5)]
    pins = {str(i["id"]): jcs_sha256(i) for i in items}
    replies: list[dict[str, Any]] = []
    selected: ReaderPool | None = None
    managed = ReaderHost(volume)
    switch: list[ReaderPool | None] = []

    def resolve() -> ReaderPool | None:
        return switch.pop(0) if switch else selected or managed()

    allowed = True

    async def send(message: dict[str, object]) -> None:
        assert not db.in_transaction
        if message["type"] == "service.reply":
            assert isinstance(message["body"], dict)
            replies.append(message["body"])

    async def incoming() -> AsyncIterator[dict[str, object]]:
        nonlocal selected, allowed
        yield {"type": "service.registered", "prefix": "work"}
        yield frame("a")
        assert replies[-1] == {"status": "denied"}
        yield join("a")
        yield join("b")
        assert [x["status"] for x in replies[-2:]] == ["fresh", "fresh"]
        yield frame("a")
        assert replies[-1] == {"status": "denied"}
        yield dict(frame("a"), body=dict(key="k", subject="DEF", params={}))
        assert replies[-1] == {"status": "invalid"}
        raw = capture_restart(db)
        mark = recovery.Watermark(
            *db.execute(
                "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
            ).fetchone()
        )
        a, b = seats["a"], seats["b"]
        grant = ReadGrant(
            "ABC",
            mark,
            pins,
            frozenset({"ABC-1", "ABC-2"}),
            monotonic_ns() + HANG_GUARD_NS,
            allow_derived_priority=True,
        )
        grants = {a: grant, b: replace(grant, visible=frozenset({"ABC-3", "ABC-4"}))}
        changes = db.total_changes
        with rebuild_pool(
            volume,
            raw,
            expected_sha256=hashlib.sha256(raw).hexdigest(),
            mark=mark,
            definition_pins=pins,
            items=items,
        ) as pool:
            selected = pool
            with (
                pytest.raises(PermissionError, match="incompatible"),
                pool.attach(a, current=lambda _: None),
            ):
                pytest.fail("unapproved seat attached")
            with pool.attach(a, current=grants.get):
                with (
                    pytest.raises(ValueError, match="already attached"),
                    pool.attach(a, current=grants.get),
                ):
                    pytest.fail("duplicate seat attached")
                yield frame("b")
                assert replies[-1] == {"status": "denied"}
                yield frame("a", limit=1)
                first = replies[-1]["result"]
                assert [i["item_id"] for i in first["items"]] == ["ABC-1"]
                with pool.attach(b, current=grants.get):
                    yield frame("b", cursor=first["cursor"])
                    assert replies[-1] == {"status": "invalid"}
                    malformed: list[dict[str, object]] = [
                        {"limit": True},
                        {"cursor": 1},
                        {"state": []},
                        {"grant": 1},
                    ]
                    for invalid in malformed:
                        yield frame("a", **invalid)
                        assert replies[-1] == {"status": "invalid"}
                    yield frame("b", limit=1, state="ready")
                    other = replies[-1]["result"]
                    assert [i["item_id"] for i in other["items"]] == ["ABC-3"]
                    switch.extend([pool, None])
                    yield frame("a", cursor=first["cursor"])
                    assert replies[-1] == {"status": "denied"} and not switch
                    allowed = False
                    yield frame("a", cursor=first["cursor"])
                    assert replies[-1] == {"status": "denied"}
                    allowed = True
                    yield frame("a", cursor=first["cursor"])
                    assert [i["item_id"] for i in replies[-1]["result"]["items"]] == ["ABC-2"]
                    grants[b] = replace(grants[b])
                    yield frame("b", cursor=other["cursor"], state="ready")
                    assert replies[-1] == {"status": "invalid"}
                with pool.attach(b, current=grants.get):
                    yield frame("b", cursor=other["cursor"], state="ready")
                    assert replies[-1] == {"status": "invalid"}
                    yield frame("a", cursor=first["cursor"])
                    assert replies[-1]["result"]["cursor"] is None
                    assert db.total_changes == changes
                    _append(db, "changed")
                    with (
                        pytest.raises(ValueError, match="stale reader pool"),
                        pool.attach(replace(a), current=grants.get),
                    ):
                        pytest.fail("stale pool admitted reader")
                    yield frame("a")
                    assert replies[-1] == {"status": "invalid"}
                    with closing(sqlite3.connect(index)) as external, external:
                        external.execute("DELETE FROM uwg_items_index")
        selected = None

        def projected() -> int:
            with closing(sqlite3.connect(index)) as observer:
                return int(observer.execute("SELECT count(*) FROM uwg_items_index").fetchone()[0])

        from contextlib import ExitStack

        with ExitStack() as pending, closing(managed):
            revoke = False

            def decision(seat: SeatBinding) -> ReadGrant | None:
                if revoke and seat is b and grants[a] is stable:
                    # The first seat is staged. A second connection must still see no rows.
                    assert projected() == 0
                    grants[a] = replace(grants[a])
                return grants.get(seat)

            def refresh(bindings: tuple[SeatBinding, ...] = (a, b)) -> None:
                managed.refresh(
                    raw,
                    expected_sha256=hashlib.sha256(raw).hexdigest(),
                    mark=mark,
                    definition_pins=pins,
                    items=items,
                    bindings=bindings,
                    current=decision,
                )

            with pytest.raises(ValueError, match="stale listing checkpoint"):
                refresh()
            assert managed() is None
            raw = capture_restart(db)
            mark = recovery.Watermark(
                *db.execute(
                    "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
                ).fetchone()
            )
            grants[a] = replace(grant, mark=mark)
            with pytest.raises(PermissionError, match="incompatible"):
                refresh()
            yield frame("a")
            assert replies[-1] == {"status": "denied"}
            grants[b] = replace(grants[b], mark=mark)
            stable = grants[a]
            revoke = True
            with pytest.raises(ValueError, match="inactive listing grant"):
                refresh()
            assert managed() is None and projected() == 0
            revoke = False
            with rebuild_pool(
                volume,
                raw,
                expected_sha256=hashlib.sha256(raw).hexdigest(),
                mark=mark,
                definition_pins=pins,
                items=items,
            ) as mixed:
                selected = mixed
                with (
                    pytest.raises(PermissionError, match="incompatible"),
                    mixed.attach_group((a, b), current={a: grants[a]}.get),
                ):
                    pytest.fail("partial group admitted")
                assert projected() == 0
                # A failed batch must allow the same seat to immediately retry.
                with ExitStack() as independent:
                    with mixed.attach_group((a,), current=decision):
                        independent.enter_context(mixed.attach(b, current=decision))
                        yield frame("b", limit=1)
                        continuation = replies[-1].copy()["result"]["cursor"]
                        assert continuation and projected() == 8
                    assert projected() == 4
                    yield frame("a")
                    assert replies[-1] == {"status": "denied"}
                    yield frame("b", cursor=continuation)
                    assert [r["item_id"] for r in replies[-1]["result"]["items"]] == ["ABC-4"]
                assert projected() == 0
                selected = None
            refresh((a,))
            active = managed()
            assert active is not None
            pending.enter_context(active.attach(b, current=decision))
            assert projected() == 8
            managed.close()
            assert projected() == 0
            # A delayed detach cannot remove a successor's rows or touch a closed index.
            refresh()
            pending.close()
            assert projected() == 8
            with pytest.raises(ValueError, match="already attached"):
                refresh((a, a))
            assert managed() is None and projected() == 0
            refresh()
            assert projected() == 8
            yield frame("a", limit=1)
            renewed = replies[-1].copy()
            cursor = renewed["result"]["cursor"]
            assert cursor
            yield frame("b")
            assert len(replies[-1]["result"]["items"]) == 2
            refresh()
            yield frame("a", cursor=cursor)
            assert replies[-1] == {"status": "invalid"}
            yield frame("a")
            assert replies[-1]["result"]["uwgseq"] == mark.uwgseq
            managed.close()
            assert projected() == 0
            refresh()
            with closing(sqlite3.connect(index)) as external, external:
                external.execute("DELETE FROM uwg_items_index WHERE item_id='ABC-1'")
            yield frame("a")
            assert replies[-1] == {"status": "invalid"}
        # A changed companion no longer belongs to the retiring generation.
        assert projected() == 6
        yield frame("b")
        assert replies[-1] == {"status": "denied"}

    async def run() -> None:
        nonlocal selected
        monitor = StorageMonitor(
            db,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: volume.measure(db, critical_bytes=1),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )

        def host(enabled: bool) -> ExecutionService:
            return ExecutionService(
                "hub",
                "ABC",
                monitor,
                1000,
                current=seats.get,
                authorize=lambda *_: allowed,
                clock=lambda: now,
                build_policy=lambda *_: None,
                readers=resolve if enabled else None,
            )

        async def disabled() -> AsyncIterator[dict[str, object]]:
            yield {"type": "service.registered", "prefix": "work"}
            yield frame("a")

        await host(True).serve(incoming(), send)
        await host(False).serve(disabled(), send)
        assert replies[-1] == {"status": "denied"}

    with volume.open(provision=True) as db:
        with db:
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,'ABC','ready',?)",
                pins.items(),
            )
        asyncio.run(run())


def test_reader_feed_exact_checkpoints(service_path: Path) -> None:
    """Refuse mixing recent authority with older receipts or event history."""
    import asyncio
    import hashlib
    from collections.abc import AsyncIterator
    from time import monotonic_ns

    from ordinantia.jcs import jcs_sha256
    from ordinantia.listing import ReaderFeed, ReaderPool, ReaderUpdate, ReadGrant
    from ordinantia.seats import SeatBinding
    from ordinantia.service_store import capture_restart

    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    (service_path / "index.sqlite").touch()
    item: dict[str, object] = {"id": "ABC-1"}
    pins = {"ABC-1": jcs_sha256(item)}
    dest = delivery.Destination("hub", "observer")
    binding = SeatBinding(
        delivery.SessionIdentity(dest, "kid", "operator"),
        "conn",
        "project",
        "vendor",
        "model",
        "host",
        "a" * 64,
        b"k" * 32,
    )
    feed = ReaderFeed(volume)

    def update(mark: recovery.Watermark) -> ReaderUpdate:
        raw = capture_restart(db)
        return ReaderUpdate(raw, hashlib.sha256(raw).hexdigest(), mark, pins, [item], (binding,))

    async def exercise() -> None:
        first = _append(db, "first")
        old = update(first)
        with closing(sqlite3.connect(service_path / "index.sqlite")) as index:
            ReaderPool(db, index, first, pins, [item])
        grant = ReadGrant("ABC", first, pins, frozenset(pins), monotonic_ns() + HANG_GUARD_NS)

        owner = asyncio.get_running_loop()
        captured = asyncio.Event()

        def current(seat: SeatBinding) -> ReadGrant | None:
            assert asyncio.get_running_loop() is owner
            captured.set()
            return grant if seat is binding else None

        async def once(value: ReaderUpdate) -> AsyncIterator[ReaderUpdate]:
            yield value

        async def stream() -> AsyncIterator[ReaderUpdate | None]:
            yield old
            assert feed() is not None
            with pytest.raises(RuntimeError, match="already running"):
                await feed.follow(once(old), current=current)
            assert feed() is not None
            yield None
            assert feed() is None
            yield old
            assert feed() is not None
            assert delivery.record_ack(
                db, "work.event_published", first, destination=dest, authenticated=dest
            )
            yield old

        with pytest.raises(ValueError, match="stale listing checkpoint receipts"):
            await feed.follow(stream(), current=current)
        assert feed() is None
        acknowledged = update(first)
        second = _append(db, "second")
        grant = replace(grant, mark=second)
        with pytest.raises(ValueError, match="stale listing checkpoint"):
            await feed.follow(once(replace(acknowledged, mark=second)), current=current)
        assert feed() is None
        latest = update(second)
        with pytest.raises(ValueError, match="stale listing watermark"):
            await feed.follow(once(replace(latest, mark=first)), current=current)
        # A WAL reader may audit committed data while another connection
        # holds the unused writer reservation.
        with db:
            db.execute("BEGIN IMMEDIATE")
            await feed.follow(once(latest), current=current)
        assert feed() is None
        with closing(sqlite3.connect(service_path / "index.sqlite")) as blocker:
            for cancel in (False, True):
                captured.clear()
                blocker.execute("BEGIN IMMEDIATE")
                building = asyncio.create_task(feed.follow(once(latest), current=current))
                await asyncio.wait_for(captured.wait(), HANG_GUARD_SECONDS)
                assert not building.done() and feed() is None
                if cancel:
                    building.cancel()
                    await asyncio.sleep(0)
                    assert not building.done()
                    building.cancel()
                else:
                    grant = replace(grant)
                blocker.rollback()
                if cancel:
                    with pytest.raises(asyncio.CancelledError):
                        await building
                else:
                    with pytest.raises(ValueError, match="inactive listing grant"):
                        await building
                assert feed() is None
                assert blocker.execute("SELECT count(*) FROM uwg_items_index").fetchone() == (0,)
        started = asyncio.Event()

        async def idle() -> AsyncIterator[ReaderUpdate]:
            yield latest
            started.set()
            await asyncio.Event().wait()

        task = asyncio.create_task(feed.follow(idle(), current=current))
        await asyncio.wait_for(started.wait(), HANG_GUARD_SECONDS)
        pool = feed()
        assert pool is not None
        assert pool.page(db, binding, "ABC", {}, lambda: None).items[0].item_id == "ABC-1"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert feed() is None
        with pytest.raises(PermissionError, match="withdrawn reader pool"):
            pool.page(db, binding, "ABC", {}, lambda: None)

    with volume.open(provision=True) as db:
        with db:
            db.execute(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES ('ABC-1','ABC','ready',?)",
                (pins["ABC-1"],),
            )
        asyncio.run(exercise())


@pytest.mark.parametrize("route", ["constructor", "pool", "index"])
def test_reader_generation_handoff(service_path: Path, route: str) -> None:
    """A different writer commits a receipt after startup but before projection."""
    import hashlib
    from contextlib import contextmanager
    from time import monotonic_ns

    from ordinantia.jcs import jcs_sha256
    from ordinantia.listing import ReaderPool, ReadGrant, rebuild_index, rebuild_pool
    from ordinantia.service_store import capture_restart

    dest = delivery.Destination("hub", "receiver")

    class AcknowledgingVolume(ServiceVolume):
        """Perform the real startup and advance delivery before handing off its result."""

        @contextmanager
        def reader_snapshot(
            self,
            raw: bytes,
            *,
            expected_sha256: str,
            check_same_thread: bool = True,
            allow_missing_index: bool = False,
        ) -> Iterator[tuple[sqlite3.Connection, int]]:
            with super().reader_snapshot(
                raw,
                expected_sha256=expected_sha256,
                check_same_thread=check_same_thread,
                allow_missing_index=allow_missing_index,
            ) as snapshot:
                assert delivery.record_ack(
                    writer, "work.event_published", mark, destination=dest, authenticated=dest
                )
                yield snapshot

    volume = AcknowledgingVolume(service_path, service_path, "non_root_persistent", True, True)
    index = service_path / "index.sqlite"
    index.touch()
    item: dict[str, object] = {"id": "ABC-1"}
    pins = {"ABC-1": jcs_sha256(item)}
    with volume.open(provision=True) as writer:
        with writer:
            writer.execute(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES ('ABC-1','ABC','ready',?)",
                (pins["ABC-1"],),
            )
        mark = _append(writer, "one")
        raw = capture_restart(writer)
        pin = hashlib.sha256(raw).hexdigest()
        if route == "constructor":
            with (
                volume.reader_snapshot(raw, expected_sha256=pin) as (db, generation),
                closing(sqlite3.connect(index)) as companion,
                pytest.raises(ValueError, match="stale reader pool"),
            ):
                ReaderPool(db, companion, mark, pins, [item], generation=generation)
        elif route == "pool":
            with (
                pytest.raises(ValueError, match="stale reader pool"),
                rebuild_pool(
                    volume, raw, expected_sha256=pin, mark=mark, definition_pins=pins, items=[item]
                ),
            ):
                pytest.fail("pool accepted superseded delivery state")
        else:
            grant = ReadGrant("ABC", mark, pins, frozenset(pins), monotonic_ns() + HANG_GUARD_NS)
            with (
                pytest.raises(ValueError, match="listing snapshot changed"),
                rebuild_index(
                    volume, raw, expected_sha256=pin, items=[item], current=lambda: grant
                ),
            ):
                pytest.fail("index accepted superseded delivery state")
        assert len(delivery.capture_positions(writer)) == 1
        assert len(list(journal.verified_digests(writer))) == 1


def test_signed_reader_recovery(service_path: Path, tmp_path: Path) -> None:
    """Rebuild from signed namespace commits and withdraw on independent authority loss."""
    import asyncio
    import hashlib
    import json
    from collections.abc import AsyncGenerator, AsyncIterator
    from threading import Event
    from time import monotonic_ns

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ordinantia.crypto import build_key_bundle, sign_hybrid_dsse
    from ordinantia.jcs import jcs_sha256
    from ordinantia.listing import ReaderFeed, ReaderSession, ReadGrant, SignedReaderUpdate
    from ordinantia.seats import SeatBinding
    from ordinantia.service_store import capture_restart
    from ordinantia.work_graph import DOMAIN, Snapshot
    from tests.test_work_graph import definition, publish

    ed = Ed25519PrivateKey.generate()
    pq = MLDSA65PrivateKey.generate()
    key = build_key_bundle("uwg_service", 1, ed.public_key(), pq.public_key())
    graph = {"ABC-1": definition("ABC-1"), "DEF-1": definition("DEF-1", parent="ABC-1")}
    heads = {
        uid[:3]: publish(tmp_path / uid[:3], json.dumps(row).encode(), uid)
        for uid, row in graph.items()
    }
    pins = {uid: str(row["definition_sha256"]) for uid, row in graph.items()}
    source = Snapshot("local", heads, jcs_sha256(graph))
    proof = sign_hybrid_dsse(DOMAIN, source.statement(), key, ed, pq)
    peer = delivery.SessionIdentity(delivery.Destination("local", "reader"), "kid", "operator")
    seat = SeatBinding(peer, "tag", "project", "vendor", "model", "host", "a" * 64, b"k" * 32)
    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    index = service_path / "index.sqlite"
    index.touch()
    with volume.open(provision=True) as db:
        with db:
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,?,'ready',?)",
                [(uid, uid[:3], digest) for uid, digest in pins.items()],
            )
        mark = _append(db, "signed")
        raw = capture_restart(db)
    pin = hashlib.sha256(raw).hexdigest()
    update = SignedReaderUpdate(raw, pin, mark, (seat,), source, proof, key)
    grant = ReadGrant("ABC", mark, pins, frozenset({"ABC-1"}), monotonic_ns() + HANG_GUARD_NS, True)
    feed = ReaderFeed(volume)

    async def exercise() -> None:
        active: SignedReaderUpdate | None = update

        def publication() -> SignedReaderUpdate | None:
            return active

        def current(binding: SeatBinding) -> ReadGrant:
            assert binding is seat
            return grant

        async def stream() -> AsyncIterator[SignedReaderUpdate | None]:
            nonlocal active
            yield update
            pool = feed()
            assert pool is not None
            page = pool.page(writer, seat, "ABC", {}, lambda: None)
            assert [row.item_id for row in page.items] == ["ABC-1"]
            active = replace(update)
            with pytest.raises(ValueError, match="inactive listing grant"):
                pool.page(writer, seat, "ABC", {}, lambda: None)
            yield None
            assert feed() is None

        async def once(value: SignedReaderUpdate) -> AsyncIterator[SignedReaderUpdate]:
            yield value

        await feed.follow_signed(stream(), publication=publication, current=current)
        with pytest.raises(PermissionError, match="withdrawn reader publication"):
            await feed.follow_signed(once(update), publication=publication, current=current)
        for bad, reason in (
            (replace(update, source=replace(source, hub="other")), "hub mismatch"),
            (replace(update, source=replace(source, graph_sha256="0" * 64)), "signature scope"),
        ):
            active = bad
            with pytest.raises(PermissionError, match=reason):
                await feed.follow_signed(once(bad), publication=publication, current=current)
            assert feed() is None

        entered, resume = Event(), Event()

        class PausedSnapshot(Snapshot):
            def check_heads(self) -> None:
                super().check_heads()
                entered.set()
                assert resume.wait(HANG_GUARD_SECONDS)

        paused = replace(update, source=PausedSnapshot(source.hub, heads, source.graph_sha256))
        active = paused
        task = asyncio.create_task(
            feed.follow_signed(once(paused), publication=publication, current=current)
        )
        try:
            async with asyncio.timeout(HANG_GUARD_SECONDS):
                while not entered.is_set():
                    await asyncio.sleep(0.01)
            active = None
            assert feed() is None
        finally:
            resume.set()
        with pytest.raises(PermissionError, match="incompatible reader grant"):
            await task
        assert feed() is None
        active = update
        publish(heads["DEF"].repository, b"{}", "DEF-1")
        with pytest.raises(PermissionError, match="namespace head"):
            await feed.follow_signed(once(update), publication=publication, current=current)
        assert feed() is None

    async def supervise() -> None:
        from ordinantia.service import ExecutionService
        from ordinantia.storage import PressureQueue, StorageMonitor

        other = replace(
            seat, peer=replace(peer, destination=delivery.Destination("elsewhere", "reader"))
        )
        active = update
        errors: list[str] = []
        ready = asyncio.Event()
        stopped = asyncio.Event()

        async def publications() -> AsyncGenerator[SignedReaderUpdate | None, None]:
            nonlocal active
            try:
                yield update
                assert session() is not None
                active = replace(update, expected_sha256="0" * 64)
                yield active
                assert session() is None
                foreign = replace(source, hub="elsewhere")
                active = replace(
                    update,
                    source=foreign,
                    envelope=sign_hybrid_dsse(DOMAIN, foreign.statement(), key, ed, pq),
                    bindings=(other,),
                )
                yield active
                assert session() is None
                yield None
                active = replace(update)
                yield active
                ready.set()
                await asyncio.Event().wait()
            finally:
                stopped.set()

        session = ReaderSession(
            volume,
            publications(),
            publication=lambda: active,
            current=lambda binding: grant if binding is seat or binding is other else None,
            rejected=errors.append,
        )
        monitor = StorageMonitor(
            writer,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: volume.measure(writer, critical_bytes=1),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )
        service = ExecutionService(
            "local",
            "ABC",
            monitor,
            1000,
            current=lambda _: seat,
            authorize=lambda *_: True,
            clock=lambda: datetime.now(UTC),
            build_policy=lambda *_: None,
            readers=session,
        )
        retained = []

        async def frames() -> AsyncIterator[dict[str, object]]:
            yield {"type": "service.registered", "prefix": "work"}
            await asyncio.wait_for(ready.wait(), HANG_GUARD_SECONDS)
            pool = session()
            assert pool is not None
            retained.append(pool)
            assert pool.page(writer, seat, "ABC", {}, lambda: None).items[0].item_id == "ABC-1"

        async def send(frame: dict[str, object]) -> None:
            assert frame["type"] == "service.register"

        assert session() is None
        await service.serve(frames(), send)
        assert stopped.is_set() and session() is None
        assert errors == ["ValueError", "PermissionError"]
        with pytest.raises(PermissionError, match="withdrawn reader pool"):
            retained[0].page(writer, seat, "ABC", {}, lambda: None)
        with pytest.raises(RuntimeError, match="already used"):
            async with session.running("local"):
                pytest.fail("reused reader session")
        with closing(sqlite3.connect(index)) as companion:
            assert companion.execute("SELECT count(*) FROM uwg_items_index").fetchone() == (0,)

        entered, resume = Event(), Event()
        stopped.clear()

        class InterruptibleSnapshot(Snapshot):
            def check_heads(self) -> None:
                super().check_heads()
                entered.set()
                assert resume.wait(HANG_GUARD_SECONDS)
                raise PermissionError("withdrawn while cancelling")

        active = replace(
            update, source=InterruptibleSnapshot(source.hub, heads, source.graph_sha256)
        )

        async def paused() -> AsyncGenerator[SignedReaderUpdate | None, None]:
            try:
                yield active
                pytest.fail("cancelled session resumed publication intake")
            finally:
                stopped.set()

        fresh = ReaderSession(
            volume,
            paused(),
            publication=lambda: active,
            current=lambda _: grant,
            rejected=errors.append,
        )
        async with fresh.running("local"):
            async with asyncio.timeout(HANG_GUARD_SECONDS):
                while not entered.is_set():
                    await asyncio.sleep(0.01)
            asyncio.get_running_loop().call_soon(resume.set)
        assert stopped.is_set() and fresh() is None
        assert errors == ["ValueError", "PermissionError"]

    index.unlink()
    index.touch(mode=0o600)
    with volume.restart(raw, expected_sha256=pin) as writer:
        asyncio.run(supervise())
        asyncio.run(exercise())
        assert capture_restart(writer) == raw


def test_offline_index_operator(service_path: Path, tmp_path: Path) -> None:
    """Restore a private projection from a real signed graph without touching execution state."""
    import hashlib
    import io
    import json
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from time import monotonic, sleep

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ordinantia import cli, index_recovery
    from ordinantia.crypto import build_key_bundle, sign_hybrid_dsse
    from ordinantia.jcs import canonicalise_jcs, jcs_sha256
    from ordinantia.service_store import capture_restart
    from ordinantia.work_graph import DOMAIN, Snapshot
    from tests.test_work_graph import definition, git, publish

    ed = Ed25519PrivateKey.generate()
    pq = MLDSA65PrivateKey.generate()
    key = build_key_bundle("uwg_service", 1, ed.public_key(), pq.public_key())
    graph = {"ABC-1": definition("ABC-1"), "DEF-1": definition("DEF-1", parent="ABC-1")}
    heads = {
        uid[:3]: publish(tmp_path / uid[:3], json.dumps(row).encode(), uid)
        for uid, row in graph.items()
    }
    source = Snapshot("local", heads, jcs_sha256(graph))
    volume = ServiceVolume(service_path, service_path, "non_root_persistent", True, True)
    index = service_path / "index.sqlite"
    index.touch()
    with volume.open(provision=True) as db:
        with db:
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256)"
                "VALUES (?,?,'ready',?)",
                [(uid, uid[:3], row["definition_sha256"]) for uid, row in graph.items()],
            )
        mark = _append(db, "offline")
        raw = capture_restart(db)
    index.unlink()
    checkpoint = service_path / "restart.json"
    checkpoint.write_bytes(raw)
    manifest = service_path / "manifest.json"
    body: journal.Document = dict(
        schema="ordinantia.index-recovery.offline.v1",
        directory=str(service_path),
        checkpoint_sha256=hashlib.sha256(raw).hexdigest(),
        uwgseq=mark.uwgseq,
        event_sha256=mark.event_sha256,
        hub=source.hub,
        graph_sha256=source.graph_sha256,
        namespaces={
            name: dict(repository=str(pin.repository), commit=pin.commit)
            for name, pin in heads.items()
        },
        envelope=sign_hybrid_dsse(DOMAIN, source.statement(), key, ed, pq),
        service_key=key,
        namespace="ABC",
        visible=["ABC-1"],
        allow_derived_priority=True,
    )

    def invoke(
        *, ok: bool = False, wrong: bool = False, pretty: bool = False, **changes: object
    ) -> None:
        data = canonicalise_jcs({**body, **changes}).encode()
        if pretty:
            data = json.dumps(json.loads(data), indent=2).encode()
        manifest.write_bytes(data)
        digest = "0" * 64 if wrong else hashlib.sha256(data).hexdigest()
        out = io.StringIO()
        rc = cli.main(
            [
                "rebuild-index",
                "--json",
                "--manifest",
                str(manifest),
                "--expect-sha256",
                digest,
                "--checkpoint",
                str(checkpoint),
                "--allowed-root",
                str(service_path),
            ],
            stdout=out,
        )
        report = json.loads(out.getvalue())
        assert rc == (0 if ok else 2)
        assert report["status"] == ("ok" if ok else "refused")
        assert "ABC-1" not in out.getvalue() and str(service_path) not in out.getvalue()
        if ok:
            assert report["items"] == 1 and report["manifest_sha256"] == digest

    invoke(wrong=True)
    invoke(pretty=True)
    invoke(schema="ordinantia.index-recovery.offline.v0")
    links = {
        name: dict(repository=str(pin.repository), commit=pin.commit) for name, pin in heads.items()
    }
    approved = heads["ABC"]
    alias = service_path / "alias"
    alias.symlink_to(approved.repository, target_is_directory=True)
    invoke(namespaces={**links, "ABC": {**links["ABC"], "repository": str(alias)}})
    invoke(namespaces={**links, "ABC": {**links["ABC"], "extra": True}})
    invoke(visible=["ABC-1", "ABC-1"])
    invoke(allow_derived_priority="false")
    assert not index.exists()
    invoke(extra=True)
    invoke(namespaces={})
    invoke(namespaces={"ABC": dict(repository=".", commit="a" * 40)})
    invoke(namespaces={"ABC": dict(repository=str(service_path), commit="b" * 40)})
    invoke(visible=[])
    invoke(visible=["DEF-1"])
    invoke(allow_derived_priority=False)
    invoke(envelope=None)
    invoke(uwgseq=True)
    invoke(event_sha256="0" * 64)
    invoke(checkpoint_sha256="0" * 64)
    with volume.exclusive(allow_missing_index=True):
        invoke()
        assert not index.exists()
    orphan = service_path / "index.sqlite-wal"
    orphan.write_bytes(b"retain")
    invoke()
    assert not index.exists() and orphan.read_bytes() == b"retain"
    orphan.unlink()
    invoke(ok=True)
    assert index.stat().st_mode & 0o777 == 0o600
    index.chmod(0o644)
    invoke()
    index.chmod(0o600)
    invoke(ok=True)
    with closing(sqlite3.connect(index)) as companion:
        assert companion.execute(
            "SELECT item_id,filter_state FROM uwg_items_index ORDER BY 2"
        ).fetchall() == [("ABC-1", ""), ("ABC-1", "ready")]
        companion.execute("CREATE TABLE foreign_table(x)")
        invoke()
        assert companion.execute("SELECT count(*) FROM uwg_items_index").fetchone() == (2,)
        companion.execute("DROP TABLE foreign_table")

    # Block the index writer until the real journal transaction has started.
    repo = approved.repository
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    moved = git(repo, "commit-tree", tree, "-p", approved.commit, "-m", "concurrent edit")
    with (
        closing(sqlite3.connect(index)) as lock,
        closing(sqlite3.connect(service_path / "uwg.sqlite", timeout=0)) as probe,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        query = "SELECT * FROM uwg_items_index ORDER BY filter_state"
        prior = lock.execute(query).fetchall()
        lock.execute("BEGIN IMMEDIATE")
        worker = pool.submit(invoke)
        try:
            deadline = monotonic() + HANG_GUARD_SECONDS
            while True:
                assert not worker.done() and monotonic() < deadline
                try:
                    probe.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError as exc:
                    assert exc.sqlite_errorcode == sqlite3.SQLITE_BUSY
                    break
                probe.rollback()
                sleep(0.01)
            git(repo, "update-ref", "HEAD", moved, approved.commit)
        finally:
            lock.rollback()
        try:
            worker.result(timeout=HANG_GUARD_SECONDS)
            assert lock.execute(query).fetchall() == prior
        finally:
            git(repo, "update-ref", "HEAD", approved.commit, moved)
    invoke(ok=True)

    class ReceiptVolume(ServiceVolume):
        @contextmanager
        def reader_snapshot(
            self,
            raw: bytes,
            *,
            expected_sha256: str,
            check_same_thread: bool = True,
            allow_missing_index: bool = False,
        ) -> Iterator[tuple[sqlite3.Connection, int]]:
            with super().reader_snapshot(
                raw,
                expected_sha256=expected_sha256,
                check_same_thread=check_same_thread,
                allow_missing_index=allow_missing_index,
            ) as pair:
                dest = delivery.Destination("local", "worker")
                assert delivery.record_ack(
                    writer, "work.event_published", mark, destination=dest, authenticated=dest
                )
                yield pair

    with volume.restart(raw, expected_sha256=hashlib.sha256(raw).hexdigest()) as writer:
        assert capture_restart(writer) == raw
        concurrent = ReceiptVolume(service_path, service_path, "non_root_persistent", True, True)
        with pytest.raises(ValueError, match="journal changed"):
            index_recovery._recover(body, raw, concurrent)
        invoke()

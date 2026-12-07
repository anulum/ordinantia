# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for D08 r3 non-root WAL-safe SQLite importers and discrepancy reports
"""Verify non-root scratch guard, disk budget, quick_check, WAL+DB digest and schema validity."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
from collections import namedtuple
from pathlib import Path
from typing import cast

import pytest

from ordinantia import importers
from ordinantia.cli import main
from ordinantia.importers import (
    import_namespace_readonly,
    open_readonly_sqlite,
    render_discrepancy_markdown,
    scan_sqlite_tasks_readonly,
    validate_non_root_scratch_root,
)
from ordinantia.schema_validation import validate_instance


def _snapshot_dir(directory: Path) -> list[tuple[str, int, int, str]]:
    """Snapshot every file's name, size, mtime_ns and SHA-256 in ``directory``."""
    rows: list[tuple[str, int, int, str]] = []
    for p in sorted(directory.iterdir()):
        if p.is_file():
            st = p.stat()
            rows.append(
                (p.name, st.st_size, st.st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
            )
    return rows


def _create_sample_sqlite(db_path: Path, *, wal: bool = False, quoted_cols: bool = False) -> None:
    conn = sqlite3.connect(db_path)
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL")
        if quoted_cols:
            conn.execute('CREATE TABLE items ("task id" TEXT, "task ""title""" TEXT)')
            conn.execute("INSERT INTO items VALUES ('IT-1', 'Quoted column item')")
        else:
            conn.execute("CREATE TABLE tasks (id TEXT, title TEXT, status TEXT)")
            conn.execute(
                "INSERT INTO tasks VALUES ('ALPHA-1', 'Migrate parser', 'ready'), "
                "('ALPHA-9', 'Hub only item Bearer secret_token_1234567890', 'claimed')"
            )
        conn.commit()
    finally:
        conn.close()


def test_non_root_scratch_disk_budget_torn_copy_and_quick_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce Owner non-root scratch rule, disk budget, torn-copy guard and quick_check."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    assert validate_non_root_scratch_root(scratch) == scratch.resolve()

    # Refuses missing dir, system temp and OS root filesystem
    with pytest.raises(ValueError, match="existing directory"):
        validate_non_root_scratch_root(tmp_path / "no_such_scratch")
    with pytest.raises(ValueError, match="system temp"):
        validate_non_root_scratch_root(Path("/tmp"))  # noqa: S108
    with pytest.raises(ValueError, match="OS root filesystem"):
        validate_non_root_scratch_root(Path("/"))

    # Invalid ratio and missing DB fail closed
    wal_dir = tmp_path / "wal_clean"
    wal_dir.mkdir()
    wal_db = wal_dir / "wal.db"
    _create_sample_sqlite(wal_db, wal=True)
    with (
        pytest.raises(ValueError, match="allocatable_ratio"),
        open_readonly_sqlite(wal_db, scratch_root=scratch, allocatable_ratio=0.0),
    ):
        pass  # pragma: no cover
    with (
        pytest.raises(FileNotFoundError),
        open_readonly_sqlite(tmp_path / "missing.db", scratch_root=scratch),
    ):
        pass  # pragma: no cover

    # Disk space availability check refuses copy exceeding free * allocatable_ratio
    usage_cls = namedtuple("usage_cls", ["total", "used", "free"])
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage_cls(100, 90, 10))
    with (
        pytest.raises(OSError, match="allocatable free space"),
        open_readonly_sqlite(wal_db, scratch_root=scratch, allocatable_ratio=0.5),
    ):
        pass  # pragma: no cover
    monkeypatch.undo()

    # Torn mid-checkpoint copy detected when source mtime/size changes during copy
    calls = 0
    real_snap = importers._snapshot_source_meta

    def _torn_snap(paths: list[Path]) -> list[tuple[Path, int, int]]:
        nonlocal calls
        calls += 1
        snap = real_snap(paths)
        return snap if calls == 1 else [(p, sz + 1, mt) for p, sz, mt in snap]

    monkeypatch.setattr(importers, "_snapshot_source_meta", _torn_snap)
    with (
        pytest.raises(RuntimeError, match="torn checkpoint"),
        open_readonly_sqlite(wal_db, scratch_root=scratch),
    ):
        pass  # pragma: no cover
    monkeypatch.undo()

    # Corrupted copy failing PRAGMA quick_check is refused
    class _FakeCursor:
        def fetchone(self) -> tuple[str]:
            return ("corrupt page 1",)

    class _FakeConn:
        def execute(self, sql: str) -> _FakeCursor:
            assert "PRAGMA" in sql
            return _FakeCursor()

        def close(self) -> None:
            return None

    monkeypatch.setattr(sqlite3, "connect", lambda *_a, **_kw: _FakeConn())
    with (
        pytest.raises(RuntimeError, match="quick_check"),
        open_readonly_sqlite(wal_db, scratch_root=scratch),
    ):
        pass  # pragma: no cover
    monkeypatch.undo()

    # Checkpointed WAL-mode DB in writable dir: zero side files created and copy placed in scratch
    snap_before = _snapshot_dir(wal_dir)
    with open_readonly_sqlite(wal_db, scratch_root=scratch) as conn:
        db_file = Path(conn.execute("PRAGMA database_list").fetchone()[2])
        assert db_file.is_relative_to(scratch.resolve())
        assert os.stat(db_file).st_dev != os.stat("/").st_dev
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("INSERT INTO tasks VALUES ('X', 'mutate', 'ready')")
    assert _snapshot_dir(wal_dir) == snap_before

    # Live uncheckpointed WAL: WAL-only insert changes db+wal digest and leaves dir untouched
    live_dir = tmp_path / "wal_live"
    live_dir.mkdir()
    live_db = live_dir / "live.db"
    writer = sqlite3.connect(live_db)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE tasks (id TEXT, title TEXT, status TEXT)")
        writer.execute("INSERT INTO tasks VALUES ('WAL-1', 'First row', 'ready')")
        writer.commit()
        snap_1 = _snapshot_dir(live_dir)
        cands_1, digest_1, _ = scan_sqlite_tasks_readonly(live_db, scratch_root=scratch)
        assert [c.legacy_id for c in cands_1] == ["WAL-1"]
        assert _snapshot_dir(live_dir) == snap_1

        writer.execute("INSERT INTO tasks VALUES ('WAL-2', 'WAL-only second row', 'ready')")
        writer.commit()
        cands_2, digest_2, _ = scan_sqlite_tasks_readonly(live_db, scratch_root=scratch)
        assert [c.legacy_id for c in cands_2] == ["WAL-1", "WAL-2"]
        assert digest_2 != digest_1
    finally:
        writer.close()

    # Quoted SQL identifiers and empty DB without known tables
    db_quoted = tmp_path / "quoted.db"
    _create_sample_sqlite(db_quoted, quoted_cols=True)
    cands_q, _, _ = scan_sqlite_tasks_readonly(db_quoted, scratch_root=scratch)
    assert cands_q[0].legacy_id == "IT-1"
    assert cands_q[0].title == "Quoted column item"

    db_empty = tmp_path / "empty.db"
    sqlite3.connect(db_empty).close()
    cands_empty, _, _ = scan_sqlite_tasks_readonly(db_empty, scratch_root=scratch)
    assert cands_empty == []


def test_readonly_import_scopes_auto_ids_and_cli_enforces_scratch_root(tmp_path: Path) -> None:
    """Path-scoped MD-<8-hex>-#### IDs avoid false duplicates; CLI enforces explicit scratch."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    plan1 = tmp_path / "GROUP_TODO.md"
    plan1.write_text(
        "# Plan\n"
        "- [ ] ALPHA-1 Implement parser without patient_id leak\n"
        "- [x] Complete baseline setup\n"
        "| ID | Title |\n"
        "| ALPHA-1 | Duplicate explicit legacy ID row |\n"
        "| ALPHA-2 | Secondary work item |\n",
        encoding="utf-8",
    )
    plan2 = tmp_path / "PLAN_EXTRA.md"
    plan2.write_text("- [ ] Unlabelled checkbox in second file\n", encoding="utf-8")

    todo_dir = tmp_path / "repo" / "docs" / "internal"
    todo_dir.mkdir(parents=True)
    untracked = todo_dir / "TODO.md"
    untracked.write_text(
        "- [ ] ALPHA-3 Local note with ghp_1234567890abcdefghij123456\n"
        "- [ ] Another unlabelled checkbox in untracked TODO\n",
        encoding="utf-8",
    )
    db_dir = tmp_path / "db_dir"
    db_dir.mkdir()
    db = db_dir / "hub.db"
    _create_sample_sqlite(db, wal=True)
    snap_db_dir = _snapshot_dir(db_dir)

    # SQLite import without explicit scratch_root is refused fail-closed
    with pytest.raises(ValueError, match="scratch_root"):
        import_namespace_readonly("ALPHA", sqlite_db_path=db)

    changeset, report = import_namespace_readonly(
        "ALPHA",
        planning_files=[plan1, plan2, tmp_path / "nonexistent.md"],
        untracked_todo_files=[untracked, tmp_path / "missing_todo.md"],
        sqlite_db_path=db,
        scratch_root=scratch,
        base_root=tmp_path,
    )
    assert validate_instance("plan_changeset.v1", changeset) == ()
    assert report["zero_automatic_deletion"] is True
    assert report["requires_manager_agree"] is True
    assert report["duplicate_legacy_ids"] == ["ALPHA-1"]
    assert report["redactions_applied"] == 3
    assert report["sqlite_only_ids"] == ["ALPHA-9"]
    assert _snapshot_dir(db_dir) == snap_db_dir

    patches = cast(list[dict[str, object]], changeset["patches"])
    auto_ids = [
        str(cast(dict[str, object], p["value"])["legacy_id"])
        for p in patches
        if cast(dict[str, object], p["value"])["is_auto_id"] is True
    ]
    assert len(auto_ids) == 3 and len(set(auto_ids)) == 3
    assert all(aid.startswith("MD-") and len(aid) == 16 for aid in auto_ids)

    assert "Zero Automatic Deletion" in render_discrepancy_markdown(report)
    empty_cs, empty_rep = import_namespace_readonly("BETA", base_root=tmp_path / "other_root")
    assert validate_instance("plan_changeset.v1", empty_cs) == ()
    assert "None discovered" in render_discrepancy_markdown(empty_rep)

    cs_out, _ = import_namespace_readonly("BETA", planning_files=[plan1], base_root=todo_dir)
    assert "GROUP_TODO.md" in cast(dict[str, object], cs_out["base_definitions"])

    # CLI refuses SQLite import without --scratch-root (exit 2) and passes with explicit scratch
    out_ref = io.StringIO()
    assert (
        main(
            ["import-scan", "--namespace", "ALPHA", "--sqlite-db", str(db), "--json"],
            stdout=out_ref,
        )
        == 2
    )
    assert json.loads(out_ref.getvalue())["status"] == "refused"

    out_ok = io.StringIO()
    assert (
        main(
            [
                "import-scan",
                "--namespace",
                "ALPHA",
                "--planning-file",
                str(plan1),
                "--untracked-todo",
                str(untracked),
                "--sqlite-db",
                str(db),
                "--scratch-root",
                str(scratch),
                "--json",
            ],
            stdout=out_ok,
        )
        == 0
    )
    assert json.loads(out_ok.getvalue())["status"] == "ok"
    assert _snapshot_dir(db_dir) == snap_db_dir

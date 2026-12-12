# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for D08 r4 allowlisted non-root WAL-safe SQLite importers
"""Verify scratch allowlist, statfs tmpfs guard, bounded torn-copy retry and WAL+DB digest."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
from collections import namedtuple
from pathlib import Path
from typing import cast

import pytest

from ordinantia import importers
from ordinantia.cli import main
from ordinantia.importers import (
    RAMFS_MAGIC,
    TMPFS_MAGIC,
    import_namespace_readonly,
    open_readonly_sqlite,
    render_discrepancy_markdown,
    scan_sqlite_tasks_readonly,
    validate_non_root_scratch_root,
)
from ordinantia.schema_validation import validate_instance

_EXT4_MAGIC = 0xEF53


def _fake_persistent_fs(_path: Path) -> int:
    return _EXT4_MAGIC


def _create_sample_sqlite(db_path: Path, *, wal: bool = False, quoted_cols: bool = False) -> None:
    conn = sqlite3.connect(db_path)
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL")
        if quoted_cols:
            conn.execute('CREATE TABLE items ("item id" TEXT, "item ""title""" TEXT)')
            conn.execute('INSERT INTO items VALUES ("IT-1", "Quoted column item")')
        else:
            conn.execute("CREATE TABLE tasks (id TEXT, title TEXT, status TEXT)")
            conn.execute("INSERT INTO tasks VALUES ('ALPHA-9', 'SQLite-only task', 'ready')")
        conn.commit()
    finally:
        conn.close()


def _snapshot_dir(directory: Path) -> dict[str, tuple[int, int, str]]:
    snap: dict[str, tuple[int, int, str]] = {}
    for p in sorted(directory.iterdir()):
        if p.is_file():
            st = p.stat()
            snap[p.name] = (st.st_size, st.st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
    return snap


def test_real_env_scratch_allowlist_root_temp_and_tmpfs_refusals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real OS probes refuse /, /tmp, /var/tmp, /dev/shm, empty allowlist and unlisted paths."""
    assert importers._detect_fs_type(Path(os.sep)) > 0
    with pytest.raises(OSError):
        importers._detect_fs_type(tmp_path / "nonexistent_statfs_probe")

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    other = tmp_path / "other_volume"
    other.mkdir()

    # Missing dir, empty allowlist and unlisted scratch root fail closed
    with pytest.raises(ValueError, match="existing directory"):
        validate_non_root_scratch_root(
            tmp_path / "no_such_scratch",
            allowed_scratch_roots=(tmp_path,),
        )
    with pytest.raises(ValueError, match="non-empty allowed_scratch_roots"):
        validate_non_root_scratch_root(scratch, allowed_scratch_roots=())
    with pytest.raises(ValueError, match="not under configured allowlist"):
        validate_non_root_scratch_root(scratch, allowed_scratch_roots=(other,))

    # Even if in the allowlist, real /tmp, /var/tmp, default temp, / and /dev/shm fail closed
    sys_tmp = Path(os.sep, "tmp")
    sys_var_tmp = Path(os.sep, "var", "tmp")
    with pytest.raises(ValueError, match="system temp"):
        validate_non_root_scratch_root(sys_tmp, allowed_scratch_roots=(sys_tmp,))
    with pytest.raises(ValueError, match="system temp"):
        validate_non_root_scratch_root(sys_var_tmp, allowed_scratch_roots=(sys_var_tmp,))
    for env_var in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.delenv(env_var, raising=False)
    default_tmp = Path(tempfile.gettempdir())
    with pytest.raises(ValueError, match="system temp"):
        validate_non_root_scratch_root(default_tmp, allowed_scratch_roots=(default_tmp,))
    monkeypatch.setenv("TMPDIR", str(scratch))
    assert importers._system_temp_roots() == (sys_tmp, sys_var_tmp)
    monkeypatch.undo()

    os_root = Path(os.sep)
    with pytest.raises(ValueError, match="OS root filesystem"):
        validate_non_root_scratch_root(os_root, allowed_scratch_roots=(os_root,))

    dev_shm = Path(os.sep, "dev", "shm")
    assert dev_shm.is_dir()
    with pytest.raises(ValueError, match="RAM-backed tmpfs/ramfs"):
        validate_non_root_scratch_root(dev_shm, allowed_scratch_roots=(dev_shm,))

    # Synthetic RAMFS_MAGIC and TMPFS_MAGIC checks also work via injectable fs_type_getter
    for ram_magic in (TMPFS_MAGIC, RAMFS_MAGIC):

        def _ram_probe(_path: Path, magic: int = ram_magic) -> int:
            return magic

        with pytest.raises(ValueError, match="RAM-backed tmpfs/ramfs"):
            validate_non_root_scratch_root(
                scratch,
                allowed_scratch_roots=(scratch,),
                system_temp_roots=(),
                root_device=-1,
                fs_type_getter=_ram_probe,
            )


def test_host_independent_sqlite_copy_budget_retry_quick_check_and_wal_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Host-independent tests pass under any pytest basetemp (including default /tmp on CI)."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    assert (
        validate_non_root_scratch_root(
            scratch,
            allowed_scratch_roots=(scratch,),
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        )
        == scratch.resolve()
    )

    wal_dir = tmp_path / "wal_clean"
    wal_dir.mkdir()
    wal_db = wal_dir / "wal.db"
    _create_sample_sqlite(wal_db, wal=True)

    # Invalid ratio, invalid max_copy_attempts and missing DB fail closed
    with (
        pytest.raises(ValueError, match="allocatable_ratio"),
        open_readonly_sqlite(
            wal_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            allocatable_ratio=0.0,
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        ),
    ):
        pass
    with (
        pytest.raises(ValueError, match="max_copy_attempts"),
        open_readonly_sqlite(
            wal_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            max_copy_attempts=0,
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        ),
    ):
        pass
    with (
        pytest.raises(FileNotFoundError),
        open_readonly_sqlite(
            tmp_path / "missing.db",
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        ),
    ):
        pass

    # Disk space availability check refuses copy exceeding free * allocatable_ratio
    usage_cls = namedtuple("usage_cls", ["total", "used", "free"])
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage_cls(100, 90, 10))
    with (
        pytest.raises(OSError, match="allocatable free space"),
        open_readonly_sqlite(
            wal_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            allocatable_ratio=0.5,
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        ),
    ):
        pass
    monkeypatch.undo()

    # N2 bounded retry: transient tear on attempt 1 recovers and succeeds on attempt 2
    transient_calls = 0
    real_snap = importers._snapshot_source_meta

    def _transient_torn_snap(paths: list[Path]) -> list[tuple[Path, int, int]]:
        nonlocal transient_calls
        transient_calls += 1
        snap = real_snap(paths)
        return [(p, sz + 1, mt) for p, sz, mt in snap] if transient_calls == 2 else snap

    monkeypatch.setattr(importers, "_snapshot_source_meta", _transient_torn_snap)
    with open_readonly_sqlite(
        wal_db,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
        max_copy_attempts=3,
        system_temp_roots=(),
        root_device=-1,
        fs_type_getter=_fake_persistent_fs,
    ) as conn_retry:
        assert conn_retry.execute("SELECT COUNT(*) FROM tasks").fetchone() == (1,)
    assert transient_calls == 4
    monkeypatch.undo()

    # Persistent tear across all 3 attempts fails closed with RuntimeError
    persistent_calls = 0

    def _persistent_torn_snap(paths: list[Path]) -> list[tuple[Path, int, int]]:
        nonlocal persistent_calls
        persistent_calls += 1
        snap = real_snap(paths)
        return snap if persistent_calls % 2 == 1 else [(p, sz + 1, mt) for p, sz, mt in snap]

    monkeypatch.setattr(importers, "_snapshot_source_meta", _persistent_torn_snap)
    with (
        pytest.raises(RuntimeError, match="after 3 attempts"),
        open_readonly_sqlite(
            wal_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            max_copy_attempts=3,
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        ),
    ):
        pass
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
        open_readonly_sqlite(
            wal_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        ),
    ):
        pass
    monkeypatch.undo()

    # Checkpointed WAL DB: zero source mutation, copy sits under scratch, no -shm copied
    snap_before = _snapshot_dir(wal_dir)
    with open_readonly_sqlite(
        wal_db,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
        system_temp_roots=(),
        root_device=-1,
        fs_type_getter=_fake_persistent_fs,
    ) as conn:
        db_file = Path(conn.execute("PRAGMA database_list").fetchone()[2])
        assert db_file.is_relative_to(scratch.resolve())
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
        cands_1, digest_1, _ = scan_sqlite_tasks_readonly(
            live_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        )
        assert [c.legacy_id for c in cands_1] == ["WAL-1"]
        assert _snapshot_dir(live_dir) == snap_1

        writer.execute("INSERT INTO tasks VALUES ('WAL-2', 'WAL-only second row', 'ready')")
        writer.commit()
        cands_2, digest_2, _ = scan_sqlite_tasks_readonly(
            live_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            system_temp_roots=(),
            root_device=-1,
            fs_type_getter=_fake_persistent_fs,
        )
        assert [c.legacy_id for c in cands_2] == ["WAL-1", "WAL-2"]
        assert digest_2 != digest_1
    finally:
        writer.close()

    # Quoted SQL identifiers and empty DB without known tables
    db_quoted = tmp_path / "quoted.db"
    _create_sample_sqlite(db_quoted, quoted_cols=True)
    cands_q, _, _ = scan_sqlite_tasks_readonly(
        db_quoted,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
        system_temp_roots=(),
        root_device=-1,
        fs_type_getter=_fake_persistent_fs,
    )
    assert cands_q[0].legacy_id == "IT-1"
    assert cands_q[0].title == "Quoted column item"

    db_empty = tmp_path / "empty.db"
    sqlite3.connect(db_empty).close()
    cands_empty, _, _ = scan_sqlite_tasks_readonly(
        db_empty,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
        system_temp_roots=(),
        root_device=-1,
        fs_type_getter=_fake_persistent_fs,
    )
    assert cands_empty == []


def test_readonly_import_scopes_auto_ids_and_cli_enforces_allowlist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Path-scoped MD-<8-hex>-#### IDs avoid false duplicates; CLI enforces scratch allowlist."""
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

    # SQLite import without explicit scratch_root or allowlist fails closed
    with pytest.raises(ValueError, match="scratch_root"):
        import_namespace_readonly("ALPHA", sqlite_db_path=db)

    changeset, report = import_namespace_readonly(
        "ALPHA",
        planning_files=[plan1, plan2, tmp_path / "nonexistent.md"],
        untracked_todo_files=[untracked, tmp_path / "missing_todo.md"],
        sqlite_db_path=db,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
        system_temp_roots=(),
        root_device=-1,
        fs_type_getter=_fake_persistent_fs,
        base_root=tmp_path,
    )
    assert validate_instance("plan_changeset.v1", changeset) == ()
    assert report["zero_automatic_deletion"] is True
    assert report["requires_manager_agree"] is True
    assert report["duplicate_legacy_ids"] == ["ALPHA-1"]
    assert report["redactions_applied"] == 2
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
    rel_cs, _ = import_namespace_readonly(
        "BETA",
        planning_files=[plan2],
        base_root=tmp_path / "other_root",
    )
    assert validate_instance("plan_changeset.v1", rel_cs) == ()
    empty_cs, empty_rep = import_namespace_readonly("BETA", base_root=tmp_path / "other_root")
    assert validate_instance("plan_changeset.v1", empty_cs) == ()
    assert "None discovered" in render_discrepancy_markdown(empty_rep)

    # Real un-mocked CLI refusals: missing scratch_root, missing allowlist, and /dev/shm tmpfs
    monkeypatch.delenv("ORDINANTIA_ALLOWED_SCRATCH_ROOTS", raising=False)
    for bad_args in (
        ["import-scan", "--namespace", "ALPHA", "--sqlite-db", str(db), "--json"],
        [
            "import-scan",
            "--namespace",
            "ALPHA",
            "--sqlite-db",
            str(db),
            "--scratch-root",
            str(scratch),
            "--json",
        ],
        [
            "import-scan",
            "--namespace",
            "ALPHA",
            "--sqlite-db",
            str(db),
            "--scratch-root",
            str(Path(os.sep, "dev", "shm")),
            "--allowed-scratch-root",
            str(Path(os.sep, "dev", "shm")),
            "--json",
        ],
    ):
        out_ref = io.StringIO()
        assert main(bad_args, stdout=out_ref) == 2
        assert json.loads(out_ref.getvalue())["status"] == "refused"

    # Host-independent CLI success via explicit --allowed-scratch-root and env allowlist fallback
    monkeypatch.setattr(importers, "_system_temp_roots", lambda: ())
    monkeypatch.setattr(importers, "_os_root_device", lambda: -1)
    monkeypatch.setattr(importers, "_detect_fs_type", _fake_persistent_fs)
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
                "--allowed-scratch-root",
                str(scratch),
                "--json",
            ],
            stdout=out_ok,
        )
        == 0
    )
    assert json.loads(out_ok.getvalue())["status"] == "ok"

    monkeypatch.setenv("ORDINANTIA_ALLOWED_SCRATCH_ROOTS", str(scratch))
    out_env = io.StringIO()
    assert (
        main(
            [
                "import-scan",
                "--namespace",
                "ALPHA",
                "--sqlite-db",
                str(db),
                "--scratch-root",
                str(scratch),
                "--json",
            ],
            stdout=out_env,
        )
        == 0
    )
    assert json.loads(out_env.getvalue())["status"] == "ok"
    assert _snapshot_dir(db_dir) == snap_db_dir


def test_readonly_invariant_and_schema_validation_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mid-scan file mutation and schema-invalid namespaces both fail closed."""
    md = tmp_path / "mutated.md"
    md.write_text("- [ ] ALPHA-1 initial line\n", encoding="utf-8")
    real_redact = importers.redact_sensitive_text

    def _mutating_redact(text: str) -> tuple[str, int]:
        md.write_text("- [ ] ALPHA-1 mutated during read\n", encoding="utf-8")
        return real_redact(text)

    monkeypatch.setattr(importers, "redact_sensitive_text", _mutating_redact)
    with pytest.raises(RuntimeError, match="read-only invariant broken"):
        importers.scan_markdown_file_readonly(md, display_path="mutated.md", tracked=True)
    monkeypatch.undo()

    clean_md = tmp_path / "valid.md"
    clean_md.write_text("- [ ] ALPHA-2 valid item\n", encoding="utf-8")
    with pytest.raises(ValueError):
        import_namespace_readonly("invalid-lowercase-ns", planning_files=[clean_md])


@pytest.mark.parametrize("table", ["work_items", "Work_Items"])
def test_sqlite_reads_named_fields_in_sqlite_identifier_order(tmp_path: Path, table: str) -> None:
    """Match SQLite's ASCII case rules without importing an unrelated column."""
    db = tmp_path / "input.db"
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            f'CREATE TABLE "{table}" (other TEXT, "Title" TEXT, "ID" TEXT, "State" TEXT, '
            "label TEXT GENERATED ALWAYS AS (other || ' combined') VIRTUAL)"
        )
        conn.executemany(
            "INSERT INTO work_items VALUES (?, ?, ?, ?)",
            [("unrelated", "First", "W1", "held"), ("ignored", "Second", "W2", "done")],
        )
        # Invalid UTF-8 would fail decoding if an unrequested column reached Python.
        conn.execute("UPDATE work_items SET other=CAST(X'ff' AS TEXT)")
        with pytest.raises(sqlite3.OperationalError, match="decode"):
            conn.execute("SELECT other FROM work_items").fetchone()
        conn.commit()
    finally:
        conn.close()
    before = db.read_bytes()
    result, digest, redactions = scan_sqlite_tasks_readonly(
        db,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
        system_temp_roots=(),
        root_device=-1,
        fs_type_getter=_fake_persistent_fs,
    )
    assert [(r.legacy_id, r.title, r.state) for r in result] == [
        ("W1", "First", "held"),
        ("W2", "Second", "done"),
    ]
    assert db.read_bytes() == before
    assert redactions == 0 and all(r.source_sha256 == digest for r in result)

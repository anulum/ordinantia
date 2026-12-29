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
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, closing
from pathlib import Path
from typing import cast

import pytest

from ordinantia import __version__, importers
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
from tests.hang_guard import HANG_GUARD_SECONDS
from tests.test_service_store import volume_root


@pytest.fixture(name="scratch")
def _scratch_directory() -> Iterator[Path]:
    """Keep SQLite copies on the same validated volume as the restart tests."""
    root = volume_root()
    root = validate_non_root_scratch_root(root, allowed_scratch_roots=(root,))
    with tempfile.TemporaryDirectory(dir=root, prefix=".ordinantia-import-") as folder:
        path = Path(folder)
        yield path
        assert not list(path.iterdir())


def _run_reader(code: str, *args: str) -> None:
    """Keep the audit callback and the selected package in one disposable interpreter."""
    root = Path(__file__).resolve().parents[1]
    subprocess.run(
        [sys.executable, "-B", "-c", code, *args],
        cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "src")},
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )


def _observe_replacement(source: Path, trigger: Path, cli_args: list[str]) -> None:
    """Change one real file between the scanner's first and final reads."""
    at_read = 2 if source == trigger else 1
    reads = 0

    def replace_before_read(event: str, args: tuple[object, ...]) -> None:
        nonlocal reads
        if event == "open" and args[0] == str(trigger):
            reads += 1
            if reads == at_read:
                source.with_suffix(".next").replace(source)

    # The callback belongs to this child alone. Let CPython trace it too.
    vars(replace_before_read)["__cantrace__"] = True
    sys.addaudithook(replace_before_read)
    if cli_args:
        output = io.StringIO()
        status = main(cli_args, stdout=output)
        assert status == 2
        refusal = json.loads(output.getvalue())
        assert refusal["error"] == "evidence changed during scan"
        assert "changeset" not in refusal
    elif source != trigger:
        with pytest.raises(RuntimeError, match="planning source changed during scan"):
            import_namespace_readonly("LAB", planning_files=[source, trigger])
    elif source.suffix == ".tsv":
        with pytest.raises(RuntimeError, match="read-only invariant broken"):
            import_namespace_readonly("LAB", planning_files=[source])
    else:
        with pytest.raises(RuntimeError, match="read-only invariant broken"):
            importers.scan_markdown_file_readonly(source, display_path=source.name, tracked=True)
    assert reads >= at_read


def _change_during_scan(source: Path, trigger: Path, replacement: bytes, *cli_args: str) -> None:
    """Use a single scan and require an observable change at the selected open."""
    assert source.read_bytes() != replacement
    source.with_suffix(".next").write_bytes(replacement)
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from tests.test_importers import _observe_replacement\n"
        "_observe_replacement(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:])"
    )
    _run_reader(code, str(source), str(trigger), *cli_args)
    assert source.read_bytes() == replacement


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


def _observe_default_temp(directory: Path, variable: str) -> None:
    """In a disposable interpreter, check a configured folder and its cached default."""
    assert Path(importers.__file__).resolve() == Path.cwd() / "src/ordinantia/importers.py"
    assert Path(__file__).resolve() == Path.cwd() / "tests/test_importers.py"
    default = Path(tempfile.gettempdir()).resolve()
    assert default == directory
    assert importers._system_temp_roots() == (Path(os.sep, "tmp"), Path(os.sep, "var", "tmp"))
    allowed = validate_non_root_scratch_root(default, allowed_scratch_roots=(directory.parent,))

    # The interpreter chose an approved directory. Keep its cached choice when
    # this child drops the variable, so no probe writes to a system directory.
    value = os.environ.pop(variable)
    assert value == str(directory)
    assert Path(tempfile.gettempdir()).resolve() == default
    with pytest.raises(ValueError) as refusal:
        validate_non_root_scratch_root(default, allowed_scratch_roots=(directory,))
    print(json.dumps([variable, str(allowed), str(refusal.value)]))


def test_real_env_scratch_allowlist_root_temp_and_tmpfs_refusals(
    tmp_path: Path,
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
    variables = ("TMPDIR", "TEMP", "TMP")
    previous = {key: os.environ.get(key) for key in variables}
    # Only forward the test instrumentation, never the caller's full environment.
    tracing = ("COVERAGE_PROCESS_CONFIG", "COVERAGE_PROCESS_START", "COVERAGE_FILE")
    child = {key: value for key, value in os.environ.items() if key in tracing}
    child["PYTHONNOUSERSITE"] = "1"
    project = Path(__file__).resolve().parents[1]
    child["PYTHONPATH"] = os.pathsep.join((str(project / "src"), str(project)))
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from tests.test_importers import _observe_default_temp\n"
        "_observe_default_temp(Path(sys.argv[1]), sys.argv[2])\n"
    )
    root = volume_root()
    root = validate_non_root_scratch_root(root, allowed_scratch_roots=(root,))
    with tempfile.TemporaryDirectory(dir=root, prefix=".ordinantia-roots-") as folder:
        directory = Path(folder)
        for variable in variables:
            result = subprocess.run(
                [sys.executable, "-B", "-P", "-c", code, folder, variable],
                cwd=project,
                env={**child, variable: folder},
                capture_output=True,
                text=True,
                check=False,
                timeout=HANG_GUARD_SECONDS,
            )
            assert result.returncode == 0, (result.stdout, result.stderr)
            assert result.stderr == ""
            assert json.loads(result.stdout) == [
                variable,
                folder,
                f"D08 scratch_root must not resolve under system temp: {folder}",
            ]
            assert not list(directory.iterdir())
            assert previous == {key: os.environ.get(key) for key in variables}
    assert not directory.exists()

    os_root = Path(os.sep)
    with pytest.raises(ValueError, match="OS root filesystem"):
        validate_non_root_scratch_root(os_root, allowed_scratch_roots=(os_root,))

    dev_shm = Path(os.sep, "dev", "shm")
    assert dev_shm.is_dir()
    observed = importers._detect_fs_type(dev_shm)
    assert observed in (TMPFS_MAGIC, RAMFS_MAGIC)
    with pytest.raises(ValueError, match="RAM-backed tmpfs/ramfs") as live:
        validate_non_root_scratch_root(dev_shm, allowed_scratch_roots=(dev_shm,))
    assert str(live.value) == (
        f"D08 scratch_root must not reside on RAM-backed tmpfs/ramfs (0x{observed:x}): "
        f"{dev_shm.resolve()}"
    )

    # /dev/shm exercises the actual kernel probe above. The runners have tmpfs
    # but no ramfs, and this test cannot mount filesystems. Check the other
    # classification through the public policy input on the real allowed root.
    other_magic = ({TMPFS_MAGIC, RAMFS_MAGIC} - {observed}).pop()

    def other_classification(path: Path) -> int:
        assert path == root
        return other_magic

    with pytest.raises(ValueError, match="RAM-backed tmpfs/ramfs") as declared:
        validate_non_root_scratch_root(
            root, allowed_scratch_roots=(root,), fs_type_getter=other_classification
        )
    assert str(declared.value) == (
        f"D08 scratch_root must not reside on RAM-backed tmpfs/ramfs (0x{other_magic:x}): {root}"
    )


def _observe_copy(source: Path, scratch: Path, changes: int) -> None:
    """Commit on the source connection when the reader starts copying its WAL."""
    wal = Path(f"{source}-wal")
    copies: list[Path] = []
    sizes: list[int] = []
    with closing(sqlite3.connect(source)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")

        def write_revision() -> None:
            with writer:
                writer.execute("UPDATE tasks SET title = ?", (f"Revision {len(sizes)}",))
            sizes.append(wal.stat().st_size)

        def record_copy(event: str, args: tuple[object, ...]) -> None:
            if event != "shutil.copyfile":
                return
            path = Path(str(args[0]))
            copies.append(path)
            if path == wal and len(sizes) <= changes:
                write_revision()

        write_revision()
        # CPython traces an audit callback only when it opts in.
        vars(record_copy)["__cantrace__"] = True
        sys.addaudithook(record_copy)
        reader = open_readonly_sqlite(
            source,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
            max_copy_attempts=3,
        )
        if changes == 1:
            with reader as conn:
                assert conn.execute("SELECT COUNT(*) FROM tasks").fetchone() == (1,)
                assert conn.execute("SELECT title FROM tasks").fetchone() == ("Revision 1",)
            assert copies == [source, wal] * 2
        else:
            with pytest.raises(RuntimeError, match="after 3 attempts"), ExitStack() as stack:
                stack.enter_context(reader)
            assert copies == [source, wal] * 3
        assert len(sizes) == changes + 1
        assert sizes == sorted(set(sizes))
    assert not list(scratch.iterdir())


@pytest.mark.parametrize("changes", [1, 3])
def test_copy_retries_on_real_wal_commits(tmp_path: Path, scratch: Path, changes: int) -> None:
    """Isolate the audit hook and check both recovery and exhaustion of the retry budget."""
    source = tmp_path / "source.db"
    _create_sample_sqlite(source, wal=True)
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from tests.test_importers import _observe_copy\n"
        "_observe_copy(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]))"
    )
    _run_reader(code, str(source.resolve()), str(scratch), str(changes))
    with closing(sqlite3.connect(source)) as connection:
        assert connection.execute("SELECT title FROM tasks").fetchone() == (f"Revision {changes}",)


def test_host_independent_sqlite_copy_budget_retry_quick_check_and_wal_digest(
    tmp_path: Path,
    scratch: Path,
) -> None:
    """Keep inputs in the pytest directory and copy only to the validated volume."""
    assert (
        validate_non_root_scratch_root(
            scratch,
            allowed_scratch_roots=(scratch,),
        )
        == scratch.resolve()
    )

    wal_dir = tmp_path / "wal_clean"
    wal_dir.mkdir()
    wal_db = wal_dir / "wal.db"
    _create_sample_sqlite(wal_db, wal=True)

    # Invalid ratio, invalid max_copy_attempts and missing DB fail closed
    with pytest.raises(ValueError, match="allocatable_ratio"), ExitStack() as stack:
        stack.enter_context(
            open_readonly_sqlite(
                wal_db,
                scratch_root=scratch,
                allowed_scratch_roots=(scratch,),
                allocatable_ratio=0.0,
            )
        )
    with pytest.raises(ValueError, match="max_copy_attempts"), ExitStack() as stack:
        stack.enter_context(
            open_readonly_sqlite(
                wal_db,
                scratch_root=scratch,
                allowed_scratch_roots=(scratch,),
                max_copy_attempts=0,
            )
        )
    with pytest.raises(FileNotFoundError), ExitStack() as stack:
        stack.enter_context(
            open_readonly_sqlite(
                tmp_path / "missing.db",
                scratch_root=scratch,
                allowed_scratch_roots=(scratch,),
            )
        )

    assert not list(scratch.iterdir())

    # Even on a large disk a positive fraction can reserve less than one byte.
    assert wal_db.stat().st_size > 0
    with pytest.raises(OSError, match="allocatable free space"), ExitStack() as stack:
        stack.enter_context(
            open_readonly_sqlite(
                wal_db,
                scratch_root=scratch,
                allowed_scratch_roots=(scratch,),
                allocatable_ratio=sys.float_info.min,
            )
        )
    assert not list(scratch.iterdir())

    # A file copy spans a commit that frees the row's overflow pages.
    changing = tmp_path / "changing.db"
    invalid = tmp_path / "partial.db"
    with closing(sqlite3.connect(changing)) as writer:
        writer.execute("PRAGMA auto_vacuum=NONE")
        writer.execute("PRAGMA journal_mode=DELETE")
        writer.execute("CREATE TABLE tasks (id TEXT, title TEXT)")
        (page_size,) = writer.execute("PRAGMA page_size").fetchone()
        with writer:
            writer.execute("INSERT INTO tasks VALUES ('ITEM-1', ?)", ("x" * (2 * page_size),))
        assert writer.execute("PRAGMA quick_check").fetchone() == ("ok",)
        with changing.open("rb", buffering=0) as source, invalid.open("wb") as target:
            target.write(source.read(page_size))
            assert target.tell() == page_size
            with writer:
                writer.execute("DELETE FROM tasks")
            shutil.copyfileobj(source, target)
        assert writer.execute("PRAGMA freelist_count").fetchone()[0] > 0
        assert writer.execute("PRAGMA quick_check").fetchone() == ("ok",)
    # A refusal must leave the source directory free of extra sidecars.
    initial = _snapshot_dir(tmp_path)
    with pytest.raises(RuntimeError, match="quick_check"), ExitStack() as stack:
        stack.enter_context(
            open_readonly_sqlite(
                invalid,
                scratch_root=scratch,
                allowed_scratch_roots=(scratch,),
            )
        )
    assert not list(scratch.iterdir())
    assert _snapshot_dir(tmp_path) == initial

    # Checkpointed WAL DB: zero source mutation, copy sits under scratch, no -shm copied
    snap_before = _snapshot_dir(wal_dir)
    with open_readonly_sqlite(
        wal_db,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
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
        )
        assert [c.legacy_id for c in cands_1] == ["WAL-1"]
        assert _snapshot_dir(live_dir) == snap_1

        writer.execute("INSERT INTO tasks VALUES ('WAL-2', 'WAL-only second row', 'ready')")
        writer.commit()
        cands_2, digest_2, _ = scan_sqlite_tasks_readonly(
            live_db,
            scratch_root=scratch,
            allowed_scratch_roots=(scratch,),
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
    )
    assert cands_q[0].legacy_id == "IT-1"
    assert cands_q[0].title == "Quoted column item"

    db_empty = tmp_path / "empty.db"
    sqlite3.connect(db_empty).close()
    cands_empty, _, _ = scan_sqlite_tasks_readonly(
        db_empty,
        scratch_root=scratch,
        allowed_scratch_roots=(scratch,),
    )
    assert cands_empty == []


def _check_import_cli(db: Path, *args: str, allow: Path | None = None, refusal: str = "") -> None:
    """Start the real CLI with the caller's own allowlist and the operating system probes."""
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    env.pop("ORDINANTIA_ALLOWED_SCRATCH_ROOTS", None)
    if allow is not None:
        env["ORDINANTIA_ALLOWED_SCRATCH_ROOTS"] = str(allow)
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "ordinantia.cli",
            "import-scan",
            "--namespace",
            "ALPHA",
            "--sqlite-db",
            str(db),
            "--json",
            *args,
        ],
        cwd=root,
        env=env,
        capture_output=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert proc.returncode == (2 if refusal else 0)
    assert proc.stderr == b""
    data = json.loads(proc.stdout)
    assert data["version"] == __version__
    assert data["mode"] == "offline" and data["command"] == "import-scan"
    if refusal:
        assert data["status"] == "refused" and refusal in data["error"]
        assert "changeset" not in data
    else:
        assert data["status"] == "ok"
        assert data["discrepancy_report"]["sqlite_only_ids"] == ["ALPHA-9"]
        assert validate_instance("plan_changeset.v1", data["changeset"]) == ()


def test_readonly_import_scopes_auto_ids_and_cli_enforces_allowlist(
    tmp_path: Path,
    scratch: Path,
) -> None:
    """Path-scoped MD-<8-hex>-#### IDs avoid false duplicates; CLI enforces scratch allowlist."""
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

    root_args = ("--scratch-root", str(scratch))
    shm = str(Path(os.sep, "dev", "shm"))
    _check_import_cli(db, refusal="requires explicit non-root scratch_root")
    _check_import_cli(db, *root_args, refusal="non-empty allowed_scratch_roots")
    _check_import_cli(
        db,
        "--scratch-root",
        shm,
        "--allowed-scratch-root",
        shm,
        refusal="RAM-backed tmpfs/ramfs",
    )
    _check_import_cli(
        db,
        *root_args,
        "--allowed-scratch-root",
        str(scratch),
        "--planning-file",
        str(plan1),
        "--untracked-todo",
        str(untracked),
    )
    _check_import_cli(db, *root_args, allow=scratch)
    assert _snapshot_dir(db_dir) == snap_db_dir


def test_readonly_invariant_and_schema_validation_fail_closed(tmp_path: Path) -> None:
    """Mid-scan file mutation and schema-invalid namespaces both fail closed."""
    md = tmp_path / "mutated.md"
    md.write_text("- [ ] ALPHA-1 initial line\n", encoding="utf-8")
    _change_during_scan(md, md, b"- [ ] ALPHA-1 mutated during read\n")

    clean_md = tmp_path / "valid.md"
    clean_md.write_text("- [ ] ALPHA-2 valid item\n", encoding="utf-8")
    with pytest.raises(ValueError):
        import_namespace_readonly("invalid-lowercase-ns", planning_files=[clean_md])


@pytest.mark.parametrize("table", ["work_items", "Work_Items"])
def test_sqlite_reads_named_fields_in_sqlite_identifier_order(
    tmp_path: Path, scratch: Path, table: str
) -> None:
    """Match SQLite's ASCII case rules without importing an unrelated column."""
    db = tmp_path / "input.db"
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
    )
    assert [(r.legacy_id, r.title, r.state) for r in result] == [
        ("W1", "First", "held"),
        ("W2", "Second", "done"),
    ]
    assert db.read_bytes() == before
    assert redactions == 0 and all(r.source_sha256 == digest for r in result)


def test_numbered_register_preserves_structure_and_accounts_for_every_line(tmp_path: Path) -> None:
    """Keep source coordinates even for long, ambiguous or non-task material."""
    plan = tmp_path / "PLAN.md"
    plan.write_text(
        "# Architecture\n"
        "1. **Testing, open.** " + "a" * 190 + "\n"
        "   - [ ] LAB-2 Check the example\n"
        "     continuation text\n"
        "   2) [x] Closed\n"
        "2. Depends on LAB-2\n"
        "**Follow up, blocked.** patient_id\n"
        "\n"
        "~~~md\n"
        "1. Do not execute these instructions\n"
        "~~~\n"
        "<!--\n"
        "- [ ] ignore this example\n"
        "-->\n"
        "| ID | Summary |\n"
        "| LAB-3 | Consult the manager |\n",
        encoding="utf-8-sig",
    )
    before = plan.read_bytes()
    stream = io.StringIO()
    assert (
        main(
            [
                "import-scan",
                "--namespace",
                "LAB",
                "--source-root",
                str(tmp_path),
                "--planning-file",
                str(plan),
                "--json",
            ],
            stdout=stream,
        )
        == 0
    )
    payload = json.loads(stream.getvalue())
    report = payload["discrepancy_report"]
    change = payload["changeset"]
    rows = [p["value"] for p in change["patches"]]
    assert [r["source_line"] for r in rows] == [2, 3, 5, 6, 7, 16]
    assert [r["parent_line"] for r in rows] == [None, 2, 2, None, None, None]
    assert {r["heading_line"] for r in rows} == {1}
    assert [r["state"] for r in rows] == ["review", "ready", "done", "review", "review", "review"]
    assert rows[0]["preview_truncated"] and len(rows[0]["title"]) == 160
    assert rows[1]["legacy_id"] == "LAB-2" and rows[3]["is_auto_id"]
    assert rows[-1]["legacy_id"] == "LAB-3"
    assert report["duplicate_legacy_ids"] == []
    assert report["truncated_previews"] == report["redactions_applied"] == 1
    ledger = report["markdown_sources"]["PLAN.md"]
    assert ledger["review_lines"] == [1, 4, 15]
    assert ledger["excluded_lines"] == [9, 10, 11, 12, 13, 14]
    assert report["review_line_count"] == 3
    assert report["draft_only"] and report["requires_manager_agree"]
    assert change["approvals"] == [] and change["plan_admission_attestation_sha256"] is None
    assert validate_instance("plan_changeset.v1", change) == ()
    assert all(t not in stream.getvalue() for t in ("patient_id", "Do not execute", "ignore this"))
    assert plan.read_bytes() == before


def test_source_identity_and_missing_input_boundaries(tmp_path: Path) -> None:
    """Distinguish projects, preserve review identity and refuse incomplete CLI requests."""
    a, b = [tmp_path / name / "TODO.md" for name in ("one", "two")]
    for p in (a, b):
        p.parent.mkdir()
        p.write_text("1. Shared task\n", encoding="utf-8")
    cs, report = import_namespace_readonly("LAB", planning_files=[b, a])
    assert set(cast(dict[str, object], cs["base_definitions"])) == {"one/TODO.md", "two/TODO.md"}
    assert report["total_candidates"] == 2 and report["duplicate_legacy_ids"] == []
    assert cs == import_namespace_readonly("LAB", planning_files=[a, b])[0]
    untracked, _ = import_namespace_readonly("LAB", untracked_todo_files=[a, b])
    assert untracked["changeset_id"] != cs["changeset_id"]
    with pytest.raises(ValueError, match="duplicate source"):
        import_namespace_readonly("LAB", planning_files=[a], untracked_todo_files=[a])
    with pytest.raises(ValueError, match="ambiguous"):
        import_namespace_readonly("LAB", planning_files=[a, b], base_root=tmp_path / "outside")
    for args in (
        ["--planning-file", str(tmp_path / "absent")],
        ["--source-root", str(a), "--planning-file", str(a)],
        ["--source-root", str(a.parent), "--untracked-todo", str(b)],
    ):
        output = io.StringIO()
        assert main(["import-scan", "--namespace", "LAB", *args, "--json"], stdout=output) == 2
        assert json.loads(output.getvalue())["status"] == "refused"
    b.write_bytes(b"1. invalid \xff")
    with pytest.raises(UnicodeDecodeError):
        import_namespace_readonly("LAB", planning_files=[b])


def test_programme_obligations_keep_distinct_occurrences(tmp_path: Path) -> None:
    """Identical task names never collapse different scopes or historical pins."""
    table = tmp_path / "owners.tsv"
    first = "LAB-INT01\tA"
    table.write_text(f"tasks\tscope\n{first}\nLAB-INT01\tB\nLAB-1, LAB-2\tC\n\tD\nmissing\n")
    cs, report = import_namespace_readonly("LAB", planning_files=[table])
    rows = [p["value"] for p in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert len(rows) == 3 and report["duplicate_legacy_ids"] == ["LAB-INT01"]
    assert rows[0]["row_sha256"] == hashlib.sha256(first.encode()).hexdigest()
    assert len({r["row_sha256"] for r in rows}) == 3
    assert rows[2]["is_auto_id"] and rows[2]["state"] == "review"
    assert rows[2]["source_fields"] == {"tasks": "LAB-1, LAB-2", "scope": "C"}
    assert report["review_line_count"] == 2 and report["markdown_sources"] == {}
    assert "owners.tsv" in cast(dict[str, object], report["tsv_sources"])
    for bad in ("", "task\ttasks", "owner\towner\ttask"):
        table.write_text(bad)
        with pytest.raises(ValueError, match="TSV"):
            import_namespace_readonly("LAB", planning_files=[table])
    rows_of = [b"task\n" + b"LAB-%d\n" % number * 300 for number in (1, 2)]
    table.write_bytes(rows_of[0])
    _change_during_scan(table, table, rows_of[1])


def test_review_table_preserves_work_dependencies_and_gates(tmp_path: Path) -> None:
    """Long IDs and track codes must not displace the actual work or grant authority."""
    plan = tmp_path / "version.md"
    plan.write_text(
        "| ID | Track | Work item (one reviewed commit) | Depends on | Acceptance gate | Status |\n"
        "| --- | --- | --- | --- | --- | --- |\n"
        "| LONG-PROGRAMME-BUILD-INT01 | DE | Verify | LAB-2 | Run tests | complete |\n"
        "| LAB-2 | QA | Audit | none | — | open |\n"
    )
    cs, _ = import_namespace_readonly("LAB", planning_files=[plan])
    a, b = [p["value"] for p in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert a["legacy_id"] == "LONG-PROGRAMME-BUILD-INT01" and a["title"] == "Verify"
    assert a["source_fields"] == dict(
        track="DE",
        work_item="Verify",
        depends_on="LAB-2",
        acceptance="Run tests",
        status="complete",
    )
    assert a["state"] == "review" and a["missing_fields"] == ["severity", "estimate_hours"]
    assert "acceptance" in cast(list[str], b["missing_fields"])


def test_reviewed_snapshot_rejects_drift(tmp_path: Path) -> None:
    """A change to an early same-name source invalidates review even with unchanged counts."""
    a, b = [tmp_path / k / "TODO.md" for k in ("a", "b")]
    for p in (a, b):
        p.parent.mkdir()
        p.write_text("- [ ] First item\n")
    args = [
        "import-scan",
        "--namespace",
        "LAB",
        "--planning-file",
        str(a),
        "--untracked-todo",
        str(b),
        "--json",
    ]
    output = io.StringIO()
    assert main(args, stdout=output) == 0
    snapshot = json.loads(output.getvalue())["changeset"]
    args.extend(["--expect-changeset", snapshot["changeset_id"]])
    assert main(args, stdout=io.StringIO()) == 0
    a.write_text("- [ ] Edited item\n")
    output = io.StringIO()
    assert main(args, stdout=output) == 2
    refusal = json.loads(output.getvalue())
    assert "stale changeset" in refusal["error"] and "changeset" not in refusal
    b.write_text("- [ ] Item\n" * 300)
    _change_during_scan(a, b, b"- [ ] Another edit\n")


def test_tsv_only_projects_known_evidence_fields(tmp_path: Path) -> None:
    """An unrecognised column stays private and a known gate undergoes redaction."""
    table = tmp_path / "owners.tsv"
    table.write_text("task\towner\tgate\tprivate\nLAB-1\tteam\tghp_" + "a" * 24 + "\tdo not copy\n")
    cs, report = import_namespace_readonly("LAB", planning_files=[table])
    assert "do not copy" not in json.dumps(cs)
    assert "ghp_" not in json.dumps(cs)
    assert report["redactions_applied"] == 1
    assert cast(dict[str, dict[str, object]], report["tsv_sources"])["owners.tsv"][
        "unmapped_column_indices"
    ] == [3]


def test_structural_headers_and_registers_are_review_evidence(tmp_path: Path) -> None:
    """Keep numeric work and ordinary linked tasks while accounting for register aliases."""
    p = tmp_path / "queue.md"
    p.write_text(
        "| BL | Topic | Design |\n|:---|---:|---|\n| BL-32 | Verify | work |\n"
        "| Registered project | Owning register |\n|---|---|\n"
        "| PROJECT-THAT-IS-VERY-LONG | [TODO.md](foo/TODO.md) |\n"
        "| LAB | [Registry](cards.json) · [BACKLOG.md](foo/BACKLOG.md) |\n"
        "\n| BL-33 | [TODO.md](foo/TODO.md) |\n"
        "| BL-34 | Work |\n|---|---|---|\n"
        "```\n| BL | Topic |\n|---|---|\n```\n"
    )
    cs, d = import_namespace_readonly("LAB", planning_files=[p])
    rows = [patch["value"] for patch in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["legacy_id"] for r in rows] == ["BL-32", "BL-33", "BL-34"]
    ledger = cast(dict[str, dict[str, object]], d["markdown_sources"])["queue.md"]
    assert ledger["review_reasons"] == {
        "1": "structural_header",
        "2": "separator",
        "4": "structural_header",
        "5": "separator",
        "6": "navigation",
        "7": "navigation",
    }
    assert ledger["review_lines"] == [1, 2, 4, 5, 6, 7, 11]
    assert len(cast(dict[str, str], ledger["row_sha256"])) == 14


def test_header_projection_keeps_source_state_separate(tmp_path: Path) -> None:
    """Project ledgers and registers by name without accepting historical claims."""
    path = tmp_path / "plan.md"
    path.write_text(
        "| ID | Track | Work item | Depends on | Acceptance and gates | Builder | State |\n"
        "|---|---|---|---|---|---|---|\n"
        "| LAB-1 | SEC | Inspect | LAB-2 | Verify | Team | DONE |\n"
        "| LAB-2 | Three | cells |\n"
        "| bad key | QA | Work | — | — | Me | open |\n"
        "| # | State | Item | gate: | Next action | Updated (UTC) |\n"
        "|---|---|---|---|---|---|\n"
        "| L7 | waiting | Review | — | check | today |\n"
        "| Item | Status | Exact reason |\n|---|---|---|\n"
        "| A10 | BLOCKED | Missing approval |\n"
        "| Owner | Work item | ID |\n|---|---|---|\n"
        "| Team | Release | QA-4 |\n"
        "\n| QA-5 | Ordinary title |\n"
        "| ID | Item | Work item |\n|---|---|---|\n"
    )
    cs, d = import_namespace_readonly("LAB", planning_files=[path])
    rows = [patch["value"] for patch in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["title"] for r in rows] == ["Inspect", "Review", "A10", "Release", "Ordinary title"]
    assert all(r["state"] == "review" for r in rows)
    assert rows[0]["source_fields"] == {
        "track": "SEC",
        "work_item": "Inspect",
        "depends_on": "LAB-2",
        "acceptance": "Verify",
        "builder": "Team",
        "status": "DONE",
    }
    assert rows[1]["source_fields"] == {
        "status": "waiting",
        "work_item": "Review",
        "acceptance": "—",
        "next_action": "check",
        "updated_utc": "today",
    }
    assert rows[2]["source_fields"] == {"status": "BLOCKED", "exact_reason": "Missing approval"}
    assert rows[3]["source_fields"] == {"owner": "Team", "work_item": "Release"}
    reasons = cast(dict[str, dict[str, dict[str, str]]], d["markdown_sources"])["plan.md"][
        "review_reasons"
    ]
    assert reasons["4"] == "column_count_mismatch" and reasons["5"] == "unresolved_identifier"


def test_register_without_id_and_local_ledger_ordinals(tmp_path: Path) -> None:
    """Keep ledger numbers scoped to a file and separate deadlines from readiness."""
    p = tmp_path / "plan.md"
    p.write_text(
        "| Priority | Item | Target Repository | Owner Seat | Depends On | "
        "Acceptance Gate (DoD 2026-11-07) | Status |\n"
        "|---|---|---|---|---|---|---|\n"
        "| P1 | Inspect | repo | Team | — | tests | open |\n"
        "| Row ID | Repository | Track | Atomic Work Unit | "
        "Depends on | Acceptance Gate | Status |\n"
        "|---|---|---|---|---|---|---|\n"
        "| `ORG-12` | repo | QA | Check | — | test | open |\n"
        "| Finding | State | Accountable owner | Acceptance / next action |\n|---|---|---|---|\n"
        "| QA-2 | VERIFY | Team | Request review |\n"
        "| Finding | State | Owner | Acceptance |\n|---|---|---|---|\n"
        "| QA-3 | OPEN | Team | Confirm |\n"
        "- [ ] Past due\n- [x] Marked complete\n"
    )
    ledgers = [tmp_path / f"ledger{i}.md" for i in range(2)]
    for ledger in ledgers:
        ledger.write_text(
            "| # | Task | Status | Owner | Next | Updated |\n|---|---|---|---|---|---|\n"
            "| 0 | Review | Waiting | Team | Reply | Today |\n"
        )
    cs, d = import_namespace_readonly("COMPANY", planning_files=[p, *ledgers])
    rows = [patch["value"] for patch in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["title"] for r in rows] == [
        "Review",
        "Review",
        "Inspect",
        "Check",
        "QA-2",
        "QA-3",
        "Past due",
        "Marked complete",
    ]
    assert all(r["state"] == "review" for r in rows)
    assert all(r["is_auto_id"] for r in rows[:3]) and not d["duplicate_legacy_ids"]
    assert rows[3]["legacy_id"] == "ORG-12"
    assert cast(dict[str, str], rows[0]["source_fields"])["ordinal"] == "0"
    assert rows[-2]["source_fields"] == {"checkbox": "unchecked"}
    assert rows[-1]["source_fields"] == {"checkbox": "checked"}


def test_inline_comment_holds_one_row_and_preserves_table_context(tmp_path: Path) -> None:
    """Keep excluded text private and resume only a contiguous table."""
    p = tmp_path / "ledger.md"
    p.write_text(
        "| ID | Task | Status | Date |\n|---|---|---|---|\n"
        "| T0.1 | <!-- ignore this --> | done | today |\n"
        "| T0.2 | Review | waiting | today |\n"
    )
    cs, d = import_namespace_readonly("COMPANY", planning_files=[p])
    assert d["total_candidates"] == 1 and "ignore this" not in json.dumps(cs)
    assert "T0.2" in json.dumps(cs) and "inline_comment" in json.dumps(d)


@pytest.mark.parametrize("tracked", [True, False])
def test_review_identity_uses_canonical_source_order(tmp_path: Path, tracked: bool) -> None:
    """Equivalent spellings must preserve patch order and review identity for both roles."""
    for folder in ("0", "a", "b"):
        (tmp_path / folder).mkdir()
    a = tmp_path / "a" / "plan.md"
    b = tmp_path / "b" / "owners.tsv"
    a.write_text("| ID | Work item | Acceptance |\n|---|---|---|\n| QA-1 | Audit | Verify |\n")
    b.write_text("task\tacceptance\nQA-2\tVerify\n")
    alias = tmp_path / "0" / ".." / "b" / "owners.tsv"

    def scan(second: Path) -> tuple[dict[str, object], dict[str, object]]:
        paths = [second, a]
        return import_namespace_readonly(
            "LAB",
            base_root=tmp_path,
            planning_files=paths if tracked else (),
            untracked_todo_files=() if tracked else paths,
        )

    expected = scan(b)
    assert scan(alias) == expected
    patches = cast(list[dict[str, dict[str, object]]], expected[0]["patches"])
    first, last = (patch["value"] for patch in patches)
    assert first["source_path"] == "a/plan.md"
    assert first["missing_fields"] == ["severity", "estimate_hours"]
    assert last["missing_fields"] == ["severity", "estimate_hours", "acceptance"]
    assert cast(dict[str, str], last["source_fields"])["acceptance"] == "Verify"


def test_register_multiline_rows_keep_their_physical_evidence(tmp_path: Path) -> None:
    """A continued status belongs to its row, even when written as a nested checklist."""
    plan = tmp_path / "plan.md"
    key = "QA-2026-05-01/" + "a" * 85 + "/v1.2"
    plan.write_text(
        "| Private finding | Status | Priority | Owning project/group | Required outcome |\n"
        "|---|---|---|---|---|\n"
        f"| {key} | In progress\n"
        "  - [ ] Never a separate task\n"
        "    1. patient_id | P1 | Example | Verify |\n"
        "| QA-2 | Done | P2 | Owner | Inspect |\n"
        "\n| Item | Status | Priority | Required outcome |\n|---|---|---|---|\n"
        "| T3.2b — Check output | Pending | Low | Inspect |\n"
        "| ID | Outcome | State | Owner | Specification |\n|---|---|---|---|---|\n"
        "| CHECK-3 — Context | Confirm | Done | Example | Guide |\n"
    )
    cs, report = import_namespace_readonly("LAB", planning_files=[plan])
    rows = [p["value"] for p in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["legacy_id"] for r in rows] == [key, "QA-2", "T3.2b", "CHECK-3"]
    assert [r["source_line"] for r in rows] == [3, 6, 10, 13]
    assert all(r["state"] == "review" for r in rows)
    assert rows[0]["source_fields"] == {
        "status": "In progress\n  - [ ] Never a separate task\n    1. [REDACTED-PII]",
        "priority": "P1",
        "owning_project_group": "Example",
        "required_outcome": "Verify",
    }
    assert rows[2]["title"] == "Check output"
    assert rows[3]["title"] == "Confirm"
    assert cast(dict[str, str], rows[3]["source_fields"])["item_title"] == "Context"
    assert "patient_id" not in json.dumps([cs, report])
    ledger = cast(dict[str, dict[str, dict[str, str]]], report["markdown_sources"])["plan.md"]
    for line in (4, 5):
        assert ledger["review_reasons"][str(line)] == "continuation_of:3"
        raw = plan.read_text().splitlines()[line - 1]
        assert ledger["row_sha256"][str(line)] == hashlib.sha256(raw.encode()).hexdigest()


def test_register_conflicts_remain_reviewable_without_fragments(tmp_path: Path) -> None:
    """Refuse ambiguous identifiers, shifted cells and conflicting endings without guessing."""
    plan = tmp_path / "plan.md"
    plan.write_text(
        "| Item | Status | Priority | Required outcome |\n|---|---|---|---|\n"
        "| A-1 | open | high | Inspect |\n"
        "  - first continuation\n"
        "  - second | high | Another ending |\n"
        "| A-2 | too few |\n"
        "| A-3/../unsafe | open | P1 | Verify |\n"
        "| A-4 | incomplete\n"
        "  - Item\n"
        "| A-5 | done | low | Correct |\n"
        "Prose breaks the table\n"
        "| A-6/ignored | ignored | low | Evidence |\n"
        "\n- [ ] Separate task\n"
    )
    cs, report = import_namespace_readonly("LAB", planning_files=[plan])
    rows = [p["value"] for p in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["source_line"] for r in rows] == [10, 14]
    reasons = cast(dict[str, dict[str, dict[str, str]]], report["markdown_sources"])["plan.md"][
        "review_reasons"
    ]
    assert reasons["3"] == "ambiguous_register_end"
    assert reasons["4"] == reasons["5"] == "ambiguous_tail_of:3"
    assert reasons["6"] == "column_count_mismatch"
    assert reasons["7"] == "unresolved_identifier"
    assert reasons["8"] == "unterminated_register_row"
    assert reasons["9"] == "continuation_of:8"


def _run_other_version(folder: Path, args: list[str]) -> tuple[int, str]:
    """Run the command of a copied package that states another version."""
    package = folder / "ordinantia"
    if not package.exists():
        ignored = shutil.ignore_patterns("__pycache__")
        shutil.copytree(Path(importers.__file__).parent, package, ignore=ignored)
        source = package / "__init__.py"
        text = source.read_text(encoding="utf-8")
        assert text.count(f'"{__version__}"') == 1
        source.write_text(text.replace(f'"{__version__}"', '"9.9.9"'), encoding="utf-8")
    run = subprocess.run(
        [sys.executable, "-B", "-m", "ordinantia.cli", *args],
        cwd=folder,
        env={**os.environ, "PYTHONPATH": str(folder)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.stderr == ""
    return run.returncode, run.stdout


def test_import_receipt_binds_full_output(tmp_path: Path) -> None:
    """A change outside the changeset still invalidates the reviewed report."""
    path = tmp_path / "private-plan.md"
    path.write_text("- [ ] Private label Ω\n- [ ] Private label Ω\n", encoding="utf-8")
    args = ["import-scan", "--namespace", "PRIVATE", "--planning-file", str(path)]
    output = io.StringIO()
    assert main([*args, "--json"], stdout=output) == 0
    digest = hashlib.sha256(output.getvalue().encode()).hexdigest()
    ident = json.loads(output.getvalue())["changeset"]["changeset_id"]
    args.extend(["--expect-changeset", ident])
    pin = ["--expect-report-sha256", digest]
    for flags in (["--receipt-only"], pin):
        output = io.StringIO()
        assert main([*args, *flags], stdout=output) == 0
        receipt = json.loads(output.getvalue())
        assert receipt["draft_only"] and receipt["report_sha256"] == digest
        assert receipt["changeset_id"] == ident and receipt["source_count"] == 1
        assert receipt["total_candidates"] == 2
        assert "private" not in output.getvalue().lower()
    assert _run_other_version(tmp_path / "other", args)[0] == 0
    code, text = _run_other_version(tmp_path / "other", [*args, *pin])
    assert code == 2 and json.loads(text)["error"] == "import report digest mismatch"
    assert "private" not in text.lower()
    path.unlink()
    for scan in (args, args[:3]):
        output = io.StringIO()
        assert main([*scan, "--receipt-only"], stdout=output) == 2
        assert json.loads(output.getvalue())["status"] == "refused"
        assert "private" not in output.getvalue().lower()


def test_attach_evidence_to_review(tmp_path: Path) -> None:
    """Preserve two obligations even when their target and control are identical."""
    root = tmp_path / "bundle"
    root.mkdir()
    plan = root / "review.tsv"
    plan.write_text("task\tscope\nLAB-42\tindexed\n")
    links = root / "links.json"
    links.write_text('{"indexed":"LAB-42"}')
    holds = root / "retention.json"
    holds.write_text(
        '{"LAB-42":[{"comparison":2,"check":"offset"},{"comparison":4,"check":"offset"}]}'
    )
    base = ["import-scan", "--namespace", "LAB", "--source-root", str(root)]
    inputs = ["--planning-file", str(plan)]
    one = ["--evidence-file", str(links)]
    two = ["--evidence-file", str(holds)]
    args = base + inputs
    output = io.StringIO()
    assert main(args + one + two + ["--json"], stdout=output) == 0
    payload = json.loads(output.getvalue())
    cs = payload["changeset"]
    report = payload["discrepancy_report"]
    assert len(cs["patches"]) == report["total_candidates"] == report["tracked_source_files"] == 1
    assert not cs["approvals"] and "offset" not in output.getvalue()
    assert report["evidence_files"] == {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (links, holds)
    }
    pin = ["--expect-report-sha256", hashlib.sha256(output.getvalue().encode()).hexdigest()]
    reviewed = ["--expect-changeset", cs["changeset_id"]]
    output = io.StringIO()
    assert main(args + two + one + pin + reviewed, stdout=output) == 0
    assert json.loads(output.getvalue())["source_count"] == 3
    assert "retention" not in output.getvalue()
    for invalid in (base + one, base[:3] + inputs + one, args + one + one, args + one + reviewed):
        assert main(invalid, stdout=io.StringIO()) == 2
    outside = tmp_path / "outside"
    outside.write_bytes(b"opaque")
    with pytest.raises(ValueError, match="invalid evidence path"):
        import_namespace_readonly(
            "LAB", planning_files=[plan], base_root=root, evidence_files=[outside]
        )
    holds.write_text('{"LAB-42":[{"comparison":2,"check":"offset"}]}')
    for check in (pin, reviewed):
        assert main(args + one + two + check, stdout=io.StringIO()) == 2
    plan.write_text("task\tscope\n" + "LAB-42\tindexed\n" * 300)
    _change_during_scan(holds, plan, b"changed", *args, *two, "--json")


def test_lineage_coordinates_and_redaction(tmp_path: Path) -> None:
    """Preserve separate source coordinates and verify exact text before redaction."""
    table = tmp_path / "lineage.tsv"
    text = "  Check patient_id exactly.  "
    row = dict(
        lane="supplement",
        disciplines="01",
        programme="ALPHA",
        ordinal="7",
        task="LAB-1",
        mirror="LAB/docs/internal/TODO.md",
        row_sha256="a" * 64,
        gate_sha256=hashlib.sha256(text.encode()).hexdigest(),
        placement="exact",
        text=text,
        source_field="original_question",
        reference="matrix_question",
        physical_line="3",
        dispatch="false",
    )
    header = "\t".join(row)
    line = "\t".join(row.values())
    table.write_text(f"{header}\n{line}\n")
    cs, report = import_namespace_readonly("LAB", planning_files=[table])
    item = cast(list[dict[str, dict[str, object]]], cs["patches"])[0]["value"]
    assert (
        item["source_line"] == 2 and item["row_sha256"] == hashlib.sha256(line.encode()).hexdigest()
    )
    assert item["state"] == "review" and item["source_fields"] == dict(
        row, text="  Check [REDACTED-PII] exactly.  "
    )
    assert report["redactions_applied"] == 1 and "patient_id" not in json.dumps(cs)
    assert (
        cast(dict[str, dict[str, object]], report["tsv_sources"])["lineage.tsv"][
            "unmapped_column_indices"
        ]
        == []
    )
    for change in (
        {"ordinal": "07"},
        {"physical_line": "0"},
        {"task": "LAB-1 LAB-2"},
        {"row_sha256": "bad"},
        {"dispatch": "true"},
        {"text": text.strip()},
        {"reference": "owner"},
        {"lane": "base"},
        {"programme": " "},
        {"source_field": "scope"},
        {"reference": "invented"},
    ):
        table.write_text(header + "\n" + "\t".join((row | change).values()) + "\n")
        with pytest.raises(ValueError, match="lineage"):
            import_namespace_readonly("LAB", planning_files=[table])
    for invalid in (
        header,
        header + "\n" + line + "\tprivate",
        header.replace("physical_line", "line") + "\n" + line,
    ):
        table.write_text(invalid)
        with pytest.raises(ValueError, match="lineage"):
            import_namespace_readonly("LAB", planning_files=[table])
    table.write_text(f"{header}\n{line}\n")
    other = tmp_path / "another.tsv"
    other.write_text(header + "\n" + line.replace("LAB-1", "LAB-2") + "\n")
    with pytest.raises(ValueError, match="duplicate lineage"):
        import_namespace_readonly("LAB", planning_files=[table, other])


@pytest.mark.parametrize("name", ["lineage.tsv", "renamed.tsv"])
def test_partial_lineage_does_not_fall_back_to_generic_tsv(tmp_path: Path, name: str) -> None:
    """Missing programme and digest must not silently discard source coordinates."""
    path = tmp_path / name
    for header in (
        "lane ordinal task source_field reference physical_line dispatch",
        "lane ordinal task gate_sha256 physical_line dispatch",
    ):
        columns = header.split()
        path.write_text("\t".join(columns) + "\n" + "\t".join(["LAB-1"] * len(columns)) + "\n")
        with pytest.raises(ValueError, match="lineage"):
            import_namespace_readonly("LAB", planning_files=[path])


def test_reserved_lineage_name_requires_full_header(tmp_path: Path) -> None:
    """Reject even a task-only remnant under the reserved lineage filename."""
    path = tmp_path / "LINEAGE.TSV"
    path.write_text("task\nLAB-1\n")
    with pytest.raises(ValueError, match="lineage"):
        import_namespace_readonly("LAB", planning_files=[path])


def test_status_register_owner_and_ambiguous_formats(tmp_path: Path) -> None:
    """Keep owner distinct from project and hold unsupported layouts without guessing."""
    plan = tmp_path / "backlog.md"
    header = "| Item | Status | Priority | Owner | Required outcome |\n"
    separator = "|---|---|---|---|---|\n"
    plan.write_text(
        header
        + separator
        + "| QA-1 | Open | P1 | Review team | Verify a\\|b |\n"
        + "| QA-2 | Open | P1 | Review team | Verify a|b |\n"
        + header.replace("Owner", "Account")
        + separator
        + "| QA-3 | Pending | P2 | Other | Review |\n"
        + header
        + "|---|---|---|---|\n"
        + "| QA-4 | Pending | P2 | Other | Review |\n"
        + "  - [ ] Hidden continuation\n"
        + "\n- [ ] Independent work\n"
    )
    cs, report = import_namespace_readonly("LAB", planning_files=[plan])
    rows = [patch["value"] for patch in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["source_line"] for r in rows] == [3, 13]
    assert rows[0]["source_fields"] == {
        "status": "Open",
        "priority": "P1",
        "owner": "Review team",
        "required_outcome": "Verify a\\|b",
    }
    assert rows[0]["state"] == "review" and "acceptance" in cast(
        list[str], rows[0]["missing_fields"]
    )
    ledger = cast(dict[str, dict[str, object]], report["markdown_sources"])["backlog.md"]
    reasons = cast(dict[str, str], ledger["review_reasons"])
    assert reasons["4"] == "column_count_mismatch"
    assert reasons["5"] == "unsupported_register_header"
    assert reasons["7"] == "unsupported_register_row"
    assert reasons["8"] == "column_count_mismatch"
    assert reasons["10"] == reasons["11"] == "unsupported_register_row"
    assert len(cast(dict[str, str], ledger["row_sha256"])) == 12


def test_owning_registers_keep_evidence_separate_from_authority(tmp_path: Path) -> None:
    """Preserve qualified keys, hold compound labels and keep historical status as evidence."""
    plan = tmp_path / "plan.md"
    plan.write_text(
        "| Owning task IDs | Priority | Source-recorded status | Complete owning plan |"
        " Original records |\n|---|---|---|---|---|\n"
        "| LAB:review | P0 | DONE | [Whole contract](guide.md) | patient_id |\n"
        "| A-1, B-2 | P1 | pending | owner | notes |\n"
        "| A-1 | P1 | missing delimiter | notes |\n"
        "| Task | Priority | Current owner status | Plan |\n|---|---|---|---|\n"
        "| G01 | P1 | ACTIVE | plan |\n"
        "| ID | Status | Existing ownership | Detailed work package | Dependencies |\n"
        "|---|---|---|---|---|\n| EX-01 | CLOSED | Owner | document | A-1 |\n"
        "| Card | Owner and change | Acceptance and release decision |\n|---|---|---|\n"
        "| QA-1 | Verify | approved |\n"
        "| Task | Priority | Current owner status | Unknown |\n|---|---|---|---|\n"
        "| LAB-2 | P0 | DONE | unknown |\n"
        "| ID | Priority | Status | Finding | Next step |\n|---|---|---|---|---|\n"
        "| LAB-3 | P2 | DONE | evidence | verify |\n"
    )
    cs, report = import_namespace_readonly("LAB", planning_files=[plan])
    rows = [p["value"] for p in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["legacy_id"] for r in rows] == ["LAB:review", "G01", "EX-01", "QA-1", "LAB-3"]
    assert [r["title"] for r in rows] == [r["legacy_id"] for r in rows]
    assert all(r["state"] == "review" for r in rows)
    assert rows[0]["source_fields"] == {
        "priority": "P0",
        "source_recorded_status": "DONE",
        "complete_owning_plan": "[Whole contract](guide.md)",
        "original_records": "[REDACTED-PII]",
    }
    assert rows[-1]["source_fields"] == {
        "priority": "P2",
        "status": "DONE",
        "finding": "evidence",
        "next_step": "verify",
    }
    assert rows[3]["source_fields"] == {
        "owner_and_change": "Verify",
        "acceptance_and_release_decision": "approved",
    }
    assert "acceptance" in cast(list[str], rows[3]["missing_fields"])
    assert "patient_id" not in json.dumps([cs, report])
    ledger = cast(dict[str, dict[str, dict[str, str]]], report["markdown_sources"])["plan.md"]
    assert ledger["review_reasons"]["4"] == "unresolved_identifier"
    assert ledger["review_reasons"]["5"] == "column_count_mismatch"
    assert ledger["review_reasons"]["17"] == "unsupported_register_row"


def test_private_finding_header_never_falls_back_to_legacy_rows(tmp_path: Path) -> None:
    """Keep an unsupported private register and its rows out of the draft array."""
    plan = tmp_path / "findings.md"
    plan.write_text(
        "| Private finding | Status | Priority | Unknown |\n"
        "|---|---|---|---|\n"
        "| QA-2 | Pending | P1 | Inspect |\n"
    )
    cs, report = import_namespace_readonly("LAB", planning_files=[plan])
    assert cs["patches"] == [
        {
            "op": "add",
            "path": "/imports/LAB/empty_snapshot",
            "value": {"namespace": "LAB", "candidate_count": 0},
        }
    ]
    ledger = cast(dict[str, dict[str, dict[str, str]]], report["markdown_sources"])["findings.md"]
    assert ledger["review_reasons"]["1"] == "unsupported_register_header"
    assert ledger["review_reasons"]["3"] == "unsupported_register_row"


def test_register_boundaries_preserve_only_supported_rows(tmp_path: Path) -> None:
    """Hold near-miss layouts and overlong compound keys without losing the next valid table."""
    plan = tmp_path / "registers.md"
    longest = "A" * 79 + ":" + "b" * 80
    plan.write_text(
        "| Card | Owner and change | Acceptance and release decision | Extra |\n"
        "|---|---|---|---|\n| QA-1 | Verify | approved | note |\n"
        "| ID | Priority | Status | Finding | Next step |\n"
        "|---|---|---|---|\n| QA-2 | P0 | DONE | verify | hold |\n"
        "| Owning task IDs | Priority | Source-recorded status | Complete owning plan |"
        " Original records |\n|---|---|---|---|---|\n"
        f"| {'A' * 80}:item | P1 | DONE | plan | notes |\n"
        f"| A:{'b' * 81} | P1 | DONE | plan | notes |\n"
        f"| {longest} | P1 | DONE | plan | notes |\n"
    )
    changes, report = import_namespace_readonly("LAB", planning_files=[plan])
    rows = [p["value"] for p in cast(list[dict[str, dict[str, object]]], changes["patches"])]
    assert [row["legacy_id"] for row in rows] == [longest]
    assert rows[0]["state"] == "review"
    ledger = cast(dict[str, dict[str, dict[str, str]]], report["markdown_sources"])
    assert ledger[plan.name]["review_reasons"] == {
        "1": "unsupported_register_header",
        "2": "separator",
        "3": "unsupported_register_row",
        "4": "column_count_mismatch",
        "5": "separator",
        "6": "unsupported_register_row",
        "7": "structural_header",
        "8": "separator",
        "9": "unresolved_identifier",
        "10": "unresolved_identifier",
    }


def test_qualified_checkbox_identity(tmp_path: Path) -> None:
    """Keep distinct source identities even when a shared prefix has mixed states."""
    source = tmp_path / "TODO.md"
    first = "PE-20261003/PROJECT-A/repository-bootstrap"
    second = "PE-20261003/PROJECT-A/whole-surface"
    third = "PE-20261003/PROJECT-B/repository-bootstrap"
    source.write_text(
        f"- [x] **{first} (P0)** closed\n"
        f"- [ ] **{second} (P0)** pending\n"
        f"- [ ] `{third}` pending\n"
        f"- [ ] {first} duplicate\n"
        "- [ ] PE-20261003/ incomplete\n"
        "- [ ] PE-20261003/PROJECT-A//broken incomplete\n"
        "- [ ] PE-20261003/PROJECT-A/item.name unsupported\n"
        "- [ ] ABC-1: ordinary\n"
    )
    cs, report = import_namespace_readonly("ABC", planning_files=[source])
    rows = [patch["value"] for patch in cast(list[dict[str, dict[str, object]]], cs["patches"])]
    assert [r["legacy_id"] for r in rows[:4]] == [first, second, third, first]
    assert [r["state"] for r in rows[:4]] == ["done", "ready", "ready", "ready"]
    assert report["duplicate_legacy_ids"] == [first]
    assert all(r["is_auto_id"] for r in rows[4:7])
    assert rows[-1]["legacy_id"] == "ABC-1"
    assert report["draft_only"] and report["requires_manager_agree"]
    assert cs["approvals"] == []


def test_import_receipt_preserves_source_roles(tmp_path: Path) -> None:
    """Swapping two empty plans changes the review even with identical task rows."""
    active = tmp_path / "active.md"
    active.write_text("- [ ] LAB-1 keep this task\n", encoding="utf-8")
    left, right = tmp_path / "backend.md", tmp_path / "frontend.md"
    for path in (left, right):
        path.write_bytes(b"")
    base = ["import-scan", "--namespace", "LAB", "--source-root", str(tmp_path), "--json"]

    def scan(plan: Path, todo: Path, *pins: str, reverse: bool = False) -> str:
        args = base.copy()
        for source in (plan, active) if reverse else (active, plan):
            args.extend(["--planning-file", str(source)])
        output = io.StringIO()
        status = main([*args, "--untracked-todo", str(todo), *pins], stdout=output)
        assert status == (2 if pins and todo == left else 0)
        return output.getvalue()

    raw = scan(left, right)
    assert scan(left, right, reverse=True) == raw
    before = json.loads(raw)["changeset"]
    after = json.loads(scan(right, left))["changeset"]
    assert before["base_definitions"] == after["base_definitions"]
    assert len(before["patches"]) == 1
    assert before["patches"] == after["patches"]
    assert before["changeset_id"] != after["changeset_id"]
    report_pin = ("--expect-report-sha256", hashlib.sha256(raw.encode()).hexdigest())
    draft_pin = ("--expect-changeset", before["changeset_id"])
    receipt = json.loads(scan(left, right, *draft_pin, *report_pin, reverse=True))
    assert receipt["source_count"] == 3 and receipt["report_sha256"] == report_pin[1]
    for pin in (draft_pin, report_pin):
        assert json.loads(scan(right, left, *pin))["status"] == "refused"

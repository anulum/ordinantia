# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — read-only planning/SQLite importers and per-group discrepancy reports (D08 r3)
"""Import group plans, untracked TODO files and WAL-safe SQLite boards without root-disk scratch."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast
from urllib.parse import quote

from ordinantia.jcs import jcs_sha256
from ordinantia.schema_validation import validate_instance

_CHECKBOX_RE: Final = re.compile(r"^\s*[-*]\s+\[(?P<mark>[ xX])\]\s+(?P<text>.+?)\s*$")
_TABLE_ITEM_RE: Final = re.compile(
    r"^\|\s*(?P<legacy>[A-Z][A-Z0-9_-]{1,20})\s*\|\s*(?P<title>[^|]{3,160})\|"
)
_LEGACY_ID_RE: Final = re.compile(r"\b([A-Z]{2,10}-[0-9]{1,5})\b")
_SECRET_RE: Final = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN\s+PRIVATE\s+KEY)"
)
_PII_RE: Final = re.compile(
    r"(?:\b\d{3}-\d{2}-\d{4}\b|\bpatient_id\b|\bbiometric_raw\b|\bhealth_diagnosis\b|\beeg_raw_sample\b)",
    re.IGNORECASE,
)


TMPFS_MAGIC: Final = 0x01021994
RAMFS_MAGIC: Final = 0x858458F6
_RAM_FS_MAGICS: Final[frozenset[int]] = frozenset({TMPFS_MAGIC, RAMFS_MAGIC})


class _LinuxStatfs(ctypes.Structure):
    """Minimal Linux ``struct statfs`` prefix exposing ``f_type``."""

    _fields_ = [("f_type", ctypes.c_long), ("_pad", ctypes.c_byte * 256)]


def _detect_fs_type(path: Path) -> int:
    """Return the filesystem magic number for ``path`` via ``statfs(2)``."""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    buf = _LinuxStatfs()
    if libc.statfs(os.fsencode(path), ctypes.byref(buf)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(path))
    return int(buf.f_type) & 0xFFFFFFFF


def _os_root_device() -> int:
    """Return the filesystem device identifier of the OS root mount."""
    return os.stat(Path(os.sep)).st_dev


def _system_temp_roots() -> tuple[Path, ...]:
    """Return resolved OS default temporary roots without literal hardcoded temp strings."""
    roots: list[Path] = [Path(os.sep, "tmp"), Path(os.sep, "var", "tmp")]
    if not any(os.environ.get(var) for var in ("TMPDIR", "TEMP", "TMP")):
        roots.append(Path(tempfile.gettempdir()))
    return tuple(roots)


@dataclass(frozen=True)
class ImportedCandidate:
    """One read-only candidate work item extracted from a Markdown or SQLite source."""

    legacy_id: str
    title: str
    state: str
    source_path: str
    source_sha256: str
    tracked: bool
    is_auto_id: bool
    missing_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialise candidate metadata to a JSON-compatible dictionary."""
        return {
            "legacy_id": self.legacy_id,
            "title": self.title,
            "state": self.state,
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "tracked": self.tracked,
            "is_auto_id": self.is_auto_id,
            "missing_fields": list(self.missing_fields),
        }


def redact_sensitive_text(text: str) -> tuple[str, int]:
    """Redact secrets (VAL-29) and personal/biometric/health tokens (VAL-31) from free text."""
    redacted, n_sec = _SECRET_RE.subn("[REDACTED-SECRET]", text)
    redacted, n_pii = _PII_RE.subn("[REDACTED-PII]", redacted)
    return redacted, n_sec + n_pii


_TASK_QUERIES: Final = {
    "tasks": "SELECT * FROM main.tasks",
    "work_items": "SELECT * FROM main.work_items",
    "items": "SELECT * FROM main.items",
}


def _task_rows(
    conn: sqlite3.Connection,
    table: str,
    id_col: str,
    title_col: str,
    state_col: str | None,
) -> Iterator[tuple[str, str, str]]:
    """Let SQLite return only the selected fields, even for arbitrary legacy names."""
    fields = {id_col, title_col}
    if state_col is not None:
        fields.add(state_col)

    def authorise(
        action: int,
        source: str | None,
        column: str | None,
        database: str | None,
        trigger: str | None,
    ) -> int:
        if action == sqlite3.SQLITE_READ:
            if database == "main" and source == table and column in fields and trigger is None:
                return sqlite3.SQLITE_OK
            # SQLite substitutes NULL before converting any unselected field to Python.
            return sqlite3.SQLITE_IGNORE
        return sqlite3.SQLITE_OK if action == sqlite3.SQLITE_SELECT else sqlite3.SQLITE_DENY

    conn.set_authorizer(authorise)
    try:
        cursor = conn.execute(_TASK_QUERIES[table.lower()])
        positions = {item[0]: index for index, item in enumerate(cursor.description)}
        for row in cursor:
            state = str(row[positions[state_col]]) if state_col is not None else "ready"
            yield str(row[positions[id_col]]), str(row[positions[title_col]]), state
    finally:
        conn.set_authorizer(None)


def _deterministic_uuidv7_changeset_id(seed_hex: str) -> str:
    """Derive a deterministic RFC 9562 UUIDv7-shaped changeset_id from a 64-hex digest."""
    h = seed_hex[:32]
    variant = "89ab"[int(h[16], 16) % 4]
    return f"cs-{h[0:8]}-{h[8:12]}-7{h[13:16]}-{variant}{h[17:20]}-{h[20:32]}"


def validate_non_root_scratch_root(
    scratch_root: Path,
    *,
    allowed_scratch_roots: Sequence[Path],
    system_temp_roots: Sequence[Path] | None = None,
    root_device: int | None = None,
    fs_type_getter: Callable[[Path], int] | None = None,
) -> Path:
    """Validate ``scratch_root`` against an explicit allowlist, OS root, temp and RAM-fs guards."""
    resolved = scratch_root.resolve()
    if not resolved.is_dir():
        raise ValueError(f"D08 scratch_root must be an existing directory: {resolved}")
    allowed = tuple(p.resolve() for p in allowed_scratch_roots)
    if not allowed:
        raise ValueError("D08 scratch_root requires a non-empty allowed_scratch_roots allowlist")
    if not any(resolved == root or resolved.is_relative_to(root) for root in allowed):
        raise ValueError(f"D08 scratch_root is not under configured allowlist: {resolved}")
    temp_roots = tuple(system_temp_roots) if system_temp_roots is not None else _system_temp_roots()
    for sys_tmp in temp_roots:
        sys_res = sys_tmp.resolve()
        if resolved == sys_res or resolved.is_relative_to(sys_res):
            raise ValueError(f"D08 scratch_root must not resolve under system temp: {resolved}")
    eff_root_dev = _os_root_device() if root_device is None else root_device
    if os.stat(resolved).st_dev == eff_root_dev:
        raise ValueError(f"D08 scratch_root must not reside on the OS root filesystem: {resolved}")
    probe_fs = _detect_fs_type if fs_type_getter is None else fs_type_getter
    fs_magic = probe_fs(resolved)
    if fs_magic in _RAM_FS_MAGICS:
        raise ValueError(
            f"D08 scratch_root must not reside on RAM-backed tmpfs/ramfs (0x{fs_magic:x}): "
            f"{resolved}"
        )
    return resolved


def _snapshot_source_meta(paths: Sequence[Path]) -> list[tuple[Path, int, int]]:
    return [(p, p.stat().st_size, p.stat().st_mtime_ns) for p in paths]


def _digest_sqlite_with_wal(db_path: Path) -> str:
    """Hash main SQLite file plus ``-wal`` sidecar (when present) so WAL writes change digest."""
    h = hashlib.sha256(db_path.read_bytes())
    wal = Path(f"{db_path}-wal")
    if wal.is_file():
        h.update(b"\x00WAL\x00")
        h.update(wal.read_bytes())
    return h.hexdigest()


@contextlib.contextmanager
def open_readonly_sqlite(
    db_path: Path,
    *,
    scratch_root: Path,
    allowed_scratch_roots: Sequence[Path],
    allocatable_ratio: float = 0.80,
    max_copy_attempts: int = 3,
    system_temp_roots: Sequence[Path] | None = None,
    root_device: int | None = None,
    fs_type_getter: Callable[[Path], int] | None = None,
) -> Iterator[sqlite3.Connection]:
    """Open a verified private read-only copy of ``db_path`` under an allowlisted scratch volume."""
    if not (0.0 < allocatable_ratio <= 1.0):
        raise ValueError("allocatable_ratio must be in (0.0, 1.0]")
    if max_copy_attempts < 1:
        raise ValueError("max_copy_attempts must be >= 1")
    resolved = db_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"SQLite source does not exist: {resolved}")
    validated_scratch = validate_non_root_scratch_root(
        scratch_root,
        allowed_scratch_roots=allowed_scratch_roots,
        system_temp_roots=system_temp_roots,
        root_device=root_device,
        fs_type_getter=fs_type_getter,
    )

    with tempfile.TemporaryDirectory(
        prefix="ordinantia_ro_sqlite_",
        dir=str(validated_scratch),
    ) as tmp_dir:
        tmp_root = Path(tmp_dir)
        priv_db = tmp_root / resolved.name
        for attempt in range(1, max_copy_attempts + 1):
            sources = [resolved]
            wal_sidecar = Path(f"{resolved}-wal")
            if wal_sidecar.is_file():
                sources.append(wal_sidecar)
            meta_before = _snapshot_source_meta(sources)
            needed_bytes = sum(size for _p, size, _mt in meta_before)
            free_bytes = shutil.disk_usage(validated_scratch).free
            allocatable_bytes = int(free_bytes * allocatable_ratio)
            if needed_bytes > allocatable_bytes:
                raise OSError(
                    f"D08 scratch volume lacks allocatable free space: "
                    f"need {needed_bytes} B > {allocatable_bytes} B"
                )
            attempt_dir = tmp_root / f"attempt_{attempt}"
            attempt_dir.mkdir()
            priv_db = attempt_dir / resolved.name
            shutil.copyfile(resolved, priv_db)
            for src in sources[1:]:
                shutil.copyfile(src, attempt_dir / src.name)
            meta_after = _snapshot_source_meta(sources)
            if meta_after == meta_before:
                break
        else:
            raise RuntimeError(
                f"D08 source SQLite changed during copy after {max_copy_attempts} attempts "
                "(torn checkpoint guard)"
            )

        uri = f"file:{quote(priv_db.as_posix())}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            conn.execute("PRAGMA query_only = ON")
            qc_row = conn.execute("PRAGMA quick_check").fetchone()
            if qc_row != ("ok",):
                raise RuntimeError(f"D08 SQLite copy failed PRAGMA quick_check: {qc_row!r}")
            yield conn
        finally:
            conn.close()


def scan_markdown_file_readonly(
    path: Path,
    *,
    display_path: str,
    tracked: bool,
) -> tuple[list[ImportedCandidate], str, int]:
    """Extract candidate work items from one Markdown planning/TODO file without modifying it."""
    raw_before = path.read_bytes()
    digest_before = hashlib.sha256(raw_before).hexdigest()
    path_tag = hashlib.sha256(display_path.encode("utf-8")).hexdigest()[:8].upper()
    text = raw_before.decode("utf-8", errors="replace")
    candidates: list[ImportedCandidate] = []
    redactions = 0
    auto_idx = 0
    for line in text.splitlines():
        m_chk = _CHECKBOX_RE.match(line)
        if m_chk is not None:
            auto_idx += 1
            raw_title = m_chk.group("text").strip()
            clean_title, n_red = redact_sensitive_text(raw_title)
            redactions += n_red
            leg_match = _LEGACY_ID_RE.search(clean_title)
            if leg_match:
                legacy_id = leg_match.group(1)
                is_auto = False
            else:
                legacy_id = f"MD-{path_tag}-{auto_idx:04d}"
                is_auto = True
            state = "done" if m_chk.group("mark").lower() == "x" else "ready"
            candidates.append(
                ImportedCandidate(
                    legacy_id=legacy_id,
                    title=clean_title[:160],
                    state=state,
                    source_path=display_path,
                    source_sha256=digest_before,
                    tracked=tracked,
                    is_auto_id=is_auto,
                    missing_fields=("severity", "estimate_hours", "acceptance"),
                )
            )
            continue
        m_tbl = _TABLE_ITEM_RE.match(line)
        if m_tbl is not None:
            raw_leg = m_tbl.group("legacy").strip()
            if raw_leg.lower() in {"id", "item", "draft", "status", "rule", "code", "name"}:
                continue
            clean_title, n_red = redact_sensitive_text(m_tbl.group("title").strip())
            redactions += n_red
            candidates.append(
                ImportedCandidate(
                    legacy_id=raw_leg,
                    title=clean_title[:160],
                    state="ready",
                    source_path=display_path,
                    source_sha256=digest_before,
                    tracked=tracked,
                    is_auto_id=False,
                    missing_fields=("severity", "estimate_hours", "acceptance"),
                )
            )
    digest_after = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest_after != digest_before:
        raise RuntimeError(f"read-only invariant broken for {display_path}")
    return candidates, digest_before, redactions


def scan_sqlite_tasks_readonly(
    db_path: Path,
    *,
    scratch_root: Path,
    allowed_scratch_roots: Sequence[Path],
    allocatable_ratio: float = 0.80,
    max_copy_attempts: int = 3,
    system_temp_roots: Sequence[Path] | None = None,
    root_device: int | None = None,
    fs_type_getter: Callable[[Path], int] | None = None,
) -> tuple[list[ImportedCandidate], str, int]:
    """Read candidate items from a verified private allowlisted copy of ``db_path``."""
    candidates: list[ImportedCandidate] = []
    redactions = 0
    with open_readonly_sqlite(
        db_path,
        scratch_root=scratch_root,
        allowed_scratch_roots=allowed_scratch_roots,
        allocatable_ratio=allocatable_ratio,
        max_copy_attempts=max_copy_attempts,
        system_temp_roots=system_temp_roots,
        root_device=root_device,
        fs_type_getter=fs_type_getter,
    ) as conn:
        digest = _digest_sqlite_with_wal(db_path.resolve())
        # SQLite folds ASCII identifiers. Keep original spellings for the projection.
        tables = {
            str(row[0]): str(row[1])
            for row in conn.execute(
                "SELECT lower(name), name FROM main.sqlite_master WHERE type='table' "
                "AND name COLLATE NOCASE IN ('tasks', 'work_items', 'items')"
            )
        }
        target_table = next((tables[t] for t in _TASK_QUERIES if t in tables), None)
        if target_table is not None:
            columns = {
                str(row[0]): str(row[1])
                for row in conn.execute(
                    "SELECT lower(name), name FROM pragma_table_info(?, 'main') ORDER BY cid",
                    (target_table,),
                )
            }
            cols = list(columns.values())
            id_col = columns.get("id", cols[0])
            title_col = columns.get("title", cols[1] if len(cols) > 1 else id_col)
            state_col = columns.get("status", columns.get("state"))
            for legacy_id, title, state in _task_rows(
                conn, target_table, id_col, title_col, state_col
            ):
                clean_title, n_red = redact_sensitive_text(title)
                redactions += n_red
                candidates.append(
                    ImportedCandidate(
                        legacy_id=legacy_id,
                        title=clean_title[:160],
                        state=state,
                        source_path=db_path.name,
                        source_sha256=digest,
                        tracked=False,
                        is_auto_id=False,
                        missing_fields=("severity", "estimate_hours", "acceptance"),
                    )
                )
    return candidates, digest, redactions


def import_namespace_readonly(
    namespace: str,
    *,
    planning_files: Sequence[Path] = (),
    untracked_todo_files: Sequence[Path] = (),
    sqlite_db_path: Path | None = None,
    scratch_root: Path | None = None,
    allowed_scratch_roots: Sequence[Path] = (),
    allocatable_ratio: float = 0.80,
    max_copy_attempts: int = 3,
    system_temp_roots: Sequence[Path] | None = None,
    root_device: int | None = None,
    fs_type_getter: Callable[[Path], int] | None = None,
    base_root: Path | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Run zero-mutation D08 import for ``namespace`` returning (changeset, discrepancy_report)."""
    all_candidates: list[ImportedCandidate] = []
    base_definitions: dict[str, str] = {}
    untracked_inventory: list[dict[str, object]] = []
    redactions_total = 0

    def _rel(p: Path) -> str:
        if base_root is not None:
            try:
                return p.resolve().relative_to(base_root.resolve()).as_posix()
            except ValueError:
                return p.name
        return p.name

    for p in sorted(planning_files):
        if p.is_file():
            rel = _rel(p)
            items, sha, n_red = scan_markdown_file_readonly(p, display_path=rel, tracked=True)
            all_candidates.extend(items)
            base_definitions[rel] = sha
            redactions_total += n_red

    for p in sorted(untracked_todo_files):
        if p.is_file():
            rel = _rel(p)
            items, sha, n_red = scan_markdown_file_readonly(p, display_path=rel, tracked=False)
            all_candidates.extend(items)
            base_definitions[rel] = sha
            redactions_total += n_red
            untracked_inventory.append(
                {
                    "path": rel,
                    "tracked": False,
                    "source_sha256": sha,
                    "candidate_count": len(items),
                    "preserved_untouched": True,
                }
            )

    sqlite_ids: set[str] = set()
    markdown_ids: set[str] = {c.legacy_id for c in all_candidates}
    if sqlite_db_path is not None and sqlite_db_path.is_file():
        if scratch_root is None:
            raise ValueError(
                "D08 SQLite import requires explicit non-root scratch_root (no temp fallback)"
            )
        db_items, db_sha, n_red = scan_sqlite_tasks_readonly(
            sqlite_db_path,
            scratch_root=scratch_root,
            allowed_scratch_roots=allowed_scratch_roots,
            allocatable_ratio=allocatable_ratio,
            max_copy_attempts=max_copy_attempts,
            system_temp_roots=system_temp_roots,
            root_device=root_device,
            fs_type_getter=fs_type_getter,
        )
        sqlite_ids = {c.legacy_id for c in db_items}
        all_candidates.extend(db_items)
        base_definitions[_rel(sqlite_db_path)] = db_sha
        redactions_total += n_red

    # Only report genuine explicit legacy-ID collisions (path-scoped auto IDs never collide)
    seen_explicit: set[str] = set()
    duplicate_legacy_ids: list[str] = []
    for cand in all_candidates:
        if cand.is_auto_id:
            continue
        if cand.legacy_id in seen_explicit and cand.legacy_id not in duplicate_legacy_ids:
            duplicate_legacy_ids.append(cand.legacy_id)
        seen_explicit.add(cand.legacy_id)

    lock_seed = jcs_sha256(
        {
            "namespace": namespace,
            "base_definitions": base_definitions,
            "candidate_count": len(all_candidates),
        }
    )
    patches: list[dict[str, object]] = [
        {
            "op": "add",
            "path": f"/imports/{namespace}/{idx:04d}",
            "value": cand.to_dict(),
        }
        for idx, cand in enumerate(all_candidates)
    ]
    if not patches:
        patches.append(
            {
                "op": "add",
                "path": f"/imports/{namespace}/empty_snapshot",
                "value": {"namespace": namespace, "candidate_count": 0},
            }
        )

    changeset: dict[str, object] = {
        "schema_version": "plan_changeset.v1",
        "changeset_id": _deterministic_uuidv7_changeset_id(lock_seed),
        "template_id": "migration",
        "template_version": "1.0.0",
        "effective_profile_lock_sha256": lock_seed,
        "namespaces": [namespace],
        "base_definitions": base_definitions,
        "patches": patches,
        "approvals": [],
        "pending_requests": [],
        "plan_admission_attestation_sha256": None,
    }
    schema_errors = validate_instance("plan_changeset.v1", changeset)
    if schema_errors:
        raise ValueError("; ".join(schema_errors))

    discrepancies: dict[str, object] = {
        "namespace": namespace,
        "changeset_id": changeset["changeset_id"],
        "requires_manager_agree": True,
        "zero_automatic_deletion": True,
        "total_candidates": len(all_candidates),
        "tracked_source_files": len(base_definitions) - len(untracked_inventory),
        "untracked_todo_files": untracked_inventory,
        "duplicate_legacy_ids": sorted(duplicate_legacy_ids),
        "missing_required_fields_count": sum(1 for c in all_candidates if c.missing_fields),
        "redactions_applied": redactions_total,
        "sqlite_only_ids": sorted(sqlite_ids - markdown_ids),
        "markdown_only_ids": sorted(markdown_ids - sqlite_ids) if sqlite_db_path else [],
    }
    return changeset, discrepancies


def render_discrepancy_markdown(report: dict[str, object]) -> str:
    """Render a deterministic Markdown discrepancy report for group manager review."""
    ns = str(report["namespace"])
    untracked = cast(list[dict[str, object]], report["untracked_todo_files"])
    dups = cast(list[str], report["duplicate_legacy_ids"])
    lines = [
        f"# D08 Read-Only Import Discrepancy Report — `{ns}`",
        "",
        f"- **Draft Change-Set ID:** `{report['changeset_id']}`",
        f"- **Manager Approval Required (`AGREE`):** `{report['requires_manager_agree']}`",
        f"- **Zero Automatic Deletion:** `{report['zero_automatic_deletion']}`",
        f"- **Total Discovered Candidates:** `{report['total_candidates']}`",
        f"- **Missing Triage Fields (`severity`/`estimate_hours`/`acceptance`):** "
        f"`{report['missing_required_fields_count']}`",
        f"- **Sensitive Redactions Applied (`VAL-29`/`VAL-31`):** `{report['redactions_applied']}`",
        f"- **Duplicate Explicit Legacy IDs:** `{', '.join(dups) if dups else 'none'}`",
        "",
        "## Untracked (`tracked: false`) Repository TODO Files Preserved Untouched",
        "",
    ]
    if untracked:
        for row in untracked:
            lines.append(
                f"- `{row['path']}` (`tracked: false`, candidates: `{row['candidate_count']}`, "
                f"`sha256:{str(row['source_sha256'])[:16]}...`, untouched)"
            )
    else:
        lines.append("- None discovered in this scan.")
    return "\n".join(lines) + "\n"

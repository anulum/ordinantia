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
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, cast
from urllib.parse import quote

from ordinantia.jcs import jcs_sha256
from ordinantia.schema_validation import validate_instance

_TABLE_ITEM_RE: Final = re.compile(
    r"^\|\s*(?P<legacy>[A-Z][A-Z0-9_-]{1,20})\s*\|\s*(?P<title>[^|]{3,})\|"
)
# A slash continues the identity. Never merge a malformed suffix into the base ID.
_LEGACY_ID_RE: Final = re.compile(
    r"([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-[A-Z]*[0-9]+"
    r"(?:(?:/[A-Za-z0-9][A-Za-z0-9_-]*)+(?=$|[\s*`:,;)\]])|(?![\w/-])))"
)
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
    """One read-only candidate work item extracted from a Markdown, TSV or SQLite source."""

    legacy_id: str
    title: str
    state: str
    source_path: str
    source_sha256: str
    tracked: bool
    is_auto_id: bool
    missing_fields: tuple[str, ...]
    source_line: int | None = None
    parent_line: int | None = None
    heading_line: int | None = None
    source_kind: str = "sqlite"
    preview_truncated: bool = False
    row_sha256: str | None = None
    source_fields: dict[str, str] | None = None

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
            "source_line": self.source_line,
            "parent_line": self.parent_line,
            "heading_line": self.heading_line,
            "source_kind": self.source_kind,
            "preview_truncated": self.preview_truncated,
            "row_sha256": self.row_sha256,
            "source_fields": self.source_fields,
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


_LIST_RE = re.compile(r"^(?P<indent>[ \t]*)(?:[-*+]|[0-9]{1,9}[.)])\s+(?P<body>\S.*)$")
_CHECK_RE = re.compile(r"^\[([ xX])\]\s+(\S.*)$")
_LABEL_RE = re.compile(r"^\*\*[^*]+,\s*(?:open|blocked|proposed|pending)\b", re.I)
_FENCE_RE = re.compile(r"^(`{3,}|~{3,})")
_HEADERS = {"ID", "ITEM", "DRAFT", "STATUS", "RULE", "CODE", "NAME"}


def _markdown_row(line: str) -> tuple[str, str, str] | None:
    table = _TABLE_ITEM_RE.match(line)
    if table and table["legacy"] not in _HEADERS:
        return "table", table["legacy"], table["title"].strip()
    item = _LIST_RE.match(line)
    if item:
        body = item["body"]
        check = _CHECK_RE.match(body)
        if check:
            return "checkbox", "done" if check[1].lower() == "x" else "ready", check[2]
        return "list", "review", body
    if _LABEL_RE.match(line):
        return "label", "review", line
    return None


def _markdown_lines(text: str) -> Iterator[tuple[int, str, bool]]:
    # Fenced examples and HTML comments remain visible in the line ledger only.
    fence = ""
    comment = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        if fence:
            if stripped.startswith(fence) and not stripped.strip(fence[0]):
                fence = ""
        elif comment or "<!--" in stripped:
            comment = "-->" not in stripped.rsplit("<!--", 1)[-1]
        elif match := _FENCE_RE.match(stripped):
            fence = match[1]
        else:
            yield number, line.rstrip(), False
            continue
        yield number, line, True


_PROGRAMME_FIELDS: Final = frozenset(
    {
        "task",
        "tasks",
        "owner",
        "repository",
        "role",
        "discipline",
        "scope",
        "clause",
        "gate",
        "required_gate",
        "approved work and acceptance",
        "acceptance",
        "duty",
        "positive",
        "negative",
        "adverse",
        "accept_control",
        "positive_control",
        "refusal_control",
        "main",
        "architecture_sha256",
        "mirror_row_sha256",
        "v19_row_sha256",
    }
)


def _programme_fields(header: list[str], cells: list[str]) -> tuple[dict[str, str], int]:
    """Project only known evidence fields. Control descriptions remain inert text."""
    fields = {}
    redactions = 0
    for key, value in zip(header, cells, strict=True):
        if key in _PROGRAMME_FIELDS:
            fields[key], count = redact_sensitive_text(value.strip())
            redactions += count
    return fields, redactions


_LINEAGE_FIELDS: Final = frozenset(
    [
        "lane",
        "disciplines",
        "programme",
        "ordinal",
        "task",
        "mirror",
        "row_sha256",
        "gate_sha256",
        "placement",
        "text",
        "source_field",
        "reference",
        "physical_line",
        "dispatch",
    ]
)
_LINEAGE_REFERENCES: Final = {
    ("base", "base"): {"gate"},
    ("supplement", "owner"): {
        "scope",
        "role",
        "acceptance",
        "gate",
        "required_gate",
        "proposed_gate",
    },
    ("supplement", "programme_table"): {"programme_table"},
    ("supplement", "matrix_question"): {"original_question"},
}
type _LineageKey = tuple[str, str, str]


def _lineage_fields(
    header: list[str], cells: list[str], seen: set[_LineageKey]
) -> tuple[dict[str, str], int]:
    """Check a review-only link. Upstream row hashes are claims, not proof of origin."""
    row = dict(zip(header, cells, strict=True))
    allowed = _LINEAGE_REFERENCES.get((row["lane"], row["reference"]), set())
    if (
        not all(value.strip() for value in cells)
        or any(value != value.strip() for key, value in row.items() if key != "text")
        or row["dispatch"] != "false"
        or row["source_field"] not in allowed
        or not re.fullmatch("[A-Z][A-Z0-9_-]{1,79}", row["task"])
        or not re.fullmatch("[1-9][0-9]*", row["ordinal"])
        or not re.fullmatch("[1-9][0-9]*", row["physical_line"])
        or not re.fullmatch("[0-9a-f]{64}", row["row_sha256"])
        or hashlib.sha256(row["text"].encode()).hexdigest() != row["gate_sha256"]
    ):
        raise ValueError("invalid TSV lineage link")
    redactions = 0
    for field, value in row.items():
        row[field], count = redact_sensitive_text(value)
        redactions += count
    key = (row["lane"], row["programme"], row["ordinal"])
    if key in seen:
        raise ValueError("duplicate lineage coordinate")
    seen.add(key)
    return row, redactions


def _scan_tsv(
    path: Path,
    display_path: str,
    tracked: bool,
    ledger: dict[str, object],
    lineage_keys: set[_LineageKey],
) -> tuple[list[ImportedCandidate], str, int]:
    """Keep each physical obligation separate, including plural task cells."""
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    lines = raw.decode("utf-8-sig").splitlines()
    header = [name.strip().lower() for name in lines[0].split("\t")] if lines else []
    keys = [i for i, name in enumerate(header) if name in {"task", "tasks"}]
    if len(keys) != 1 or len(set(header)) != len(header):
        raise ValueError("TSV requires unique headers and one task or tasks column")
    columns = set(header)
    # Never downgrade damaged lineage to a task-only draft. Recognise a
    # renamed export even if either pair of provenance columns was dropped.
    lineage = (
        path.name.lower() == "lineage.tsv"
        or {"source_field", "reference"} <= columns
        or {"gate_sha256", "physical_line"} <= columns
    )
    if lineage and (columns != _LINEAGE_FIELDS or len(lines) < 2):
        raise ValueError("invalid TSV lineage header or empty inventory")
    candidates = []
    pending = []
    redactions = 0
    for number, line in enumerate(lines[1:], 2):
        cells = line.split("\t")
        if lineage:
            if len(cells) != len(header):
                raise ValueError("invalid TSV lineage width")
            fields, count = _lineage_fields(header, cells, lineage_keys)
        elif len(cells) != len(header) or not cells[keys[0]].strip():
            pending.append(number)
            continue
        else:
            fields, count = _programme_fields(header, cells)
        clean = fields[header[keys[0]]]
        redactions += count
        explicit = re.fullmatch(r"[A-Z][A-Z0-9_-]{1,79}", clean)
        candidates.append(
            ImportedCandidate(
                legacy_id=clean if explicit else f"ROW-{digest[:12]}-{number}",
                is_auto_id=not explicit,
                title=clean[:160],
                preview_truncated=len(clean) > 160,
                state="review",
                source_path=display_path,
                source_line=number,
                source_kind="tsv",
                source_fields=fields,
                source_sha256=digest,
                tracked=tracked,
                row_sha256=hashlib.sha256(line.encode()).hexdigest(),
                missing_fields=("severity", "estimate_hours", "acceptance"),
            )
        )
    if path.read_bytes() != raw:
        raise RuntimeError(f"read-only invariant broken for {display_path}")
    ledger[display_path] = {
        "source_sha256": digest,
        "tracked": tracked,
        "task_column": header[keys[0]],
        "unmapped_column_indices": [
            i
            for i, key in enumerate(header)
            if key not in (_LINEAGE_FIELDS if lineage else _PROGRAMME_FIELDS)
        ],
        "candidate_count": len(candidates),
        "review_lines": pending,
        "header_line": 1,
    }
    return candidates, digest, redactions


def _table_cells(line: str) -> list[str]:
    return [
        part.strip() for part in re.split(r"(?<!\\)\|", line.removeprefix("|").removesuffix("|"))
    ]


def _table_separator(lines: list[str], number: int) -> list[str] | None:
    """Read the separator immediately after a one-based header line."""
    if number >= len(lines) or not lines[number].startswith("|"):
        return None
    cells = _table_cells(lines[number].rstrip())
    return cells if all(re.fullmatch(r":?-+:?", cell) for cell in cells) else None


def _register_header_issue(cells: list[str], separator: list[str]) -> str | None:
    """Distinguish malformed outcome registers from ordinary Markdown tables."""
    names = tuple(c.casefold() for c in cells)
    if names[:3] not in {
        ("item", "status", "priority"),
        ("private finding", "status", "priority"),
        ("owning task ids", "priority", "source-recorded status"),
        ("task", "priority", "current owner status"),
        ("id", "status", "existing ownership"),
        ("id", "priority", "status"),
        ("card", "owner and change", "acceptance and release decision"),
    }:
        return None
    if len(cells) != len(separator):
        return "column_count_mismatch"
    return None if names in _REGISTERS else "unsupported_register_header"


def _table_structure(text: str) -> dict[str, str]:
    """Keep valid headings and owning-register links as review evidence."""
    lines = text.splitlines()
    structure: dict[str, str] = {}
    directory = False
    held = False
    for number, line, skip in _markdown_lines(text):
        if skip or line.lstrip().startswith("#") or (number > 1 and not lines[number - 2].strip()):
            directory = held = False
        if skip or not line.startswith("|"):
            directory = False
            if held:
                structure[str(number)] = "unsupported_register_row"
            continue
        cells = _table_cells(line)
        following = _table_separator(lines, number)
        if following is not None:
            issue = _register_header_issue(cells, following)
            held = issue is not None
            if issue is not None:
                directory = False
                structure[str(number)] = issue
                structure[str(number + 1)] = "separator"
                continue
            if len(cells) != len(following):
                continue
            structure[str(number)] = "structural_header"
            structure[str(number + 1)] = "separator"
            directory = [c.casefold() for c in cells] == [
                "registered project",
                "owning register",
            ]
            continue
        if held:
            structure.setdefault(str(number), "unsupported_register_row")
        if (
            directory
            and len(cells) == 2
            and all(
                re.fullmatch(r"\[[^\]]+\]\([^)]+\)", part.strip()) for part in cells[1].split("·")
            )
        ):
            structure[str(number)] = "navigation"
    return structure


_COLUMN_NAMES: Final = {
    "id": "id",
    "#": "id",
    "track": "track",
    "work item": "work_item",
    "item": "work_item",
    "depends on": "depends_on",
    "acceptance gate": "acceptance",
    "acceptance and gates": "acceptance",
    "acceptance": "acceptance",
    "gate:": "acceptance",
    "gate": "acceptance",
    "owner": "owner",
    "builder": "builder",
    "status": "status",
    "state": "status",
    "next action": "next_action",
    "updated (utc)": "updated_utc",
    "row id": "id",
    "task": "work_item",
    "atomic work unit": "work_item",
    "target repository": "repository",
    "repository": "repository",
    "priority": "priority",
    "owner seat": "owner",
    "owner of next step": "next_owner",
    "owner / requester": "owner_requester",
    "next": "next_action",
    "updated": "updated",
    "note": "note",
    "date": "date",
    "topic": "work_item",
    "invention": "work_item",
    "key file": "key_file",
    "urgency": "urgency",
    "prior request / topic": "work_item",
    "closed (utc)": "closed_utc",
    "verified (utc)": "verified_utc",
    "settling evidence (canonical record path & sha-256 proof)": "settlement",
    "settling evidence (commit sha / canonical record path)": "settlement",
    "source": "source",
    "settled by or gate": "settlement_or_gate",
    "machine-checkable gate": "acceptance",
}


def _column_name(name: str) -> str:
    if re.fullmatch(r"acceptance gate \(dod [0-9]{4}-[0-9]{2}-[0-9]{2}\)", name):
        return "acceptance"
    return _COLUMN_NAMES.get(name, "")


def _work_columns(cells: list[str]) -> list[str]:
    """Select only known source columns and reject ambiguous aliases."""
    names = [cell.casefold().removesuffix(" (one reviewed commit)") for cell in cells]
    if names == ["item", "status", "exact reason"]:
        return ["id", "status", "exact_reason"]
    if names == ["finding", "state", "accountable owner", "acceptance / next action"]:
        return ["id", "status", "owner", "acceptance_or_next_action"]
    if names == ["finding", "state", "owner", "acceptance"]:
        return ["id", "status", "owner", "acceptance"]
    columns = [_column_name(name) for name in names]
    if columns == [
        "priority",
        "work_item",
        "repository",
        "owner",
        "depends_on",
        "acceptance",
        "status",
    ]:
        return columns
    if (
        "" in columns
        or len(set(columns)) != len(columns)
        or not {"id", "work_item"} <= set(columns)
    ):
        return []
    return columns


def _project_cells(columns: list[str], cells: list[str]) -> tuple[str, dict[str, str], int]:
    fields = {}
    count = 0
    for key, value in zip(columns, cells, strict=True):
        fields[key], n = redact_sensitive_text(value)
        count += n
    item_id = fields.pop("id", "").removeprefix("`").removesuffix("`")
    if re.fullmatch(r"[0-9]+[a-z]?", item_id):
        fields["ordinal"] = item_id
        item_id = ""
    return item_id, fields, count


def _valid_row_key(item_id: str, fields: dict[str, str]) -> bool:
    if item_id:
        return bool(re.fullmatch(r"[A-Z][A-Z0-9_-]{1,79}(?:[.][0-9]+)?", item_id))
    return bool(fields.get("work_item") and ("ordinal" in fields or "priority" in fields))


_REGISTERS: Final = {
    ("id", "priority", "status", "finding", "next step"): (
        "id",
        "priority",
        "status",
        "finding",
        "next_step",
    ),
    (
        "owning task ids",
        "priority",
        "source-recorded status",
        "complete owning plan",
        "original records",
    ): ("id", "priority", "source_recorded_status", "complete_owning_plan", "original_records"),
    ("task", "priority", "current owner status", "plan"): (
        "id",
        "priority",
        "current_owner_status",
        "plan",
    ),
    ("id", "status", "existing ownership", "detailed work package", "dependencies"): (
        "id",
        "status",
        "existing_ownership",
        "detailed_work_package",
        "dependencies",
    ),
    ("card", "owner and change", "acceptance and release decision"): (
        "id",
        "owner_and_change",
        "acceptance_and_release_decision",
    ),
    ("item", "status", "priority", "required outcome"): (
        "id",
        "status",
        "priority",
        "required_outcome",
    ),
    ("item", "status", "priority", "owner", "required outcome"): (
        "id",
        "status",
        "priority",
        "owner",
        "required_outcome",
    ),
    ("private finding", "status", "priority", "owning project/group", "required outcome"): (
        "id",
        "status",
        "priority",
        "owning_project_group",
        "required_outcome",
    ),
    ("id", "outcome", "state", "owner", "specification"): (
        "id",
        "work_item",
        "status",
        "owner",
        "specification",
    ),
}


def _mark_ambiguous_tail(
    rows: dict[int, tuple[list[str], str]],
    structure: dict[str, str],
    start: int,
    end: int,
    number: int,
) -> None:
    """Return the whole ambiguous span to manual review."""
    rows.pop(start, None)
    structure[str(start)] = "ambiguous_register_end"
    for extra in range(end + 1, number + 1):
        structure[str(extra)] = f"ambiguous_tail_of:{start}"


def _register_rows(text: str, structure: dict[str, str]) -> dict[int, tuple[list[str], str]]:
    """Keep wrapped outcome rows together and account for each physical line."""
    rows: dict[int, tuple[list[str], str]] = {}
    columns: list[str] = []
    start = previous = end = 0
    parts: list[str] = []
    for number, line, skip in _markdown_lines(text):
        if skip or number != previous + 1 or line.lstrip().startswith("#"):
            columns = []
            parts.clear()
        previous = number
        if structure.get(str(number)) == "structural_header":
            names = tuple(cell.casefold() for cell in _table_cells(line))
            columns = list(_REGISTERS.get(names, ()))
            parts.clear()
            start = end = 0
        elif columns and str(number) not in structure:
            closed = line.endswith("|") and not line.endswith("\\|")
            if line.startswith("|"):
                if end and end != number - 1:
                    columns = []
                    continue
                start, end = number, 0
                parts = [line]
                structure[str(start)] = "unterminated_register_row"
            elif parts:
                parts.append(line)
                structure[str(number)] = f"continuation_of:{start}"
            elif end and closed:
                # Two possible closing delimiters. Do not promote intervening bullets.
                _mark_ambiguous_tail(rows, structure, start, end, number)
                end = number
                continue
            else:
                continue
            if closed:
                end = number
                rows[start] = (columns, "\n".join(parts))
                del structure[str(start)]
                parts = []
    return rows


def _register_key(item_id: str, fields: dict[str, str]) -> str:
    """Preserve compound IDs, separating a title only at an explicit em dash."""
    if "original_records" in fields and re.fullmatch(
        r"[A-Z][A-Za-z0-9_-]{0,78}:[A-Za-z0-9_-]{1,80}", item_id
    ):
        return item_id
    key, _, title = item_id.partition(" — ")
    if not 2 <= len(key) <= 160 or not re.fullmatch(
        r"[A-Z][A-Za-z0-9_-]*(?:[./][A-Za-z0-9_-]+)*", key
    ):
        return ""
    if title:
        fields["item_title" if "work_item" in fields else "work_item"] = title
    return key


def _table_candidate(
    columns: list[str], cells: list[str], register: bool
) -> tuple[str, dict[str, str], int] | None:
    """Validate a projected key using the grammar for its table."""
    item_id, fields, count = _project_cells(columns, cells)
    if register:
        item_id = _register_key(item_id, fields)
        valid = bool(item_id)
    else:
        valid = _valid_row_key(item_id, fields)
    return (item_id, fields, count) if valid else None


def _work_tables(
    text: str, structure: dict[str, str]
) -> dict[int, tuple[str, dict[str, str], int]]:
    """Bind only contiguous table rows. Never shift a field across a missing cell."""
    tables = {}
    registers = _register_rows(text, structure)
    columns: list[str] = []
    previous = 0
    for number, line, skip in _markdown_lines(text):
        if number != previous + 1:
            columns = []
        previous = number
        if skip and re.fullmatch(r"\|.*<!--.*-->.*\|\s*", line):
            structure[str(number)] = "inline_comment"
            continue
        if skip or not line.startswith("|"):
            columns = []
            continue
        if number in registers:
            columns, line = registers[number]
        cells = _table_cells(line)
        reason = structure.get(str(number))
        if reason == "structural_header":
            columns = _work_columns(cells)
        elif columns and not reason:
            if len(cells) != len(columns):
                structure[str(number)] = "column_count_mismatch"
                continue
            candidate = _table_candidate(columns, cells, number in registers)
            if candidate is not None:
                tables[number] = candidate
            else:
                structure[str(number)] = "unresolved_identifier"
    return tables


def _align_parents(line: str, parents: list[tuple[int, int]]) -> int:
    indent = len(line) - len(line.lstrip(" \t"))
    indent = len(line[:indent].expandtabs(4))
    while parents and parents[-1][0] >= indent:
        parents.pop()
    return indent


def _scan_plan(
    path: Path,
    display_path: str,
    tracked: bool,
    ledger: dict[str, object],
    lineage_keys: set[_LineageKey],
) -> tuple[list[ImportedCandidate], str, int]:
    if path.suffix.lower() == ".tsv":
        return _scan_tsv(path, display_path, tracked, ledger, lineage_keys)
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    tag = hashlib.sha256(display_path.encode()).hexdigest()[:8].upper()
    candidates: list[ImportedCandidate] = []
    pending: list[int] = []
    excluded: list[int] = []
    parents: list[tuple[int, int]] = []
    heading = None
    redactions = checkbox_index = 0
    text = raw.decode("utf-8-sig")
    hashes = {
        str(i): hashlib.sha256(row.encode()).hexdigest()
        for i, row in enumerate(text.splitlines(), 1)
        if row.strip()
    }
    structure = _table_structure(text)
    tables = _work_tables(text, structure)
    for number, line, skip in _markdown_lines(text):
        if skip:
            excluded.append(number)
            continue
        if str(number) in structure:
            pending.append(number)
            parents.clear()
            continue
        indent = _align_parents(line, parents)
        fields = None
        missing = ["severity", "estimate_hours", "acceptance"]
        if number in tables:
            item_id, fields, n = tables[number]
            redactions += n
            row: tuple[str, str, str] | None = ("table", item_id, fields.get("work_item", item_id))
            if fields.get("acceptance", "") not in {"", "-", "—"}:
                missing.remove("acceptance")
        else:
            row = _markdown_row(line)
        if row is None:
            if line.lstrip().startswith("#"):
                heading = number
                parents.clear()
            pending.append(number)
            continue
        kind, marker, body = row
        clean, count = redact_sensitive_text(body)
        redactions += count
        checkbox_index += int(kind == "checkbox")
        legacy = _LEGACY_ID_RE.match(clean.lstrip("*` "))
        explicit = (marker or None) if kind == "table" else (legacy[1] if legacy else None)
        auto = f"MD-{tag}-{checkbox_index:04d}" if kind == "checkbox" else f"ROW-{tag}-{number}"
        candidates.append(
            ImportedCandidate(
                legacy_id=explicit or auto,
                title=clean[:160],
                state="review" if kind == "table" else marker,
                source_path=display_path,
                source_sha256=digest,
                tracked=tracked,
                is_auto_id=explicit is None,
                missing_fields=tuple(missing),
                source_fields=fields,
                source_line=number,
                row_sha256=hashes[str(number)],
                parent_line=parents[-1][1] if parents else None,
                heading_line=heading,
                source_kind=kind,
                preview_truncated=len(clean) > 160,
            )
        )
        parents.append((indent, number))
    if path.read_bytes() != raw:
        raise RuntimeError(f"read-only invariant broken for {display_path}")
    ledger[display_path] = {
        "candidate_count": len(candidates),
        "review_lines": pending,
        "excluded_lines": excluded,
        "row_sha256": hashes,
        **({"review_reasons": structure} if structure else {}),
        "source_sha256": digest,
        "tracked": tracked,
    }
    return candidates, digest, redactions


def scan_markdown_file_readonly(
    path: Path, *, display_path: str, tracked: bool
) -> tuple[list[ImportedCandidate], str, int]:
    """Extract proposals with one-based source coordinates without modifying the plan."""
    return _scan_plan(path, display_path, tracked, {}, set())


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


def _source_names(paths: Sequence[Path], base_root: Path | None) -> dict[Path, str]:
    resolved = [path.resolve() for path in paths]
    if len(set(resolved)) != len(paths):
        raise ValueError("duplicate source path in import")
    root = base_root
    if root is None and resolved:
        root = Path(os.path.commonpath([p.parent for p in resolved]))
    names: dict[Path, str] = {}
    for path, real in zip(paths, resolved, strict=True):
        if root is not None and real.is_relative_to(root.resolve()):
            names[path] = real.relative_to(root.resolve()).as_posix()
        else:
            names[path] = path.name
    if len(set(names.values())) != len(paths):
        raise ValueError("ambiguous source names outside import root")
    return names


def _evidence_digest(path: Path, root: Path, name: str) -> str:
    """Hash an opaque attachment without parsing it or buffering its contents."""
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root) or resolved != root / name or not resolved.is_file():
        raise ValueError("invalid evidence path")
    with resolved.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _recheck_plans(
    paths: Sequence[Path], names: dict[Path, str], definitions: dict[str, str], missing: list[str]
) -> None:
    """Detect a plan edited while later inputs were being processed."""
    for path in paths:
        name = names[path]
        if name in missing and not path.is_file():
            continue
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != definitions.get(
            name
        ):
            raise RuntimeError("planning source changed during scan")


def _review_company_checkboxes(
    namespace: str, rows: list[ImportedCandidate]
) -> list[ImportedCandidate]:
    """Keep time-limited obligations under review regardless of checkbox state."""
    if namespace != "COMPANY":
        return rows
    return [
        replace(
            row,
            state="review",
            source_fields={"checkbox": "unchecked" if row.state == "ready" else "checked"},
        )
        if row.source_kind == "checkbox"
        else row
        for row in rows
    ]


def _bind_evidence(
    sources: Sequence[Path], evidence_files: Sequence[Path], base_root: Path | None
) -> tuple[dict[Path, str], Path | None, dict[str, str]]:
    """Resolve names across all inputs and fingerprint supporting files."""
    if evidence_files and (base_root is None or not sources):
        raise ValueError("evidence requires a source root and an import source")
    names = _source_names([*sources, *evidence_files], base_root)
    evidence_root = base_root.resolve() if base_root is not None else None
    evidence: dict[str, str] = {}
    if evidence_root is not None:
        for path in evidence_files:
            name = names[path]
            evidence[name] = _evidence_digest(path, evidence_root, name)
    return names, evidence_root, evidence


def _recheck_evidence(
    evidence_files: Sequence[Path],
    names: dict[Path, str],
    evidence_root: Path | None,
    evidence: dict[str, str],
    discrepancies: dict[str, object],
) -> None:
    """Bind attachment inventory to the report only for unchanged scans."""
    if evidence and evidence_root is not None:
        discrepancies["evidence_files"] = evidence
        for path in evidence_files:
            name = names[path]
            if _evidence_digest(path, evidence_root, name) != evidence[name]:
                raise RuntimeError("evidence changed during scan")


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
    evidence_files: Sequence[Path] = (),
) -> tuple[dict[str, object], dict[str, object]]:
    """Run zero-mutation D08 import for ``namespace`` returning (changeset, discrepancy_report)."""
    all_candidates: list[ImportedCandidate] = []
    base_definitions: dict[str, str] = {}
    untracked_inventory: list[dict[str, object]] = []
    redactions_total = 0

    ledger: dict[str, object] = {}
    lineage_keys: set[_LineageKey] = set()
    sources = [*planning_files, *untracked_todo_files]
    if sqlite_db_path is not None:
        sources.append(sqlite_db_path)
    names, evidence_root, evidence = _bind_evidence(sources, evidence_files, base_root)
    base_definitions.update(evidence)
    missing = sorted(names[p] for p in sources if not p.is_file())

    # Keep component ordering stable across aliases and mixed absolute/relative inputs.
    source_order = {path: Path(name) for path, name in names.items()}

    for p in sorted(planning_files, key=source_order.__getitem__):
        if p.is_file():
            rel = names[p]
            items, sha, n_red = _scan_plan(p, rel, True, ledger, lineage_keys)
            all_candidates.extend(items)
            base_definitions[rel] = sha
            redactions_total += n_red

    for p in sorted(untracked_todo_files, key=source_order.__getitem__):
        if p.is_file():
            rel = names[p]
            items, sha, n_red = _scan_plan(p, rel, False, ledger, lineage_keys)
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
        all_candidates.extend(replace(c, source_path=names[sqlite_db_path]) for c in db_items)
        base_definitions[names[sqlite_db_path]] = db_sha
        redactions_total += n_red

    all_candidates = _review_company_checkboxes(namespace, all_candidates)

    # Never merge colliding rows. The source coordinates distinguish proposals.
    counts = Counter(c.legacy_id for c in all_candidates)
    duplicate_legacy_ids = [key for key, count in counts.items() if count > 1]

    tsv = {k: v for k, v in ledger.items() if k.lower().endswith(".tsv")}
    markdown = {k: v for k, v in ledger.items() if k not in tsv}
    lock_seed = jcs_sha256(
        {
            "namespace": namespace,
            "base_definitions": base_definitions,
            "candidates": [c.to_dict() for c in all_candidates],
            "missing_sources": missing,
            "markdown_sources": ledger,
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
        "markdown_sources": markdown,
        "tsv_sources": tsv,
        "missing_sources": missing,
        "draft_only": True,
        "review_line_count": sum(
            len(cast(list[int], cast(dict[str, object], entry)["review_lines"]))
            for entry in ledger.values()
        ),
        "truncated_previews": sum(c.preview_truncated for c in all_candidates),
        "tracked_source_files": len(base_definitions) - len(untracked_inventory) - len(evidence),
        "untracked_todo_files": untracked_inventory,
        "duplicate_legacy_ids": sorted(duplicate_legacy_ids),
        "missing_required_fields_count": sum(1 for c in all_candidates if c.missing_fields),
        "redactions_applied": redactions_total,
        "sqlite_only_ids": sorted(sqlite_ids - markdown_ids),
        "markdown_only_ids": sorted(markdown_ids - sqlite_ids) if sqlite_db_path else [],
    }
    _recheck_plans([*planning_files, *untracked_todo_files], names, base_definitions, missing)
    _recheck_evidence(evidence_files, names, evidence_root, evidence, discrepancies)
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
        f"- **Non-candidate lines to review:** `{report['review_line_count']}`",
        f"- **Missing sources:** `{len(cast(list[str], report['missing_sources']))}`",
        f"- **Truncated previews:** `{report['truncated_previews']}`",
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

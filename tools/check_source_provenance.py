# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — SPDX header and public-surface hygiene gate
"""Verify diff-aware SPDX provenance headers and public-surface cleanliness."""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import zlib
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, TextIO

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException
from dulwich.diff_tree import tree_changes
from dulwich.errors import (
    FileFormatException,
    NotGitRepository,
    ObjectMissing,
    WrongObjectException,
)
from dulwich.graph import find_merge_base
from dulwich.ignore import IgnoreFilterManager
from dulwich.objectspec import parse_commit, parse_object
from dulwich.porcelain import status
from dulwich.repo import Repo

MIN_SPDX_END_YEAR: Final[int] = 2026
HASH_HEADER_PREFIX = (
    "# " + "SPDX-License-" + "Identifier: AGPL-3.0-or-later",
    "# Commercial license available",
)
HASH_HEADER_SUFFIX = (
    "# ORCID: 0009-0009-3560-0851",
    "# Contact: www.anulum.li | protoscience@anulum.li",
)
HTML_HEADER_PREFIX = (
    "<!--",
    "SPDX-License-" + "Identifier: AGPL-3.0-or-later",
    "Commercial license available",
)
HTML_HEADER_SUFFIX = (
    "ORCID: 0009-0009-3560-0851",
    "Contact: www.anulum.li | protoscience@anulum.li",
)
_CONCEPTS_RE: Final[re.Pattern[str]] = re.compile(
    r"^© Concepts 1996–([0-9]{4}) Miroslav Šotek\. All rights reserved\.$"
)
_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"^© Code 2020–([0-9]{4}) Miroslav Šotek\. All rights reserved\.$"
)
_SIDECAR_CONCEPTS_RE: Final[re.Pattern[str]] = re.compile(
    r"^SPDX-FileCopyrightText: 1996-([0-9]{4}) Miroslav Šotek "
    r"<protoscience@anulum\.li> \(concepts\)$"
)
_SIDECAR_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"^SPDX-FileCopyrightText: 2020-([0-9]{4}) Miroslav Šotek "
    r"<protoscience@anulum\.li> \(code\)$"
)
EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        ".tool-cache",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        "__pycache__",
        "LICENSES",
        "site",
        "dist",
        "build",
    }
)
HASH_SUFFIXES = frozenset({".py", ".yml", ".yaml", ".toml", ".ini"})
IMAGE_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".tiff", ".tif", ".bmp", ".avif"}
)
XML_ASSET_SUFFIXES = frozenset({".xmp", ".svg"})
_UTF_NON8_BOMS: Final[tuple[bytes, ...]] = (
    b"\xff\xfe\x00\x00",
    b"\x00\x00\xfe\xff",
    b"\xff\xfe",
    b"\xfe\xff",
)
_XML_ENCODING_RE: Final[re.Pattern[str]] = re.compile(
    r"^\ufeff?\s*<\?xml\b[^>]*?\bencoding\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_MAX_DECOMPRESSED_META: Final[int] = 4 * 1024 * 1024
_PNG_PIXEL_CHUNKS: Final[frozenset[bytes]] = frozenset({b"IDAT", b"fdAT"})
_WEBP_PIXEL_CHUNKS: Final[frozenset[bytes]] = frozenset({b"VP8 ", b"VP8L", b"ALPH"})
_FAIL_CLOSED_SENTINEL: Final[bytes] = b"\x00openai_fail_closed"
FORBIDDEN_IMAGE_META_RE = re.compile(
    rb"openai|imagegen|dall-?e|midjourney|stable ?diffusion|chatgpt|gpt-|claude|gemini|"
    rb"anthropic|codex|grok|kimi|photoshop|ns\.adobe\.com|adobe_cm|adobe\x00|"
    rb"hewlett-packard|imagemagick|gimp|inkscape",
    re.IGNORECASE,
)
FORBIDDEN_XMP_RE = re.compile(
    rb"<\s*(?:[A-Za-z0-9_-]+:)?source\b|\bdc:source\s*=|\boriginal\s+illustration\b"
    rb"|\bai[- ]generated\b",
    re.IGNORECASE,
)
FORBIDDEN_XML_AI_RE = re.compile(rb"\bai[- ]generated\b", re.IGNORECASE)
FORBIDDEN_PUBLIC_RE = re.compile(
    r"\.coordination/|04_ARCANE_SAPIENCE/|/home/anulum|/media/anulum"
    r"|scpn[- ]control[- ]infinity"
    r"|\bai[- ]generated\b"
    r"|\b(?:comprehensive|robust|leveraging|in order to|world-class|best-in-class|etalon)\b",
    re.IGNORECASE,
)
INTERNAL_PREVIEW_LEAK_RE = re.compile(
    r"<!--\s*uwg-internal-preview:\s*do-not-publish\s*-->",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ProvenanceIssue:
    """One located header or public-hygiene violation."""

    path: str
    code: str


def current_spdx_end_year(now_utc: datetime | None = None) -> int:
    """Return the active UTC end year for newly created or modified provenance headers."""
    instant = datetime.now(UTC) if now_utc is None else now_utc.astimezone(UTC)
    return instant.year


def _parse_header_year(concepts_line: str, code_line: str, *, active_year: int) -> int | None:
    """Return the validated matching copyright end year or None when malformed/out-of-range."""
    m_concepts = _CONCEPTS_RE.fullmatch(concepts_line)
    m_code = _CODE_RE.fullmatch(code_line)
    if m_concepts is None or m_code is None or m_concepts.group(1) != m_code.group(1):
        return None
    year = int(m_concepts.group(1))
    if not (MIN_SPDX_END_YEAR <= year <= active_year):
        return None
    return year


def _validate_hash_header_year(lines: Sequence[str], *, active_year: int) -> int | None:
    """Validate a hash-prefixed 7-line SPDX header and return its end year."""
    if (
        len(lines) < 7
        or tuple(lines[:2]) != HASH_HEADER_PREFIX
        or tuple(lines[4:6]) != HASH_HEADER_SUFFIX
        or not lines[2].startswith("# ")
        or not lines[3].startswith("# ")
        or not lines[6].startswith("# ORDINANTIA — ")
    ):
        return None
    return _parse_header_year(lines[2][2:], lines[3][2:], active_year=active_year)


def _validate_html_header_year(lines: Sequence[str], *, active_year: int) -> int | None:
    """Validate an HTML-commented Markdown SPDX header and return its end year."""
    if (
        len(lines) < 9
        or tuple(lines[:3]) != HTML_HEADER_PREFIX
        or tuple(lines[5:7]) != HTML_HEADER_SUFFIX
        or not lines[7].startswith("ORDINANTIA — ")
        or lines[8] != "-->"
    ):
        return None
    return _parse_header_year(lines[3], lines[4], active_year=active_year)


def _validate_license_sidecar_year(lines: Sequence[str], *, active_year: int) -> int | None:
    """Validate a `.license` attribution sidecar header and SPDX-FileCopyrightText lines."""
    if (
        len(lines) < 9
        or tuple(lines[:2]) != HTML_HEADER_PREFIX[1:]
        or tuple(lines[4:6]) != HTML_HEADER_SUFFIX
        or not lines[6].startswith("ORDINANTIA — ")
    ):
        return None
    year = _parse_header_year(lines[2], lines[3], active_year=active_year)
    m_sc = _SIDECAR_CONCEPTS_RE.fullmatch(lines[7])
    m_sd = _SIDECAR_CODE_RE.fullmatch(lines[8])
    if (
        year is None
        or m_sc is None
        or m_sd is None
        or int(m_sc.group(1)) != year
        or int(m_sd.group(1)) != year
    ):
        return None
    return year


def _changed_tree_paths(repo: Repo, clean_base: str, in_ci: bool, touched: set[str]) -> bool:
    head = parse_commit(repo, repo.head())
    base = parse_commit(repo, parse_object(repo, clean_base).id)
    bases = find_merge_base(repo, [base.id, head.id])
    if not bases:
        return False
    common = parse_commit(repo, bases[0])
    # A first CI push has no parent tree. Check every file in that snapshot.
    initial = in_ci and clean_base == "HEAD" and not head.parents
    for delta in tree_changes(repo.object_store, None if initial else common.tree, head.tree):
        if delta.new is not None:
            touched.add(delta.new.path.decode("utf-8"))
    return True


def _detect_git_touched_paths(
    root: Path,
    *,
    base_ref: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[frozenset[str], tuple[ProvenanceIssue, ...]]:
    """Compute touched POSIX paths from optional ``base_ref...HEAD`` diff plus local status."""
    eff_env = os.environ if env is None else env
    in_ci = (
        eff_env.get("CI", "").strip().lower() in {"1", "true", "yes"}
        or eff_env.get("GITHUB_ACTIONS", "").strip().lower() == "true"
    )
    clean_base = (base_ref or "").strip()
    if in_ci and not clean_base:
        return frozenset(), (ProvenanceIssue(".", "missing_ci_base_ref"),)
    if clean_base.startswith("-"):
        return frozenset(), (ProvenanceIssue(".", "invalid_base_ref"),)
    if not (root / ".git").exists():
        if clean_base:
            return frozenset(), (ProvenanceIssue(".", "git_diff_failed"),)
        return frozenset(), ()

    touched: set[str] = set()
    failure = "git_diff_failed" if clean_base else "git_status_failed"
    try:
        with Repo(root) as repo:
            if not (Path(repo.controldir()) / "HEAD").is_file():
                return frozenset(), (ProvenanceIssue(".", failure),)
            if clean_base and not _changed_tree_paths(repo, clean_base, in_ci, touched):
                return frozenset(), (ProvenanceIssue(".", "git_diff_failed"),)
            failure = "git_status_failed"
            state = status(repo, untracked_files="all", optional_locks=False)
            for group in (
                state.staged["add"],
                state.staged["modify"],
                state.unstaged,
                state.untracked,
            ):
                touched.update(Path(path.decode("utf-8")).as_posix() for path in group)
    except (
        OSError,
        KeyError,
        ValueError,
        NotGitRepository,
        FileFormatException,
        WrongObjectException,
        ObjectMissing,
    ):
        return frozenset(), (ProvenanceIssue(".", failure),)
    return frozenset(touched), ()


def _decompress_zlib_strict(payload: bytes) -> bytes | None:
    """Decompress a complete zlib stream up to 4 MiB; return None on error or cap overflow."""
    try:
        dec = zlib.decompressobj()
        out = dec.decompress(payload, _MAX_DECOMPRESSED_META + 1)
    except zlib.error:
        return None
    if len(out) > _MAX_DECOMPRESSED_META or not dec.eof or dec.unused_data:
        return None
    return out


def _append_png_metadata(out: bytearray, kind: bytes, body: bytes) -> bool:
    if kind in {b"zTXt", b"iCCP"}:
        nul = body.find(b"\x00")
        if nul < 0 or nul + 2 > len(body) or body[nul + 1] != 0:
            return False
        decomp = _decompress_zlib_strict(body[nul + 2 :])
        if decomp is None:
            return False
        out.extend(body[: nul + 1])
        out.extend(decomp)
    elif kind == b"iTXt":
        nul = body.find(b"\x00")
        lang_end = body.find(b"\x00", nul + 3) if nul >= 0 and nul + 3 <= len(body) else -1
        trans_end = body.find(b"\x00", lang_end + 1) if lang_end >= 0 else -1
        if trans_end < 0 or body[nul + 1] not in {0, 1}:
            return False
        out.extend(body[: trans_end + 1])
        text_bytes = body[trans_end + 1 :]
        if body[nul + 1] == 1:
            decomp = _decompress_zlib_strict(text_bytes)
            if decomp is None:
                return False
            out.extend(decomp)
        else:
            out.extend(text_bytes)
    else:
        out.extend(body)
    return True


def _extract_png_metadata(data: bytes) -> bytes:
    """Extract all non-pixel PNG chunks (except IDAT/fdAT), failing closed on parse errors."""
    out = bytearray()
    pos = 8
    saw_iend = False
    while pos < len(data):
        if pos + 12 > len(data):
            return _FAIL_CLOSED_SENTINEL
        length, kind = struct.unpack(">I4s", data[pos : pos + 8])
        end = pos + 8 + length
        if end + 4 > len(data):
            return _FAIL_CLOSED_SENTINEL
        body = data[pos + 8 : end]
        pos = end + 4
        if kind == b"IEND":
            if length != 0 or pos != len(data):
                return _FAIL_CLOSED_SENTINEL
            saw_iend = True
            break
        if kind in _PNG_PIXEL_CHUNKS:
            continue
        if not _append_png_metadata(out, kind, body):
            return _FAIL_CLOSED_SENTINEL
    if not saw_iend:
        return _FAIL_CLOSED_SENTINEL
    return bytes(out)


def _jpeg_scan_end(data: bytes, idx: int) -> int | None:
    while idx < len(data):
        if data[idx] != 0xFF:
            idx += 1
            continue
        ff_pos = idx
        while idx < len(data) and data[idx] == 0xFF:
            idx += 1
        if idx >= len(data):
            return None
        if data[idx] == 0x00 or 0xD0 <= data[idx] <= 0xD7:
            idx += 1
            continue
        idx = ff_pos
        break
    return idx


def _jpeg_marker(data: bytes, idx: int) -> tuple[int, int] | None:
    if data[idx] != 0xFF:
        return None
    while idx < len(data) and data[idx] == 0xFF:
        idx += 1
    if idx >= len(data):
        return None
    marker = data[idx]
    idx += 1
    return marker, idx


def _jpeg_segment_end(data: bytes, idx: int, marker: int, out: bytearray) -> int | None:
    if marker in {0x00, 0xD8} or idx + 2 > len(data):
        return None
    seg_len: int = struct.unpack(">H", data[idx : idx + 2])[0]
    if seg_len < 2 or idx + seg_len > len(data):
        return None
    out.extend(data[idx + 2 : idx + seg_len])
    idx += seg_len
    return idx


def _extract_jpeg_metadata(data: bytes) -> bytes:
    """Extract every JPEG marker segment (skipping only SOS scans), failing closed on errors."""
    out = bytearray()
    idx = 2
    saw_eoi = False
    while idx < len(data):
        parsed = _jpeg_marker(data, idx)
        if parsed is None:
            return _FAIL_CLOSED_SENTINEL
        marker, idx = parsed
        if marker == 0xD9:
            if idx != len(data):
                return _FAIL_CLOSED_SENTINEL
            saw_eoi = True
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        end = _jpeg_segment_end(data, idx, marker, out)
        if end is None:
            return _FAIL_CLOSED_SENTINEL
        idx = end
        if marker == 0xDA:
            scan_end = _jpeg_scan_end(data, idx)
            if scan_end is None:
                return _FAIL_CLOSED_SENTINEL
            idx = scan_end
    if not saw_eoi:
        return _FAIL_CLOSED_SENTINEL
    return bytes(out)


def _scan_webp_chunks(buf: bytes, start: int, out: bytearray, *, allow_anmf: bool) -> bool:
    """Walk WebP RIFF chunks, recursing once into ANMF frames and skipping pixel data."""
    pos = start
    while pos < len(buf):
        if pos + 8 > len(buf):
            return False
        fourcc = buf[pos : pos + 4]
        size = struct.unpack("<I", buf[pos + 4 : pos + 8])[0]
        end = pos + 8 + size
        padded_end = end + (size & 1)
        if padded_end > len(buf):
            return False
        if fourcc == b"ANMF":
            if (
                not allow_anmf
                or size < 16
                or not _scan_webp_chunks(buf[pos + 8 : end], 16, out, allow_anmf=False)
            ):
                return False
        elif fourcc not in _WEBP_PIXEL_CHUNKS:
            out.extend(buf[pos + 8 : end])
        pos = padded_end
    return True


def _extract_webp_metadata(data: bytes) -> bytes:
    """Extract every non-pixel WebP RIFF chunk (recursing into ANMF), failing closed."""
    riff_size = struct.unpack("<I", data[4:8])[0]
    if 8 + riff_size != len(data):
        return _FAIL_CLOSED_SENTINEL
    out = bytearray()
    if not _scan_webp_chunks(data, 12, out, allow_anmf=True):
        return _FAIL_CLOSED_SENTINEL
    return bytes(out)


def _xml_text(raw: bytes) -> str | None:
    if raw.startswith(_UTF_NON8_BOMS):
        return None
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    enc_match = _XML_ENCODING_RE.match(text)
    if enc_match is not None and enc_match.group(1).strip().lower() != "utf-8":
        return None
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return None
    return text


def _extract_xml_asset_metadata_bytes(path: Path) -> bytes:
    """Return validated UTF-8 raw + ElementTree-decoded XML bytes for .xmp/.svg assets."""
    raw = path.read_bytes()
    text = _xml_text(raw)
    if text is None:
        return _FAIL_CLOSED_SENTINEL
    try:
        root_elem = ET.fromstring(text, forbid_dtd=True)
    except (ET.ParseError, DefusedXmlException):
        return _FAIL_CLOSED_SENTINEL
    parts: list[str] = []
    has_xmp_source = False
    for elem in root_elem.iter():
        parts.append(elem.tag)
        if elem.tag == "source" or elem.tag.endswith("}source"):
            has_xmp_source = True
        for attr_k, attr_v in elem.attrib.items():
            parts.append(attr_k)
            parts.append(attr_v)
            if attr_k == "source" or attr_k.endswith("}source"):
                has_xmp_source = True
        if elem.text:
            parts.append(elem.text)
        if elem.tail:
            parts.append(elem.tail)
    combined = raw + b"\n" + "\n".join(parts).encode("utf-8")
    if FORBIDDEN_XML_AI_RE.search(combined) or (
        path.suffix.lower() == ".xmp" and (has_xmp_source or FORBIDDEN_XMP_RE.search(combined))
    ):
        return _FAIL_CLOSED_SENTINEL
    return combined


def _extract_image_metadata_bytes(path: Path) -> bytes:
    """Return non-pixel container bytes for PNG/JPEG/WebP, failing closed on unknown headers."""
    data = path.read_bytes()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return _extract_png_metadata(data)
    if data.startswith(b"\xff\xd8"):
        return _extract_jpeg_metadata(data)
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return _extract_webp_metadata(data)
    return _FAIL_CLOSED_SENTINEL


def _without_private_files(root: Path, files: list[Path]) -> list[Path]:
    """Leave out what Git ignores and does not track: no commit can publish it."""
    try:
        with Repo(root) as repo:
            tracked = repo.open_index()
            ignored = IgnoreFilterManager.from_repo(repo)
            return [
                path
                for path in files
                if (name := path.relative_to(root).as_posix()).encode() in tracked
                or not ignored.is_ignored(name)
            ]
    except (OSError, ValueError, NotGitRepository, FileFormatException):
        return files


def _iter_source_files(root: Path) -> list[Path]:
    """Return sorted maintained source files outside excluded cache directories."""
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        if path.is_file():
            files.append(path)
    return _without_private_files(root, files)


def _check_header(
    path: Path,
    rel: str,
    text: str,
    active_year: int,
    touched: frozenset[str],
    issues: list[ProvenanceIssue],
) -> None:
    lines = text.splitlines()
    header_year: int | None = None
    if path.suffix in HASH_SUFFIXES or path.name in {"Makefile", "CITATION.cff"}:
        header_year = _validate_hash_header_year(lines, active_year=active_year)
        if header_year is None:
            issues.append(ProvenanceIssue(rel, "missing_hash_header"))
    elif path.suffix == ".md":
        header_year = _validate_html_header_year(lines, active_year=active_year)
        if header_year is None:
            issues.append(ProvenanceIssue(rel, "missing_html_header"))
    elif path.suffix == ".license":
        header_year = _validate_license_sidecar_year(lines, active_year=active_year)
        if header_year is None:
            issues.append(ProvenanceIssue(rel, "missing_license_header"))
    if header_year is not None and rel in touched and header_year < active_year:
        issues.append(ProvenanceIssue(rel, "stale_header_year"))


def _check_public_text(path: Path, rel: str, text: str, issues: list[ProvenanceIssue]) -> None:
    # Skip self-definition lines inside check_source_provenance.py / tests
    is_preview_leak = path.suffix != ".py" and INTERNAL_PREVIEW_LEAK_RE.search(text) is not None
    if is_preview_leak or (
        rel
        not in {
            ".gitignore",
            "LICENSE",
            "tools/check_source_provenance.py",
            "tools/check_commit_message.py",
            "tests/test_repository_gates.py",
        }
        and FORBIDDEN_PUBLIC_RE.search(text)
    ):
        issues.append(ProvenanceIssue(rel, "forbidden_public_text"))


def validate_source_provenance(
    root: Path,
    *,
    now_utc: datetime | None = None,
    touched_paths: AbstractSet[str] | None = None,
    base_ref: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[ProvenanceIssue, ...]:
    """Check diff-aware canonical SPDX headers and scan public text for forbidden leaks."""
    active_year = current_spdx_end_year(now_utc)
    if touched_paths is None:
        touched, git_issues = _detect_git_touched_paths(root, base_ref=base_ref, env=env)
        issues: list[ProvenanceIssue] = list(git_issues)
    else:
        touched = frozenset(touched_paths)
        issues = []
    for path in _iter_source_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() in IMAGE_SUFFIXES:
            if FORBIDDEN_IMAGE_META_RE.search(_extract_image_metadata_bytes(path)):
                issues.append(ProvenanceIssue(rel, "forbidden_image_metadata"))
            continue
        if path.suffix.lower() in XML_ASSET_SUFFIXES:
            if FORBIDDEN_IMAGE_META_RE.search(_extract_xml_asset_metadata_bytes(path)):
                issues.append(ProvenanceIssue(rel, "forbidden_image_metadata"))
            continue
        if path.name == "py.typed":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            issues.append(ProvenanceIssue(rel, "unreadable_text"))
            continue
        _check_header(path, rel, text, active_year, touched, issues)
        _check_public_text(path, rel, text, issues)
    return tuple(issues)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the source-provenance CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument(
        "--base",
        default=None,
        help="Base Git revision for diff-aware copyright year enforcement.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    issues = validate_source_provenance(Path(args.root), base_ref=args.base)
    status = "pass" if not issues else "refused"
    out = sys.stdout if stdout is None else stdout
    if args.json:
        out.write(
            json.dumps(
                {
                    "gate": "source_provenance",
                    "status": status,
                    "reasons": [{"path": i.path, "code": i.code} for i in issues],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"source_provenance: {status}\n")
    return 0 if not issues else 2


if __name__ == "__main__":
    raise SystemExit(main())

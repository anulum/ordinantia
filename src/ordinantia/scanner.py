# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — R41 59-standard repository evidence scanner (D09 r3)
"""Evaluate applicable standards from standards.json with per-standard evidence (E1–E3)."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Final, cast

from dulwich.errors import NotGitRepository
from dulwich.object_store import iter_tree_contents
from dulwich.objectspec import parse_commit
from dulwich.repo import Repo

from ordinantia.jcs import jcs_sha256
from ordinantia.standard_packs import load_standards_registry

_EXCLUDED_DIRS: Final[frozenset[str]] = frozenset(
    {".git", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__", "node_modules"}
)
_PICKLE_EXTS: Final[frozenset[str]] = frozenset({".pkl", ".pickle"})
_MEDIA_FONT_EXTS: Final[frozenset[str]] = frozenset(
    {".ttf", ".otf", ".woff", ".woff2", ".png", ".jpg", ".jpeg", ".mp4", ".wav"}
)
_UNKNOWN_BINARY_EXTS: Final[frozenset[str]] = frozenset({".bin", ".dat", ".ckpt", ".pt"})
_EXTERNAL_PROCESSORS: Final[tuple[str, ...]] = (
    "anthropic",
    "datadog",
    "google-genai",
    "mixpanel",
    "openai",
    "posthog",
    "sentry-sdk",
)
_REUSE_PATH_RE: Final[re.Pattern[str]] = re.compile(r'path\s*=\s*(?:\[([^\]]+)\]|"([^"]+)")')
_PROMOTED_STATUSES: Final[frozenset[str]] = frozenset(
    {"implements", "conformance-tested", "certified"}
)
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

FRAMEWORK_STANDARD_IDS: Final[frozenset[str]] = frozenset(
    {
        "iso-29110-9001-33001",
        "nist-ssdf-sp-800-218",
        "openssf-best-practices",
        "owasp-asvs-masvs-agentic",
    }
)
OPENSSF_BADGE_LEVELS: Final[frozenset[str]] = frozenset({"passing", "silver", "gold"})

STANDARD_CHECKER_ROWS: Final[dict[str, tuple[str, ...]]] = {
    "reuse-3.3-spdx": ("F38",),
    "conventional-commits-1.0": ("F19",),
    "pep-561-typed-packages": ("C01", "F04"),
    "editorconfig": ("F34",),
    "llms-txt": ("F21",),
    "codemeta-citation-cff": ("F02", "F03"),
    "iso-26324-doi": ("F02",),
    "cope-allea-credit": ("R25",),
    "safetensors-signed-models": ("C48",),
    "openssf-best-practices": ("F01", "P03"),
    "nist-ssdf-sp-800-218": ("F07", "F17", "F18"),
    "cyclonedx-1.6-purl-cle": ("F07",),
    "osv-schema": ("F09",),
    "security-insights-2.0": ("F28",),
    "slsa-v1.0": ("R02",),
    "rfc-8032-ed25519": ("F20",),
    "iso-29110-9001-33001": ("F15", "C29"),
    "owasp-asvs-masvs-agentic": ("F05", "F27"),
}

_ROW_PATH_REGEXES: Final[dict[str, re.Pattern[str]]] = {
    "F34": re.compile(r"^\.editorconfig$"),
    "F02": re.compile(r"^(?:CITATION\.cff|\.zenodo\.json)$"),
    "F03": re.compile(r"^codemeta\.json$"),
    "F38": re.compile(r"^(?:REUSE\.toml|\.reuse/dep5|NOTICE(?:\.[^/]+)?)$"),
    "F28": re.compile(r"(?:^|/)SECURITY[-_]INSIGHTS\.ya?ml$", re.IGNORECASE),
    "F21": re.compile(r"(?:^|/)llms\.txt$"),
    "R25": re.compile(r"(?:^|/)paper\.md$"),
    "C48": re.compile(r"\.safetensors$", re.IGNORECASE),
    "C01": re.compile(r"(?:^|/)py\.typed$"),
}

_ROW_CONTENT_RULES: Final[dict[str, tuple[re.Pattern[str], re.Pattern[str], bool]]] = {
    "F04": (
        re.compile(r"^(?:pyproject\.toml|mypy\.ini|setup\.cfg)$"),
        re.compile(r"strict\s*=\s*true", re.IGNORECASE),
        False,
    ),
    "F07": (
        re.compile(r"^\.github/(?:workflows|actions)/.+\.ya?ml$"),
        re.compile(
            r"codeql|scorecard|cyclonedx|syft|sbom-action|sbom\.json|sbom\.cdx|spdx\.json",
            re.IGNORECASE,
        ),
        True,
    ),
    "F09": (
        re.compile(
            r"^(?:\.github/.+|pyproject\.toml|\.pre-commit-config\.yaml|Makefile|"
            r"tools/[^/]+\.(?:sh|py)|scripts/[^/]+\.(?:sh|py))$"
        ),
        re.compile(r"osv-scanner", re.IGNORECASE),
        False,
    ),
    "F19": (
        re.compile(r"^(?:\.github/.+|pyproject\.toml|\.pre-commit-config\.yaml)$"),
        re.compile(
            r"commitlint|conventional-pre-commit|commitizen|commit-msg",
            re.IGNORECASE,
        ),
        False,
    ),
    "R02": (
        re.compile(r"^\.github/(?:workflows|actions)/.+\.ya?ml$"),
        re.compile(r"slsa-github-generator|slsa-framework", re.IGNORECASE),
        False,
    ),
}


def _committed_rows(
    git_dir: Path,
    row_ids: Sequence[str],
    head_files: Sequence[str] | None = None,
    blob_cache: dict[str, bytes] | None = None,
) -> dict[str, dict[str, str]]:
    """Index only regular files from a single commit, keyed by practice and path."""
    root = git_dir.parent if git_dir.name == ".git" and git_dir.is_file() else git_dir
    try:
        repo = Repo(root)
    except (NotGitRepository, OSError):
        return {}
    with repo:
        try:
            commit = parse_commit(repo, repo.head())
        except KeyError:
            return {}
        rows: dict[str, dict[str, str]] = {code: {} for code in row_ids}
        selected = None if head_files is None else set(head_files)
        for entry in iter_tree_contents(repo.object_store, commit.tree):
            if not stat.S_ISREG(entry.mode):
                continue
            rel = entry.path.decode("utf-8", errors="surrogateescape")
            if selected is not None and rel not in selected:
                continue
            matches = {
                code
                for code in rows
                if code in _ROW_PATH_REGEXES and _ROW_PATH_REGEXES[code].search(rel)
            }
            rules = {
                code: rule
                for code in rows
                if (rule := _ROW_CONTENT_RULES.get(code)) is not None and rule[0].search(rel)
            }
            if not matches and not rules:
                continue
            raw = repo.object_store.get_raw(entry.sha)[1]
            if blob_cache is not None:
                blob_cache[rel] = raw
            for code, (_, needle, strip_spdx) in rules.items():
                text = raw.decode("utf-8", errors="replace")
                if strip_spdx:
                    text = "\n".join(
                        line
                        for line in text.splitlines()
                        if "spdx-license-identifier" not in line.lower()
                    )
                if needle.search(text):
                    matches.add(code)
            digest = hashlib.sha256(raw).hexdigest()
            for code in matches:
                rows[code][rel] = digest
        return rows


def _row_artifacts(rows: dict[str, dict[str, str]], codes: Sequence[str]) -> list[dict[str, str]]:
    by_path = {path: digest for code in codes for path, digest in rows.get(code, {}).items()}
    return [{"path": path, "sha256": by_path[path]} for path in sorted(by_path)]


def resolve_git_head_row_artifacts(
    git_dir: Path,
    row_ids: Sequence[str],
    *,
    head_files: Sequence[str] | None = None,
    blob_cache: dict[str, bytes] | None = None,
) -> list[dict[str, str]]:
    """Resolve evidence from regular files at one Git commit.

    Parameters
    ----------
    git_dir : Path
        Git directory or linked worktree pointer.
    row_ids : Sequence[str]
        Practice identifiers to match.
    head_files : Sequence[str] | None
        Restrict the search to these paths in the selected commit.
    blob_cache : dict[str, bytes] | None
        Receives the raw contents read during the scan. Previously cached
        bytes cannot establish the identity of an object in this commit.

    Returns
    -------
    list[dict[str, str]]
        Unique evidence paths and SHA-256 digests, sorted by path.
    """
    rows = _committed_rows(git_dir, row_ids, head_files, blob_cache)
    return _row_artifacts(rows, tuple(rows))


def _extract_reuse_patterns(reuse_toml_text: str) -> tuple[str, ...]:
    """Extract glob patterns declared in ``REUSE.toml`` annotations."""
    patterns: list[str] = []
    for match in _REUSE_PATH_RE.finditer(reuse_toml_text):
        if match.group(2):
            patterns.append(match.group(2))
        else:
            for part in match.group(1).split(","):
                cleaned = part.strip().strip('"').strip("'")
                if cleaned:
                    patterns.append(cleaned)
    return tuple(patterns)


def _is_covered_by_reuse(rel_posix: str, path: Path, reuse_patterns: tuple[str, ...]) -> bool:
    """Return True iff ``path`` has a ``.license`` sidecar or matches a ``REUSE.toml`` pattern."""
    if (path.parent / (path.name + ".license")).is_file():
        return True
    return any(fnmatch.fnmatch(rel_posix, pat) for pat in reuse_patterns)


def _is_standard_applicable(
    entry: dict[str, object],
    *,
    scope_domains: AbstractSet[str],
    deployable_and_sellable: bool,
    include_watch: bool,
) -> bool:
    """Determine whether one ``standards.json`` entry applies to the target repository profile."""
    std_class = str(entry["class"])
    domain = str(entry["scope_domain"])
    active_domains = set(scope_domains) | {"general"}
    if std_class == "WATCH":
        return include_watch and domain in active_domains
    if std_class == "WHEN":
        return deployable_and_sellable and domain in active_domains
    if bool(entry.get("default_applicable", False)):
        return domain in active_domains
    return domain in scope_domains


def _detect_local_signal(std_id: str, rel_set: frozenset[str], config_blob: str) -> bool:
    """Return True iff local repository files exhibit a candidate signal for ``std_id``."""
    checks: dict[str, bool] = {
        "reuse-3.3-spdx": "REUSE.toml" in rel_set or ".reuse/dep5" in rel_set,
        "editorconfig": ".editorconfig" in rel_set,
        "llms-txt": any(r == "llms.txt" or r.endswith("/llms.txt") for r in rel_set),
        "codemeta-citation-cff": "CITATION.cff" in rel_set or "codemeta.json" in rel_set,
        "iso-26324-doi": "CITATION.cff" in rel_set or ".zenodo.json" in rel_set,
        "pep-561-typed-packages": any(r.endswith("/py.typed") or r == "py.typed" for r in rel_set),
        "security-insights-2.0": any(
            r.lower().endswith(("security-insights.yml", "security-insights.yaml")) for r in rel_set
        ),
        "openssf-best-practices": "SECURITY.md" in rel_set
        and any(r.startswith(".github/workflows/") and r.endswith(".yml") for r in rel_set),
        "nist-ssdf-sp-800-218": any(
            r.startswith(".github/workflows/") and r.endswith(".yml") for r in rel_set
        ),
        "cyclonedx-1.6-purl-cle": "cyclonedx" in config_blob or "sbom" in config_blob,
        "osv-schema": "osv-scanner" in config_blob,
        "conventional-commits-1.0": "conventional" in config_blob or "commit-msg" in config_blob,
        "json-schema-2020-12": any(r.endswith(".schema.json") or "/schemas/" in r for r in rel_set),
        "rfc-8785-jcs": any(r.endswith("/jcs.py") for r in rel_set),
        "nist-oscal-1.1.2": "oscal" in config_blob,
        "oasis-sarif-2.1.0": "sarif" in config_blob,
    }
    return checks.get(std_id, False)


def _resolve_framework_mapping(
    std_id: str,
    mapping: Mapping[str, str],
) -> tuple[str, str | None]:
    """Validate a sealed practice-by-practice mapping for a framework standard (E2)."""
    mapping_sha = mapping.get("mapping_sha256", "")
    if _HEX64_RE.fullmatch(mapping_sha) is None:
        raise ValueError(f"VAL-30/E2: framework {std_id} needs 64-hex mapping_sha256")
    if std_id == "openssf-best-practices":
        level = mapping.get("badge_level", "").strip().lower()
        if level not in OPENSSF_BADGE_LEVELS:
            raise ValueError(
                "VAL-30/E2: openssf-best-practices needs badge_level in {'passing','silver','gold'}"
            )
        return mapping_sha, level
    return mapping_sha, None


def scan_repository_evidence(
    repo_root: Path | None = None,
    *,
    repository_name: str | None = None,
    scope_domains: AbstractSet[str] = frozenset({"general"}),
    deployable_and_sellable: bool = False,
    include_watch: bool = False,
    checker_row_statuses: Mapping[str, str] | None = None,
    checker_evidence_sha256: str | None = None,
    git_dir: Path | None = None,
    row_artifacts: Mapping[str, Sequence[dict[str, str]]] | None = None,
    tool_verifications: Mapping[str, str] | None = None,
    verified_test_evidence: Mapping[str, dict[str, str]] | None = None,
    practice_mappings: Mapping[str, Mapping[str, str]] | None = None,
    applicability_signed_off: bool = False,
    signed_off_standards: AbstractSet[str] = frozenset(),
    declared_processors: AbstractSet[str] = frozenset(),
) -> dict[str, object]:
    """Scan ``repo_root`` or immutable Git objects across all 59 standards (R41–R43, E1–E3)."""
    evidence_map = verified_test_evidence or {}
    tool_map = tool_verifications or {}
    row_map = checker_row_statuses or {}
    artifacts_map = row_artifacts or {}
    mapping_map = practice_mappings or {}
    if row_map and (
        checker_evidence_sha256 is None or _HEX64_RE.fullmatch(checker_evidence_sha256) is None
    ):
        raise ValueError("R41: checker_row_statuses requires a 64-hex checker_evidence_sha256")
    allowed_processors = {p.strip().lower() for p in declared_processors if p.strip()}

    effective_git_dir: Path | None = git_dir
    if effective_git_dir is None and repo_root is not None and (repo_root / ".git").exists():
        effective_git_dir = repo_root / ".git"
    active_rows = [code for code, status in row_map.items() if status == "y"]
    committed = (
        _committed_rows(effective_git_dir, active_rows)
        if effective_git_dir is not None and active_rows
        else {}
    )

    rel_set: frozenset[str] = frozenset()
    config_parts: list[str] = []
    blocking_findings: list[dict[str, str]] = []
    triage_items: list[dict[str, str]] = []

    if repo_root is not None:
        reuse_path = repo_root / "REUSE.toml"
        reuse_patterns = (
            _extract_reuse_patterns(reuse_path.read_text(encoding="utf-8"))
            if reuse_path.is_file()
            else ()
        )
        rel_files: list[tuple[str, Path]] = []
        for dirpath, dirnames, filenames in os.walk(repo_root):
            dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
            dir_p = Path(dirpath)
            for fname in sorted(filenames):
                p = dir_p / fname
                rel_files.append((p.relative_to(repo_root).as_posix(), p))
        rel_set = frozenset(rel for rel, _ in rel_files)

        for rel, path in rel_files:
            suffix = path.suffix.lower()
            if suffix in _PICKLE_EXTS:
                blocking_findings.append(
                    {
                        "rule": "R42",
                        "path": rel,
                        "detail": (
                            "pickle artefact prohibited in release repository (use safetensors)"
                        ),
                    }
                )
            elif suffix in _MEDIA_FONT_EXTS and not _is_covered_by_reuse(rel, path, reuse_patterns):
                blocking_findings.append(
                    {
                        "rule": "R43",
                        "path": rel,
                        "detail": "font or media asset lacks REUSE.toml match or .license sidecar",
                    }
                )
            elif suffix in _UNKNOWN_BINARY_EXTS:
                triage_items.append(
                    {
                        "rule": "R41-TRIAGE",
                        "path": rel,
                        "detail": "unknown binary artefact format requires triage",
                    }
                )
            elif (
                path.name == "pyproject.toml"
                or (path.name.startswith("requirements") and suffix == ".txt")
                or rel.startswith(".github/workflows/")
                or path.name == ".pre-commit-config.yaml"
            ):
                manifest_text = path.read_text(encoding="utf-8", errors="replace").lower()
                config_parts.append(manifest_text)
                if path.name == "pyproject.toml" or (
                    path.name.startswith("requirements") and suffix == ".txt"
                ):
                    for proc in _EXTERNAL_PROCESSORS:
                        if proc not in allowed_processors and re.search(
                            rf"\b{re.escape(proc)}\b", manifest_text
                        ):
                            blocking_findings.append(
                                {
                                    "rule": "R41-PROCESSOR",
                                    "path": rel,
                                    "detail": f"undeclared external processor dependency: {proc}",
                                }
                            )

    config_blob = "\n".join(config_parts)
    registry = load_standards_registry()
    raw_standards = cast(list[dict[str, object]], registry["standards"])
    applicable = [
        entry
        for entry in sorted(raw_standards, key=lambda item: str(item["standard_id"]))
        if _is_standard_applicable(
            entry,
            scope_domains=scope_domains,
            deployable_and_sellable=deployable_and_sellable,
            include_watch=include_watch,
        )
    ]

    candidates: list[dict[str, object]] = []
    pending_signoff: list[dict[str, str]] = []
    for entry in applicable:
        std_id = str(entry["standard_id"])
        title = str(entry["title"])
        edition = str(entry["edition_or_version"])
        local_signal = _detect_local_signal(std_id, rel_set, config_blob)
        mapped_rows = STANDARD_CHECKER_ROWS.get(std_id, ())
        passed_rows = [code for code in mapped_rows if row_map.get(code) == "y"]

        evidence_sha: str | None = None
        evidence_artifacts: list[dict[str, str]] = []
        practice_mapping_sha: str | None = None
        achieved_badge_level: str | None = None

        verified = evidence_map.get(std_id)
        tool_sha = tool_map.get(std_id)
        if verified is not None:
            req_status = verified.get("status", "implements")
            ev_sha = verified.get("evidence_sha256", "")
            if req_status in _PROMOTED_STATUSES and _HEX64_RE.fullmatch(ev_sha):
                status = req_status
                evidence_sha = ev_sha
            else:
                raise ValueError(
                    f"R41: promoting {std_id} to {req_status!r} needs 64-hex test evidence_sha256"
                )
        elif tool_sha is not None:
            if _HEX64_RE.fullmatch(tool_sha) is None:
                raise ValueError(f"R41: tool verification for {std_id} needs 64-hex digest")
            status = "conformance-tested"
            evidence_sha = tool_sha
            evidence_artifacts = [{"path": f"{std_id} conformance tool report", "sha256": tool_sha}]
        elif row_map and mapped_rows:
            cell_vals = [row_map.get(code, "gap") for code in mapped_rows]
            if all(val == "y" for val in cell_vals):
                if std_id in FRAMEWORK_STANDARD_IDS and std_id not in mapping_map:
                    status = "aligned"
                else:
                    explicit_arts = artifacts_map.get(std_id)
                    resolved_arts = (
                        list(explicit_arts)
                        if explicit_arts is not None
                        else _row_artifacts(committed, mapped_rows)
                    )
                    if not resolved_arts:
                        raise ValueError(
                            f"E1/R41: per-standard artefact evidence missing for {std_id}"
                        )
                    evidence_artifacts = resolved_arts
                    evidence_sha = (
                        resolved_arts[0]["sha256"]
                        if len(resolved_arts) == 1
                        else jcs_sha256({"artifacts": resolved_arts})
                    )
                    status = "implements"
            elif any(val in {"y", "check"} for val in cell_vals) or local_signal:
                status = "aligned"
            else:
                status = "planned"
        else:
            status = "aligned" if local_signal else "planned"

        if std_id in FRAMEWORK_STANDARD_IDS and status in _PROMOTED_STATUSES:
            fw_mapping = mapping_map.get(std_id)
            if fw_mapping is None:
                status = "aligned"
                evidence_sha = None
                evidence_artifacts = []
            else:
                practice_mapping_sha, achieved_badge_level = _resolve_framework_mapping(
                    std_id, fw_mapping
                )

        if status == "planned" and not (applicability_signed_off or std_id in signed_off_standards):
            pending_signoff.append(
                {
                    "standard_id": std_id,
                    "title": title,
                    "edition_or_version": edition,
                    "status": "applicability pending group sign-off",
                }
            )
            continue

        row_obj: dict[str, object] = {
            "standard_id": std_id,
            "title": title,
            "edition_or_version": edition,
            "class": str(entry["class"]),
            "scope_domain": str(entry["scope_domain"]),
            "status": status,
            "evidence_sha256": evidence_sha,
            "signal_present": local_signal or (status in _PROMOTED_STATUSES),
        }
        if passed_rows:
            row_obj["checker_rows"] = passed_rows
        if evidence_artifacts:
            row_obj["evidence_artifacts"] = evidence_artifacts
        if practice_mapping_sha is not None:
            row_obj["practice_mapping_sha256"] = practice_mapping_sha
        if achieved_badge_level is not None:
            row_obj["achieved_badge_level"] = achieved_badge_level
        if status == "planned":
            row_obj["applicability_signed_off"] = True
        candidates.append(row_obj)

    repo_label = (
        repository_name
        if repository_name is not None
        else (repo_root.name if repo_root is not None else "unknown")
    )
    return {
        "mode": "candidate_emitter_only",
        "repository": repo_label,
        "catalog_size": len(raw_standards),
        "applicable_count": len(candidates),
        "pending_signoff_count": len(pending_signoff),
        "scope_domains": sorted(set(scope_domains) | {"general"}),
        "provenance_root_sha256": checker_evidence_sha256,
        "candidates": candidates,
        "pending_applicability_signoff": pending_signoff,
        "blocking_findings": blocking_findings,
        "triage_items": triage_items,
    }

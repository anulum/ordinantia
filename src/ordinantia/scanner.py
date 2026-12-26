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
from dataclasses import dataclass, field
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


def _matches_content(raw: bytes, needle: re.Pattern[str], strip_spdx: bool) -> bool:
    """Ignore header-only mentions for practices that require substantive text."""
    text = raw.decode("utf-8", errors="replace")
    if strip_spdx:
        text = "\n".join(
            line for line in text.splitlines() if "spdx-license-identifier" not in line.lower()
        )
    return needle.search(text) is not None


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
            matches.update(
                code
                for code, (_, needle, strip_spdx) in rules.items()
                if _matches_content(raw, needle, strip_spdx)
            )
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


@dataclass
class _LocalEvidence:
    paths: frozenset[str] = frozenset()
    config_parts: list[str] = field(default_factory=list)
    blocking_findings: list[dict[str, str]] = field(default_factory=list)
    triage_items: list[dict[str, str]] = field(default_factory=list)


def _check_processors(
    rel: str,
    manifest_text: str,
    allowed_processors: AbstractSet[str],
    blocking_findings: list[dict[str, str]],
) -> None:
    for proc in _EXTERNAL_PROCESSORS:
        if proc not in allowed_processors and re.search(rf"\b{re.escape(proc)}\b", manifest_text):
            blocking_findings.append(
                {
                    "rule": "R41-PROCESSOR",
                    "path": rel,
                    "detail": f"undeclared external processor dependency: {proc}",
                }
            )


def _inspect_file(
    local: _LocalEvidence,
    rel: str,
    path: Path,
    reuse_patterns: tuple[str, ...],
    allowed_processors: AbstractSet[str],
) -> None:
    """Classify each path once, with binary rules taking priority over manifest signals."""
    suffix = path.suffix.lower()
    if suffix in _PICKLE_EXTS:
        local.blocking_findings.append(
            {
                "rule": "R42",
                "path": rel,
                "detail": ("pickle artefact prohibited in release repository (use safetensors)"),
            }
        )
    elif suffix in _MEDIA_FONT_EXTS and not _is_covered_by_reuse(rel, path, reuse_patterns):
        local.blocking_findings.append(
            {
                "rule": "R43",
                "path": rel,
                "detail": "font or media asset lacks REUSE.toml match or .license sidecar",
            }
        )
    elif suffix in _UNKNOWN_BINARY_EXTS:
        local.triage_items.append(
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
        local.config_parts.append(manifest_text)
        if path.name == "pyproject.toml" or (
            path.name.startswith("requirements") and suffix == ".txt"
        ):
            _check_processors(rel, manifest_text, allowed_processors, local.blocking_findings)


def _local_evidence(repo_root: Path | None, allowed_processors: AbstractSet[str]) -> _LocalEvidence:
    local = _LocalEvidence()
    if repo_root is None:
        return local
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
    local.paths = frozenset(rel for rel, _ in rel_files)

    for rel, path in rel_files:
        _inspect_file(local, rel, path, reuse_patterns, allowed_processors)
    return local


def _committed_evidence(
    repo_root: Path | None, git_dir: Path | None, row_map: Mapping[str, str]
) -> dict[str, dict[str, str]]:
    effective_git_dir: Path | None = git_dir
    if effective_git_dir is None and repo_root is not None and (repo_root / ".git").exists():
        effective_git_dir = repo_root / ".git"
    active_rows = [code for code, status in row_map.items() if status == "y"]
    return (
        _committed_rows(effective_git_dir, active_rows)
        if effective_git_dir is not None and active_rows
        else {}
    )


@dataclass(frozen=True)
class _Sources:
    rows: Mapping[str, str]
    committed: dict[str, dict[str, str]]
    artifacts: Mapping[str, Sequence[dict[str, str]]]
    mappings: Mapping[str, Mapping[str, str]]
    tests: Mapping[str, dict[str, str]]
    tools: Mapping[str, str]


@dataclass
class _Assessment:
    status: str
    digest: str | None = None
    artifacts: list[dict[str, str]] = field(default_factory=list)
    mapping_sha: str | None = None
    badge: str | None = None


def _assess_rows(
    std_id: str, mapped_rows: Sequence[str], local_signal: bool, sources: _Sources
) -> _Assessment:
    """Promote only complete checker rows backed by per-standard artefacts."""
    fallback = "aligned" if local_signal else "planned"
    if not sources.rows or not mapped_rows:
        return _Assessment(fallback)
    cell_vals = [sources.rows.get(code, "gap") for code in mapped_rows]
    if not all(val == "y" for val in cell_vals):
        return _Assessment(
            "aligned" if any(val in {"y", "check"} for val in cell_vals) else fallback
        )
    if std_id in FRAMEWORK_STANDARD_IDS and std_id not in sources.mappings:
        return _Assessment("aligned")
    explicit = sources.artifacts.get(std_id)
    artifacts = (
        list(explicit) if explicit is not None else _row_artifacts(sources.committed, mapped_rows)
    )
    if not artifacts:
        raise ValueError(f"E1/R41: per-standard artefact evidence missing for {std_id}")
    digest = artifacts[0]["sha256"] if len(artifacts) == 1 else jcs_sha256({"artifacts": artifacts})
    return _Assessment("implements", digest, artifacts)


def _assess_standard(
    std_id: str, mapped_rows: Sequence[str], local_signal: bool, sources: _Sources
) -> _Assessment:
    """Prefer verified tests to tool reports and tool reports to checker rows."""
    verified = sources.tests.get(std_id)
    tool_sha = sources.tools.get(std_id)
    if verified is not None:
        req_status = verified.get("status", "implements")
        ev_sha = verified.get("evidence_sha256", "")
        if req_status in _PROMOTED_STATUSES and _HEX64_RE.fullmatch(ev_sha):
            return _Assessment(req_status, ev_sha)
        raise ValueError(
            f"R41: promoting {std_id} to {req_status!r} needs 64-hex test evidence_sha256"
        )
    if tool_sha is not None:
        if _HEX64_RE.fullmatch(tool_sha) is None:
            raise ValueError(f"R41: tool verification for {std_id} needs 64-hex digest")
        return _Assessment(
            "conformance-tested",
            tool_sha,
            [{"path": f"{std_id} conformance tool report", "sha256": tool_sha}],
        )
    return _assess_rows(std_id, mapped_rows, local_signal, sources)


def _candidate(
    entry: dict[str, object],
    identity: dict[str, str],
    assessment: _Assessment,
    local_signal: bool,
    passed_rows: list[str],
) -> dict[str, object]:
    status = assessment.status
    row_obj: dict[str, object] = {
        **identity,
        "class": str(entry["class"]),
        "scope_domain": str(entry["scope_domain"]),
        "status": status,
        "evidence_sha256": assessment.digest,
        "signal_present": local_signal or (status in _PROMOTED_STATUSES),
    }
    if passed_rows:
        row_obj["checker_rows"] = passed_rows
    if assessment.artifacts:
        row_obj["evidence_artifacts"] = assessment.artifacts
    if assessment.mapping_sha is not None:
        row_obj["practice_mapping_sha256"] = assessment.mapping_sha
    if assessment.badge is not None:
        row_obj["achieved_badge_level"] = assessment.badge
    if status == "planned":
        row_obj["applicability_signed_off"] = True
    return row_obj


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

    sources = _Sources(
        row_map,
        _committed_evidence(repo_root, git_dir, row_map),
        artifacts_map,
        mapping_map,
        evidence_map,
        tool_map,
    )
    local = _local_evidence(repo_root, allowed_processors)
    config_blob = "\n".join(local.config_parts)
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
        identity = {
            "standard_id": std_id,
            "title": str(entry["title"]),
            "edition_or_version": str(entry["edition_or_version"]),
        }
        local_signal = _detect_local_signal(std_id, local.paths, config_blob)
        mapped_rows = STANDARD_CHECKER_ROWS.get(std_id, ())
        passed_rows = [code for code in mapped_rows if row_map.get(code) == "y"]

        assessment = _assess_standard(std_id, mapped_rows, local_signal, sources)
        if std_id in FRAMEWORK_STANDARD_IDS and assessment.status in _PROMOTED_STATUSES:
            fw_mapping = mapping_map.get(std_id)
            if fw_mapping is None:
                assessment = _Assessment("aligned")
            else:
                assessment.mapping_sha, assessment.badge = _resolve_framework_mapping(
                    std_id, fw_mapping
                )

        if assessment.status == "planned" and not (
            applicability_signed_off or std_id in signed_off_standards
        ):
            pending_signoff.append({**identity, "status": "applicability pending group sign-off"})
            continue

        candidates.append(_candidate(entry, identity, assessment, local_signal, passed_rows))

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
        "blocking_findings": local.blocking_findings,
        "triage_items": local.triage_items,
    }

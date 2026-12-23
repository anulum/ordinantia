# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — repository metadata and identity gate
"""Validate repository identity, licence alignment and required paths."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

REPOSITORY_NAME = "ORDINANTIA"
OWNER_GROUP = "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS"
LIFECYCLE = "public_repository"
PUBLIC_REMOTE = "https://github.com/anulum/ordinantia"
SPDX_LICENCE = "AGPL-3.0-or-later"
PROFILE_SHA256 = "f9e5fe99494efddaf7546af6b73d84b8ef7438342a6c5894a3e89379df84fcca"
STANDARD_SHA256 = "b2962611e68f12a8690c8195127f78d3e103b67ca7d4b3d9d7956fc23cddf840"

REQUIRED_PATHS = (
    ".devcontainer/devcontainer.json",
    ".editorconfig",
    ".gitattributes",
    ".github/CODEOWNERS",
    ".github/FUNDING.yml",
    ".github/dependabot.yml",
    ".github/pull_request_template.md",
    ".gitignore",
    ".markdownlint.json",
    ".pre-commit-config.yaml",
    ".vale.ini",
    ".yamllint.yml",
    ".zenodo.json",
    "ARCHITECTURE.md",
    "CHANGELOG.md",
    "CITATION.cff",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "CONTRIBUTORS.md",
    "GOVERNANCE.md",
    "LICENSE",
    "MAINTAINERS.md",
    "Makefile",
    "NOTICE.md",
    "README.md",
    "REUSE.toml",
    "ROADMAP.md",
    "SECURITY-INSIGHTS.yml",
    "SECURITY.md",
    "SUPPORT.md",
    "VALIDATION.md",
    "changelog.d/README.md",
    "codemeta.json",
    "docs/ARCHITECTURE.md",
    "docs/THREAT_MODEL.md",
    "docs/adr/0001-repository-boundary.md",
    "docs/llms.txt",
    "mkdocs.yml",
    "pylock.toml",
    "pyproject.toml",
    "repository-domain.json",
    "schemas/repository-domain.schema.json",
    "src/ordinantia/__init__.py",
    "src/ordinantia/cli.py",
    "src/ordinantia/py.typed",
    "taplo.toml",
    "typos.toml",
)

FORBIDDEN_NAMES = frozenset(
    {
        ".coordination",
        "04_ARCANE_SAPIENCE",
        "AGENTS.md",
        "CLAUDE.md",
        "CODEX.md",
        "CREDENTIALS.md",
        "GEMINI.md",
        "GROK.md",
        "KIMI.md",
    }
)
EXCLUDED_WALK_DIRS = frozenset(
    {
        ".git",
        ".venv",
        ".tool-cache",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "__pycache__",
        "site",
        "dist",
        "build",
    }
)
# The default types of towncrier; pyproject.toml configures none of its own. A fragment
# of any other type is left out of the release notes without a message.
FRAGMENT_NAME = re.compile(r"[^.]+\.(?:bugfix|doc|feature|misc|removal)\.md")
# The text files that state the version of the package, with the line that states it.
VERSION_LINES = (
    ("CITATION.cff", "version: {}"),
    ("src/ordinantia/__init__.py", '__version__ = "{}"'),
)
FORBIDDEN_WORKGRAPH_DIRS = frozenset({"work.git", "uwg_runtime"})
FORBIDDEN_WORKGRAPH_SUFFIXES = frozenset(
    {".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm", ".db"}
)


@dataclass(frozen=True)
class MetadataIssue:
    """One located metadata or required-path defect."""

    path: str
    code: str


def _load_unique_json(path: Path) -> dict[str, object] | str:
    """Parse a JSON object while refusing duplicate keys and non-finite numbers."""

    def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, val in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = val
        return result

    def _reject_const(_token: str) -> object:
        raise ValueError("nonfinite constant")

    try:
        raw = path.read_text(encoding="utf-8")
        parsed = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_reject_const)
    except (OSError, ValueError):
        return "invalid_json"
    if not isinstance(parsed, dict):
        return "json_not_object"
    return parsed


def _fragment_issues(root: Path) -> list[MetadataIssue]:
    """Name every news fragment that the release notes would leave out."""
    return [
        MetadataIssue(path.relative_to(root).as_posix(), "unknown_fragment_type")
        for path in sorted((root / "changelog.d").glob("*.md"))
        if path.name != "README.md" and FRAGMENT_NAME.fullmatch(path.name) is None
    ]


def _version_issues(root: Path, version: str) -> list[MetadataIssue]:
    """Name every text file that states another version than the package metadata."""
    issues = []
    for rel, line in VERSION_LINES:
        path = root / rel
        if path.is_file() and line.format(version) not in path.read_text("utf-8").splitlines():
            issues.append(MetadataIssue(rel, "version_mismatch"))
    return issues


def validate_repository_metadata(root: Path) -> tuple[MetadataIssue, ...]:
    """Validate identity, licence parity, domain descriptor and tree boundaries."""
    issues = _fragment_issues(root)
    for rel in REQUIRED_PATHS:
        if not (root / rel).is_file():
            issues.append(MetadataIssue(rel, "missing_required_path"))
    for forbidden in sorted(FORBIDDEN_NAMES):
        if (root / forbidden).exists():
            issues.append(MetadataIssue(forbidden, "forbidden_path_present"))
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_WALK_DIRS for part in rel_parts):
            continue
        if path.name in FORBIDDEN_WORKGRAPH_DIRS or (
            path.is_file() and path.suffix.lower() in FORBIDDEN_WORKGRAPH_SUFFIXES
        ):
            issues.append(
                MetadataIssue(path.relative_to(root).as_posix(), "forbidden_workgraph_store")
            )

    pyproject_path = root / "pyproject.toml"
    version = ""
    if pyproject_path.is_file():
        try:
            py = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            issues.append(MetadataIssue("pyproject.toml", "invalid_toml"))
        else:
            proj = py.get("project")
            if not isinstance(proj, dict):
                issues.append(MetadataIssue("pyproject.toml", "missing_project_table"))
            else:
                if proj.get("name") != "ordinantia":
                    issues.append(MetadataIssue("pyproject.toml", "wrong_project_name"))
                version = str(proj.get("version", ""))
                if not version:
                    issues.append(MetadataIssue("pyproject.toml", "missing_version"))
                else:
                    issues.extend(_version_issues(root, version))
                if proj.get("license") != SPDX_LICENCE:
                    issues.append(MetadataIssue("pyproject.toml", "wrong_licence"))
                if not proj.get("requires-python"):
                    issues.append(MetadataIssue("pyproject.toml", "missing_requires_python"))
                if not proj.get("license-files"):
                    issues.append(MetadataIssue("pyproject.toml", "missing_license_files"))

    license_path = root / "LICENSE"
    if license_path.is_file() and (
        "GNU AFFERO GENERAL PUBLIC LICENSE" not in license_path.read_text(encoding="utf-8")
    ):
        issues.append(MetadataIssue("LICENSE", "wrong_licence_text"))

    citation_path = root / "CITATION.cff"
    if citation_path.is_file():
        cit = citation_path.read_text(encoding="utf-8")
        if f"license: {SPDX_LICENCE}" not in cit:
            issues.append(MetadataIssue("CITATION.cff", "wrong_licence"))

    for rel, expected_lic, check_repo in (
        (".zenodo.json", SPDX_LICENCE, False),
        ("codemeta.json", f"https://spdx.org/licenses/{SPDX_LICENCE}", True),
    ):
        doc = _load_unique_json(root / rel)
        if isinstance(doc, str):
            issues.append(MetadataIssue(rel, doc))
            continue
        if doc.get("license") != expected_lic:
            issues.append(MetadataIssue(rel, "wrong_licence"))
        if version and doc.get("version") != version:
            issues.append(MetadataIssue(rel, "version_mismatch"))
        if check_repo and doc.get("codeRepository") != PUBLIC_REMOTE:
            issues.append(MetadataIssue(rel, "wrong_repository_url"))

    dom = _load_unique_json(root / "repository-domain.json")
    if isinstance(dom, str):
        issues.append(MetadataIssue("repository-domain.json", dom))
    else:
        vp = dom.get("validation_profile")
        expected_vp = {
            "id": "gotm.enterprise-repository-tier0.local-scaffold",
            "revision": "2026-12-07",
            "profile_sha256": PROFILE_SHA256,
            "standard_sha256": STANDARD_SHA256,
        }
        if (
            dom.get("repository_name") != REPOSITORY_NAME
            or dom.get("owner_group") != OWNER_GROUP
            or dom.get("lifecycle") != LIFECYCLE
            or dom.get("public_remote") != PUBLIC_REMOTE
            or vp != expected_vp
        ):
            issues.append(MetadataIssue("repository-domain.json", "descriptor_mismatch"))

    schema_doc = _load_unique_json(root / "schemas/repository-domain.schema.json")
    if isinstance(schema_doc, str) or schema_doc.get("type") != "object":
        issues.append(MetadataIssue("schemas/repository-domain.schema.json", "invalid_schema"))

    return tuple(issues)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the repository metadata CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    issues = validate_repository_metadata(Path(args.root))
    status = "pass" if not issues else "refused"
    out = sys.stdout if stdout is None else stdout
    if args.json:
        payload = {
            "gate": "repository_metadata",
            "status": status,
            "reasons": [{"path": i.path, "code": i.code} for i in issues],
        }
        out.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    else:
        out.write(f"repository_metadata: {status}\n")
    return 0 if not issues else 2


if __name__ == "__main__":
    raise SystemExit(main())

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
import hashlib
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
    "capability-inventory.json",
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


@dataclass(frozen=True)
class _JsonDocument:
    """Keep the exact bytes together with the fields parsed from them."""

    fields: dict[str, object]
    raw: bytes


def _load_unique_json(path: Path) -> _JsonDocument | str:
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
        if path.is_symlink() or not path.is_file():
            return "invalid_json"
        raw = path.read_bytes()
        parsed = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_const
        )
    except (OSError, ValueError, RecursionError):
        return "invalid_json"
    if not isinstance(parsed, dict):
        return "json_not_object"
    return _JsonDocument(parsed, raw)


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


def _workgraph_issues(root: Path) -> list[MetadataIssue]:
    """Prune excluded trees before descent and retain the original path order."""
    stores: list[Path] = []
    for parent, directories, files in root.walk():
        directories[:] = [name for name in directories if name not in EXCLUDED_WALK_DIRS]
        stores.extend(parent / name for name in directories if name in FORBIDDEN_WORKGRAPH_DIRS)
        for name in files:
            path = parent / name
            if name in FORBIDDEN_WORKGRAPH_DIRS or (
                path.suffix.lower() in FORBIDDEN_WORKGRAPH_SUFFIXES and path.is_file()
            ):
                stores.append(path)
    return [
        MetadataIssue(path.relative_to(root).as_posix(), "forbidden_workgraph_store")
        for path in sorted(stores)
    ]


def _path_issues(root: Path) -> list[MetadataIssue]:
    issues = _fragment_issues(root)
    for rel in REQUIRED_PATHS:
        if not (root / rel).is_file():
            issues.append(MetadataIssue(rel, "missing_required_path"))
    for forbidden in sorted(FORBIDDEN_NAMES):
        if (root / forbidden).exists():
            issues.append(MetadataIssue(forbidden, "forbidden_path_present"))
    issues.extend(_workgraph_issues(root))
    return issues


def _project_version(root: Path, issues: list[MetadataIssue]) -> str:
    """Check package metadata and return the version used by the other records."""
    path = root / "pyproject.toml"
    if not path.is_file():
        return ""
    try:
        py = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        issues.append(MetadataIssue("pyproject.toml", "invalid_toml"))
        return ""
    proj = py.get("project")
    if not isinstance(proj, dict):
        issues.append(MetadataIssue("pyproject.toml", "missing_project_table"))
        return ""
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
    return version


def _licence_issues(root: Path, version: str) -> list[MetadataIssue]:
    """Compare licence, version and repository declarations across public records."""
    issues: list[MetadataIssue] = []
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
        if doc.fields.get("license") != expected_lic:
            issues.append(MetadataIssue(rel, "wrong_licence"))
        if version and doc.fields.get("version") != version:
            issues.append(MetadataIssue(rel, "version_mismatch"))
        if check_repo and doc.fields.get("codeRepository") != PUBLIC_REMOTE:
            issues.append(MetadataIssue(rel, "wrong_repository_url"))
    return issues


def _inventory_issues(root: Path, descriptor: _JsonDocument) -> list[MetadataIssue]:
    """Verify the declared source without opening any path supplied by the inventory."""
    name = "capability-inventory.json"
    inventory = _load_unique_json(root / name)
    if isinstance(inventory, str):
        return [MetadataIssue(name, inventory)]

    source = inventory.fields.get("source_metadata")
    if not isinstance(source, dict) or source.get("path") != "repository-domain.json":
        return [MetadataIssue(name, "inventory_source_mismatch")]
    if source.get("sha256") != hashlib.sha256(descriptor.raw).hexdigest():
        return [MetadataIssue(name, "inventory_digest_mismatch")]

    # The inventory also lists package capabilities and schemas beyond the descriptor.
    shared = ("repository_name", "lifecycle", "claims", "evidence_maturity")
    if any(
        key not in descriptor.fields or inventory.fields.get(key) != descriptor.fields[key]
        for key in shared
    ):
        return [MetadataIssue(name, "inventory_descriptor_mismatch")]
    return []


def _domain_issues(root: Path) -> list[MetadataIssue]:
    issues: list[MetadataIssue] = []
    schema_doc = _load_unique_json(root / "schemas/repository-domain.schema.json")
    fields: object = None
    if isinstance(schema_doc, str) or schema_doc.fields.get("type") != "object":
        issues.append(MetadataIssue("schemas/repository-domain.schema.json", "invalid_schema"))
    else:
        fields = schema_doc.fields.get("required")

    descriptor = _load_unique_json(root / "repository-domain.json")
    if isinstance(descriptor, str):
        issues.append(MetadataIssue("repository-domain.json", descriptor))
        return issues
    dom = descriptor.fields
    if (
        dom.get("repository_name") != REPOSITORY_NAME
        or dom.get("owner_group") != OWNER_GROUP
        or dom.get("lifecycle") != LIFECYCLE
        or dom.get("public_remote") != PUBLIC_REMOTE
        or sorted(dom) != fields
    ):
        issues.append(MetadataIssue("repository-domain.json", "descriptor_mismatch"))
    else:
        issues.extend(_inventory_issues(root, descriptor))
    return issues


def validate_repository_metadata(root: Path) -> tuple[MetadataIssue, ...]:
    """Validate identity, licence parity, domain descriptor and tree boundaries."""
    issues = _path_issues(root)
    version = _project_version(root, issues)
    issues.extend(_licence_issues(root, version))
    issues.extend(_domain_issues(root))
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

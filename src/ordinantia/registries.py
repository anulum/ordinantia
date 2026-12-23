# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — UWG registry loaders, namespace safety and confidentiality checks
"""Load and validate UWG v0.4 registries from a runtime directory (zero bundled fleet data)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import cast

from jsonschema import Draft202012Validator

from .jcs import jcs_sha256
from .records import INTAKE_LIMIT, bounded_bytes, decode_record
from .schema_documents import read_document

#: Packaged purely synthetic example registry for tests and documentation only.
SYNTHETIC_REGISTRY_DIR = Path(__file__).resolve().parent / "examples" / "synthetic_registries"

_REPO_ROW_SCHEMA_PATH = (
    Path(__file__).resolve().parent / "schemas" / "registry_repository.v1.schema.json"
)

_DEFAULT_LANE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,23}$")
_NAMESPACE_CODE_RE = re.compile(r"^[A-Z][A-Z0-9]{1,7}$")
_VENDOR_SEAT_RE = re.compile(r"\b(?:claude|gemini|codex|grok|kimi)-[0-9a-f]{4,}\b", re.IGNORECASE)

#: Codes refused by repository commit hooks or reserved technical tokens (VAL-02).
_REFUSED_HOOK_CODES: frozenset[str] = frozenset(
    {
        "RIGOR",
        "REM",
        "WEBM",
        "FEAT",
        "FIX",
        "DOCS",
        "TEST",
        "CI",
        "BUILD",
        "CHORE",
        "PERF",
        "STYLE",
        "REVERT",
        "API",
        "ABI",
        "RFC",
        "CVE",
        "DOI",
        "SPDX",
        "SBOM",
        "HTTP",
        "HTTPS",
        "JSON",
        "YAML",
        "TOML",
        "SQL",
        "UTF",
        "ASCII",
        "POSIX",
        "UUID",
        "ULID",
    }
)

#: Forbidden hardware-constant or host-name tokens in policy registries (UWG R8).
_FORBIDDEN_HOST_TOKENS: tuple[str, ...] = (
    "anulum-msi",
    "localhost",
    "127.0.0.1",
    "/home/",
    "/media/",
)


def resolve_registry_dir(explicit_dir: Path | None = None) -> Path:
    """Resolve the runtime registry directory from an explicit path or environment variable."""
    if explicit_dir is not None:
        return explicit_dir
    env_path = os.environ.get("ORDINANTIA_REGISTRY_DIR", "").strip()
    if env_path:
        return Path(env_path)
    raise ValueError(
        "No registry directory configured; pass --registry-dir or set ORDINANTIA_REGISTRY_DIR"
    )


def validate_namespace_hook_safety(code: str) -> tuple[str, ...]:
    """Return VAL-02 errors when ``code`` is malformed, hook-unsafe, or collides with an acronym."""
    errors: list[str] = []
    if _NAMESPACE_CODE_RE.fullmatch(code) is None:
        errors.append(f"VAL-02: namespace code {code!r} must match ^[A-Z][A-Z0-9]{{1,7}}$")
    if code in _REFUSED_HOOK_CODES:
        errors.append(
            f"VAL-02: namespace code {code!r} is refused by commit-hook safety or acronym policy"
        )
    return tuple(errors)


_POLICIES = ("labels", "classes", "priority_policy", "resource_policy")


def _lane_name(namespace: str) -> str:
    if not _NAMESPACE_CODE_RE.fullmatch(namespace):
        raise ValueError("invalid lane namespace")
    return f"lanes/{namespace}.json"


def _read_bytes(root: Path, name: str) -> bytes:
    path = root / name
    if root.is_symlink() or path.parent.is_symlink():
        raise ValueError("indirect registry path")
    if not path.exists():
        raise FileNotFoundError("missing registry input")
    return bounded_bytes(path)


def _document(raw: bytes) -> dict[str, object]:
    try:
        return decode_record(raw.decode("utf-8"))
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid registry JSON object") from exc


class RegistrySnapshot:
    """Capture one bounded set of registry bytes and hash its relative-name manifest."""

    def __init__(self, root: Path) -> None:
        raw = _read_bytes(root, "namespaces.json")
        files = {"namespaces.json": raw}
        entries = _document(raw).get("namespaces")
        if not isinstance(entries, list):
            raise ValueError("invalid namespace list")
        names = ["OWNERS", "repositories.json", *(f"{policy}.json" for policy in _POLICIES)]
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("code"), str):
                raise ValueError("invalid namespace entry")
            names.append(_lane_name(entry["code"]))
        size = len(raw)
        for name in dict.fromkeys(names):
            data = _read_bytes(root, name)
            size += len(data)
            if size > INTAKE_LIMIT:
                raise ValueError("registry intake limit exceeded")
            files[name] = data
        self.files = MappingProxyType(files)
        self.sha256 = jcs_sha256(
            {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
        )


type RegistrySource = Path | RegistrySnapshot


def _read_json_object(source: RegistrySource, name: str) -> dict[str, object]:
    if isinstance(source, RegistrySnapshot):
        return _document(source.files[name])
    return _document(_read_bytes(source, name))


def load_namespaces(registry_dir: RegistrySource) -> dict[str, object]:
    """Load namespaces.json."""
    return _read_json_object(registry_dir, "namespaces.json")


def load_lanes(namespace: str, registry_dir: RegistrySource) -> dict[str, object]:
    """Load one namespace lane document."""
    return _read_json_object(registry_dir, _lane_name(namespace))


def load_repositories(registry_dir: RegistrySource) -> dict[str, object]:
    """Load repositories.json."""
    return _read_json_object(registry_dir, "repositories.json")


def load_classes(registry_dir: RegistrySource) -> dict[str, object]:
    """Load the class vocabulary used by migration grading."""
    return _read_json_object(registry_dir, "classes.json")


def load_policy_registries(registry_dir: RegistrySource) -> dict[str, dict[str, object]]:
    """Load labels, classes, priority_policy and resource_policy registries."""
    return {name: _read_json_object(registry_dir, f"{name}.json") for name in _POLICIES}


def load_owners(registry_dir: RegistrySource) -> dict[str, object]:
    """Load the role-based OWNERS mapping."""
    return _read_json_object(registry_dir, "OWNERS")


def _repository_row_validator() -> Draft202012Validator:
    """Load and check the Draft 2020-12 repository-row schema."""
    _, schema = read_document(_REPO_ROW_SCHEMA_PATH, "registry_repository.v1")
    return Draft202012Validator(schema)


def _validate_namespace_entries(
    ns_doc: dict[str, object],
    registry_dir: RegistrySource,
    scopes: dict[str, tuple[object, object]],
) -> tuple[set[str], list[str]]:
    """Validate namespaces.json entries, VAL-02 safety, lanes files and role neutrality."""
    raw_namespaces = ns_doc.get("namespaces")
    if not isinstance(raw_namespaces, list) or not raw_namespaces:
        return set(), ["VAL-02: namespaces.json must define a non-empty namespaces list"]
    if _VENDOR_SEAT_RE.search(json.dumps(ns_doc)):
        return set(), ["R1: namespaces.json must reference roles, never vendor-prefixed seat IDs"]

    known_ns: set[str] = set()
    errors: list[str] = []
    for entry in raw_namespaces:
        if not isinstance(entry, dict) or not isinstance(entry.get("code"), str):
            errors.append("VAL-02: namespace entry missing string code")
            continue
        code = entry["code"]
        errors.extend(validate_namespace_hook_safety(code))
        if code in known_ns:
            errors.append(f"VAL-02: duplicate namespace code {code!r}")
        known_ns.add(code)
        if not isinstance(entry.get("accountable_role"), str) or not entry["accountable_role"]:
            errors.append(f"R1: namespace {code!r} must define role-based accountable_role")
        if not _NAMESPACE_CODE_RE.fullmatch(code):
            continue
        try:
            lane = load_lanes(code, registry_dir)
        except FileNotFoundError:
            errors.append(f"VAL-02: missing lanes file for namespace {code!r}")
            continue
        scopes[code] = (entry.get("lanes"), lane.get("lanes"))
        if lane.get("namespace") != code:
            errors.append(f"VAL-02: lanes/{code}.json namespace mismatch")
    return known_ns, errors


def _repository_identity_errors(
    repo: dict[str, object], idx: int, seen_paths: set[str], seen_keys: set[str], known_ns: set[str]
) -> list[str]:
    """Check path and key uniqueness, owner membership and remote consistency."""
    errors: list[str] = []
    path = repo.get("monorepo_relpath")
    if isinstance(path, str):
        relative = PurePosixPath(path)
        if (
            not relative.parts
            or relative.is_absolute()
            or ".." in relative.parts
            or str(relative) != path
            or "\\" in path
            or "\x00" in path
            or re.match(r"^[A-Za-z]:", path)
        ):
            errors.append(f"VAL-13: repository row[{idx}] requires a canonical relative path")
        elif path in seen_paths:
            errors.append(f"VAL-02: duplicate repository path at row[{idx}]")
        seen_paths.add(path)
    key = repo.get("repo_key")
    if isinstance(key, str) and key:
        if key in seen_keys:
            errors.append(f"VAL-02: duplicate repo_key {key!r}")
        seen_keys.add(key)
    owner_ns = repo.get("owner_group")
    if isinstance(owner_ns, str) and owner_ns not in known_ns:
        errors.append(f"VAL-02: repository {key!r} references unknown namespace {owner_ns!r}")
    if repo.get("has_git") is False and repo.get("remote") is not None:
        errors.append(f"VAL-13: repository {key!r} without .git must have remote=null")
    return errors


def _validate_repository_entries(repos_doc: dict[str, object], known_ns: set[str]) -> list[str]:
    """Validate every repository row against registry_repository.v1.schema.json and invariants."""
    raw_repos = repos_doc.get("repositories")
    if not isinstance(raw_repos, list) or not raw_repos:
        return ["VAL-13: repositories.json must contain a non-empty repositories list"]

    row_validator = _repository_row_validator()
    seen_keys: set[str] = set()
    seen_paths: set[str] = set()
    websites = 0
    origins = 0
    errors: list[str] = []
    for idx, repo in enumerate(raw_repos):
        if not isinstance(repo, dict):
            errors.append(f"VAL-13: repository row[{idx}] must be an object")
            continue
        row_errs = sorted(row_validator.iter_errors(repo), key=lambda e: str(e.message))
        for err in row_errs:
            errors.append(f"VAL-13: repository row[{idx}] schema error: {err.message}")
        websites += int(repo.get("kind") == "website")
        origins += int(repo.get("remote") is not None)
        errors.extend(_repository_identity_errors(repo, idx, seen_paths, seen_keys, known_ns))
    if "denominator_summary" in repos_doc:
        summary = repos_doc["denominator_summary"]
        if not isinstance(summary, dict):
            errors.append("VAL-13: denominator_summary must be an object")
            return errors
        total = len(raw_repos)
        for field, expected in (
            ("total", total),
            ("code_root_entries", total - websites),
            ("webmaster_site_entries", websites),
            ("with_origin_remote", origins),
            ("without_origin_remote", total - origins),
        ):
            count = summary.get(field)
            if type(count) is not int or count != expected:
                errors.append(f"VAL-13: denominator_summary.{field} must equal {expected}")
    return errors


def _allows_default(row: dict[str, object], key: str, keys: set[str]) -> bool:
    """Only a missing binding is unrestricted."""
    if row.get("lane_policy") not in ("standard", "security_non_openai"):
        return False
    if "bound_repositories" not in row:
        return True
    bound = row["bound_repositories"]
    return (
        isinstance(bound, list)
        and key in bound
        and all(isinstance(target, str) and target in keys for target in bound)
        and len(bound) == len(set(bound))
    )


def _default_available(lane: str, key: str, keys: set[str], scope: tuple[object, object]) -> bool:
    if not _DEFAULT_LANE_RE.fullmatch(lane):
        return False
    declared, rows = scope
    if not isinstance(declared, list) or declared.count(lane) != 1 or not isinstance(rows, list):
        return False
    matches = [row for row in rows if isinstance(row, dict) and row.get("code") == lane]
    return len(matches) == 1 and _allows_default(matches[0], key, keys)


def _default_errors(doc: dict[str, object], scopes: dict[str, tuple[object, object]]) -> list[str]:
    """Use only already validated repository identities and the same lane reads."""
    rows = cast(list[dict[str, str]], doc["repositories"])
    keys = {r["repo_key"] for r in rows}
    return [
        f"VAL-13: unavailable default lane at repository row[{idx}]"
        for idx, row in enumerate(rows)
        if "default_lane" in row
        and not _default_available(
            row["default_lane"], row["repo_key"], keys, scopes[row["owner_group"]]
        )
    ]


def validate_registries(registry_dir: RegistrySource) -> tuple[str, ...]:
    """Validate cross-registry invariants (VAL-02, VAL-13, VAL-22, R1, R8)."""
    ns_doc = load_namespaces(registry_dir)
    scopes: dict[str, tuple[object, object]] = {}
    known_ns, errors = _validate_namespace_entries(ns_doc, registry_dir, scopes)
    if not known_ns:
        return tuple(errors)

    try:
        repositories = load_repositories(registry_dir)
    except ValueError:
        errors.append("VAL-13: invalid repository registry input")
    else:
        errors.extend(_validate_repository_entries(repositories, known_ns))
        if not errors:
            errors.extend(_default_errors(repositories, scopes))

    for name, doc in load_policy_registries(registry_dir).items():
        serialised = json.dumps(doc, sort_keys=True).lower()
        for forbidden in _FORBIDDEN_HOST_TOKENS:
            if forbidden in serialised:
                errors.append(f"R8: {name}.json contains forbidden host/path token {forbidden!r}")

    errors.extend(_owner_errors(load_owners(registry_dir), known_ns))
    return tuple(errors)


def _owner_errors(owners: dict[str, object], known_ns: set[str]) -> tuple[str, ...]:
    """Check independent role naming and namespace coverage."""
    errors: list[str] = []
    if _VENDOR_SEAT_RE.search(json.dumps(owners)):
        errors.append("R1: OWNERS must use role identifiers, never vendor-prefixed seat IDs")
    raw_owners = owners.get("namespaces")
    if not isinstance(raw_owners, dict):
        errors.append("VAL-22: OWNERS must define a namespaces mapping")
    else:
        for code in sorted(known_ns):
            if code not in raw_owners:
                errors.append(f"VAL-22: OWNERS missing approvers for namespace {code!r}")

    return tuple(errors)

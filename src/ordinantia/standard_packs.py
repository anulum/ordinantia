# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — RIGOR StandardPack v1.1 compiler and OSCAL 1.1.2 catalog exporter
"""Compile standards.json into signed RIGOR StandardPack v1.1 packs and OSCAL 1.1.2 catalogs."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from abc import abstractmethod
from collections.abc import Set as AbstractSet
from datetime import datetime
from pathlib import Path
from typing import Final, Protocol, cast, runtime_checkable

from ordinantia.condition_dsl import ConditionExpression
from ordinantia.jcs import rigor_canonical_digest
from ordinantia.publication_gate import PRACTICE_ROWS
from ordinantia.records import unique_keys

PACK_COMPONENT_SCHEMA_VERSION: Final = "1.0"
PACK_SCHEMA_VERSION: Final = "1.1"
PACK_SIGNATURE_SCHEMA_VERSION: Final = "1.0"
TRUST_STORE_SCHEMA_VERSION: Final = "1.0"
ED25519_ALGORITHM: Final = "ed25519"
STANDARD_PACK_SIGNATURE_DOMAIN: Final = "rigor-foundry.standard-pack.v1"
ED25519_SIGNATURE_MESSAGE_PREFIX: Final = b"RIGOR-FOUNDRY-ED25519\x00v1\x00"
OSCAL_VERSION: Final = "1.1.2"
ORDINANTIA_OSCAL_NS: Final = "https://anulum.li/ns/ordinantia/oscal/v1"
BASELINE_LICENCE: Final = "AGPL-3.0-or-later"
DECISION_RECORD_RE: Final = re.compile(r"^Decision record:\s*sha256:([0-9a-f]{64})$")

#: Exact 14 audit domains accepted by rigor_foundry.models.AUDIT_DOMAINS.
RIGOR_AUDIT_DOMAINS: Final[tuple[str, ...]] = (
    "test-authenticity",
    "architecture-and-wiring",
    "godfile-responsibility",
    "application-security",
    "supply-chain",
    "api-abi-schema-compatibility",
    "scientific-numerical-correctness",
    "reliability-and-concurrency",
    "performance-and-reproducibility",
    "data-and-privacy",
    "operations-and-observability",
    "packaging-deployment-iac",
    "documentation-claims-ip",
    "ownership-and-maintenance",
)

_TARGET_LEVELS: Final[frozenset[str]] = frozenset(
    {"baseline", "production", "enterprise", "industrial-safety"}
)
_SEVERITIES: Final[frozenset[str]] = frozenset({"P0", "P1", "P2", "P3", "P4"})
_STANDARD_CLASSES: Final[frozenset[str]] = frozenset({"NOW", "ADOPT", "WHEN", "WATCH"})
PRACTICES_PACK_ID: Final = "uwg-practices"
_PRACTICE_SOURCES: Final[tuple[str, ...]] = ("openssf", "ssdf")
_DECISION_DATE_RE: Final = re.compile(r"(20\d{2})-?(0[1-9]|1[0-2])-?(0[1-9]|[12]\d|3[01])")

STANDARDS_REGISTRY_PATH = Path(__file__).resolve().parent / "data" / "standards.json"


@runtime_checkable
class PackSigner(Protocol):
    """Signing protocol implemented by the D10 key system post-K2 (and dry-run signers pre-K2)."""

    @property
    @abstractmethod
    def key_id(self) -> str:
        """Stable key identifier recorded in the detached RIGOR pack signature."""

    @abstractmethod
    def sign_pack_payload_digest(self, payload_digest: str) -> str:
        """Sign ``payload_digest`` under RIGOR's domain-separated Ed25519 v1 protocol."""


def _iter_owner_decision_files(coord_root: Path) -> list[Path]:
    """Find current group/project records and legacy owner-only layouts."""
    if not coord_root.is_dir():
        raise FileNotFoundError("decision root unavailable")
    roots = [sub for name in ("planning", "handovers") if (sub := coord_root / name).is_dir()]
    patterns = ("OWNER_DECISION_*.md", "*/OWNER_DECISION_*.md", "*/*/OWNER_DECISION_*.md")
    candidates = [p for sub in roots for pat in patterns for p in sub.glob(pat)]
    candidates.extend(coord_root.glob(patterns[0]))
    current = coord_root / "decisions"
    candidates.extend(current.glob("*/*/DECISION_*.md"))
    if not roots and not current.is_dir():
        candidates.extend(p for pat in patterns[1:] for p in coord_root.glob(pat))
    return [
        p
        for p in candidates
        if p.is_file()
        and not any(
            part.is_symlink() for part in (p, *p.parents) if part.is_relative_to(coord_root)
        )
    ]


def _approved_header(path: Path, text: str, stamp: datetime) -> bool:
    """Read only the writer's unambiguous top-level decision fields."""
    header, end, _ = text.partition("\n---\n")
    if not header.startswith("---\n") or not end:
        return (
            text.startswith("<!--")
            and "\n# Owner Decision Record: " in text
            and "\n- **Rights Holder:** " in text
            and f"- **Date Recorded (UTC):** `{stamp.isoformat()}Z`" in text
        )
    required = {
        "record_type": "decision",
        "decided_by": "owner",
        "status": "approved",
        "group": path.parent.parent.name,
        "project": path.parent.name,
        "written": stamp.strftime("'%Y-%m-%dT%H:%M:%SZ'"),
    }
    for key, value in required.items():
        values = [line for line in header.splitlines() if line.startswith(key + ":")]
        if values != [f"{key}: {value}"]:
            return False
    return True


def _modern_date(path: Path, digest: str, text: str) -> str | None:
    """Verify the companion seal, exact basename and calendar timestamp."""
    seal = path.with_suffix(".md.sha256")
    if seal.is_symlink() or not seal.is_file():
        return None
    if seal.read_bytes() != f"{digest}  {path.name}\n".encode():
        return None
    try:
        stamp = datetime.strptime(path.name.split("_")[1], "%Y-%m-%dT%H%M%SZ")
    except ValueError:
        return None
    if not _approved_header(path, text, stamp):
        return None
    return stamp.date().isoformat()


def _matches_licence(text: str, licence: str, repository: str | None) -> bool:
    """Require explicit licence scope instead of accepting unrelated owner decisions."""
    licences = re.findall(r"^- \*\*Licence Identifier:\*\* `([^`\n]+)`$", text, re.MULTILINE)
    repos = re.findall(r"^- \*\*Repository:\*\* `([^`\n]+)`", text, re.MULTILINE)
    return (
        licences == [licence]
        and len(repos) == 1
        and repository is not None
        and repos[0].casefold() == repository.casefold()
    )


def _decision_index(
    coord_root: Path, licence: str | None = None, repository: str | None = None
) -> dict[str, str]:
    """Index one byte snapshot per record. Legacy records can lack a date."""
    dates: dict[str, str] = {}
    for path in _iter_owner_decision_files(coord_root):
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8", errors="replace")
        if path.name.startswith("DECISION_"):
            date = _modern_date(path, digest, text)
            if not date or (
                licence is not None and not _matches_licence(text, licence, repository)
            ):
                continue
            dates[digest] = date
        else:
            match = _DECISION_DATE_RE.search(path.name) or _DECISION_DATE_RE.search(text[:2048])
            dates[digest] = "-".join(match.groups()) if match else ""
    if not dates:
        raise ValueError("V04-NOTE-06: no sealed owner decisions matched")
    return dates


def sealed_owner_decision_dates(coord_root: Path) -> dict[str, str]:
    """Return decision dates by digest and refuse an empty dated index."""
    dated = {key: value for key, value in _decision_index(coord_root).items() if value}
    if not dated:
        raise ValueError("no sealed owner decisions with a date")
    return dated


def sealed_owner_decision_digests(coord_root: Path) -> frozenset[str]:
    """Return digests for approved current decisions and legacy owner records."""
    return frozenset(_decision_index(coord_root))


def _source_identifiers(raw: dict[str, object]) -> dict[str, frozenset[str]]:
    """Return the identifiers each practice source defines, as the registry records them."""
    sources = raw.get("practice_sources")
    if not isinstance(sources, dict) or set(sources) != set(_PRACTICE_SOURCES):
        raise ValueError(f"practice_sources must hold exactly {list(_PRACTICE_SOURCES)}")
    known: dict[str, frozenset[str]] = {}
    for name, source in sources.items():
        ids = source.get("ids") if isinstance(source, dict) else None
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i for i in ids):
            raise ValueError(f"practice source {name} must list its identifiers")
        known[name] = frozenset(ids)
    return known


def _validate_counterparts(
    practice_id: str, name: str, mapping: object, known: frozenset[str]
) -> None:
    """Refuse a mapping to an identifier the source lacks, or a missing one without a reason."""
    if not isinstance(mapping, dict) or set(mapping) != {"ids", "no_counterpart"}:
        raise ValueError(f"practice {practice_id} {name} must hold ids and no_counterpart")
    ids, reason = mapping["ids"], mapping["no_counterpart"]
    if not isinstance(ids, list) or len({str(i) for i in ids}) != len(ids):
        raise ValueError(f"practice {practice_id} {name} ids must be a list without repetition")
    unknown = sorted(str(i) for i in ids if i not in known)
    if unknown:
        raise ValueError(
            f"practice {practice_id} names {name} identifiers without source: {unknown}"
        )
    explained = isinstance(reason, str) and bool(reason.strip())
    if not (reason is None if ids else explained):
        raise ValueError(f"practice {practice_id} needs {name} ids or the reason there are none")


def _validate_practices(raw: dict[str, object]) -> None:
    """Validate the ``practices`` list of the registry and its mappings to the two sources."""
    known = _source_identifiers(raw)
    practices = raw.get("practices")
    if not isinstance(practices, list) or not practices:
        raise ValueError("standards.json must contain a non-empty practices list")
    seen: set[str] = set()
    for item in practices:
        practice_id = item.get("practice_id") if isinstance(item, dict) else None
        if not isinstance(practice_id, str) or not practice_id or practice_id in seen:
            raise ValueError(f"invalid or duplicate practice_id: {practice_id!r}")
        seen.add(practice_id)
        if item.get("pack_id") != PRACTICES_PACK_ID:
            raise ValueError(f"practice {practice_id} must belong to {PRACTICES_PACK_ID}")
        for field, allowed in (
            ("audit_domain", RIGOR_AUDIT_DOMAINS),
            ("target_level", _TARGET_LEVELS),
            ("severity", _SEVERITIES),
        ):
            if item.get(field) not in allowed:
                raise ValueError(f"unsupported {field} for practice {practice_id}")
        rows = item.get("checker_rows")
        if not isinstance(rows, list) or not all(
            isinstance(row, str) and row in PRACTICE_ROWS for row in rows
        ):
            raise ValueError(f"practice {practice_id} checker_rows must be known row ids")
        for name in _PRACTICE_SOURCES:
            _validate_counterparts(practice_id, name, item.get(name), known[name])


def repository_kinds(standards_doc: dict[str, object]) -> frozenset[str]:
    """Read the declared kinds, including names that no condition currently tests."""
    kinds = standards_doc.get("repository_kinds")
    if not isinstance(kinds, dict) or not kinds:
        raise ValueError("repository_kinds must be a non-empty object")
    for name, description in cast(dict[object, object], kinds).items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", name):
            raise ValueError("invalid name in repository_kinds")
        if (
            not isinstance(description, str)
            or not description
            or description != description.strip()
            or not description.isprintable()
        ):
            raise ValueError(f"invalid description in repository_kinds for {name}")
    return frozenset(cast(dict[str, str], kinds))


def _check_kind(node: ConditionExpression, kinds: frozenset[str], *, positive: bool = True) -> None:
    """Check every branch, even one that a particular profile would never reach."""
    for child in node.children:
        _check_kind(child, kinds, positive=not positive if node.operator == "not" else positive)
    if node.reference.startswith("repo.kind."):
        raise ValueError("repo.kind has no subfields")
    if node.reference != "repo.kind" or node.operator == "exists":
        return
    if not positive or node.operator != "eq":
        raise ValueError("repo.kind requires a positive equality")
    if not isinstance(node.value, str) or node.value not in kinds:
        raise ValueError("repo.kind must name a declared repository kind")


def _scope_name(entry: dict[str, object]) -> str:
    """Refuse malformed names before admitting them to the registry vocabulary."""
    name = entry.get("scope_domain")
    if not isinstance(name, str) or not name or name.strip() != name or not name.isprintable():
        raise ValueError("scope_domain must be a printable name without surrounding whitespace")
    return name


def validate_scope_domains(registry: dict[str, object], declared: object) -> frozenset[str]:
    """Check explicit audit domains before removing order from a profile's list."""
    known = {
        _scope_name(entry)
        for section in ("standards", "practices")
        for entry in cast(list[dict[str, object]], registry[section])
    }
    if not isinstance(declared, (list, tuple, AbstractSet)):
        raise ValueError(f"scope_domains requires a list or set of names from {sorted(known)}")
    selected: set[str] = set()
    for name in declared:
        if not isinstance(name, str) or name not in known:
            raise ValueError(f"scope_domains has an unknown name, choose from {sorted(known)}")
        if name in selected:
            raise ValueError(f"scope_domains repeats a name, choose once from {sorted(known)}")
        selected.add(name)
    return frozenset(selected)


def _pack_entries(standards_doc: dict[str, object]) -> list[dict[str, object]]:
    """Check kind references on load and again before exporting a mutable document."""
    kinds = repository_kinds(standards_doc)
    standards = cast(list[dict[str, object]], standards_doc["standards"])
    entries = [*standards, *cast(list[dict[str, object]], standards_doc["practices"])]
    for entry in entries:
        _scope_name(entry)
        if entry.get("condition") is not None:
            _check_kind(ConditionExpression.from_dict(entry["condition"]), kinds)
    return entries


def _entry_id(entry: dict[str, object]) -> str:
    """Return the identifier of one standard or practice inside its pack."""
    return str(entry["practice_id"] if "practice_id" in entry else entry["standard_id"])


def _check_standard_fields(item: dict[str, object], std_id: str) -> None:
    if item.get("class") not in _STANDARD_CLASSES:
        raise ValueError(f"unsupported standard class for {std_id}")
    if item.get("audit_domain") not in RIGOR_AUDIT_DOMAINS:
        raise ValueError(f"unsupported RIGOR audit_domain for {std_id}")
    if item.get("target_level") not in _TARGET_LEVELS:
        raise ValueError(f"unsupported target_level for {std_id}")
    if item.get("severity") not in _SEVERITIES:
        raise ValueError(f"unsupported severity for {std_id}")
    if not isinstance(item.get("version_confirmation_needed"), bool):
        raise ValueError(f"version_confirmation_needed must be boolean for {std_id}")
    if not item.get("upstream_source_verified", False) and not item["version_confirmation_needed"]:
        raise ValueError(f"unverified standard {std_id} must set version_confirmation_needed=true")


def load_standards_registry(path: Path = STANDARDS_REGISTRY_PATH) -> dict[str, object]:
    """Load and validate ``standards.json`` structural invariants."""
    raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(raw, dict):
        raise ValueError("standards.json must be a JSON object")
    entries = raw.get("standards")
    if not isinstance(entries, list) or not entries:
        raise ValueError("standards.json must contain a non-empty standards list")
    seen_ids: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("each standard entry must be an object")
        std_id = item.get("standard_id")
        if not isinstance(std_id, str) or not std_id or std_id in seen_ids:
            raise ValueError(f"invalid or duplicate standard_id: {std_id!r}")
        seen_ids.add(std_id)
        _check_standard_fields(item, std_id)
    _validate_practices(raw)
    _pack_entries(raw)
    return cast(dict[str, object], raw)


def _build_evidence_contract(entry: dict[str, object]) -> dict[str, object]:
    """Build one integrity-bound RIGOR ``EvidenceContract`` v1.0 mapping."""
    ev = cast(dict[str, object], entry["evidence"])
    fields: dict[str, object] = {
        "schema_version": PACK_COMPONENT_SCHEMA_VERSION,
        "contract_id": str(ev["contract_id"]),
        "required_adapters": list(cast(list[str], ev["required_adapters"])),
        "evidence_types": list(cast(list[str], ev["evidence_types"])),
        "freshness_seconds": int(cast(int, ev["freshness_seconds"])),
        "minimum_independent_reviewers": int(cast(int, ev["minimum_independent_reviewers"])),
    }
    return {**fields, "contract_digest": rigor_canonical_digest(fields)}


def _build_remediation_contract(entry: dict[str, object]) -> dict[str, object]:
    """Build one integrity-bound RIGOR ``RemediationContract`` v1.0 mapping."""
    rem = cast(dict[str, object], entry["remediation"])
    fields: dict[str, object] = {
        "schema_version": PACK_COMPONENT_SCHEMA_VERSION,
        "dependencies": list(cast(list[str], rem["dependencies"])),
        "procedure_ids": list(cast(list[str], rem["procedure_ids"])),
        "acceptance_gates": list(cast(list[str], rem["acceptance_gates"])),
        "reopen_triggers": list(cast(list[str], rem["reopen_triggers"])),
        "independent_verifier_required": bool(rem["independent_verifier_required"]),
    }
    return {**fields, "contract_digest": rigor_canonical_digest(fields)}


def _build_control(pack_id: str, entry: dict[str, object]) -> dict[str, object]:
    """Build one RIGOR ``ControlDefinition`` v1.0 mapping prefixed with ``<pack_id>/``."""
    raw_cond = entry.get("condition")
    cond_dict: dict[str, object] | None = None
    if raw_cond is not None:
        cond_dict = ConditionExpression.from_dict(raw_cond).to_dict()
    evidence = _build_evidence_contract(entry)
    remediation = _build_remediation_contract(entry)
    fields: dict[str, object] = {
        "schema_version": PACK_COMPONENT_SCHEMA_VERSION,
        "control_id": f"{pack_id}/{_entry_id(entry)}",
        "version": str(entry["semver"]),
        "title": str(entry["title"]),
        "domain": str(entry["audit_domain"]),
        "severity": str(entry["severity"]),
        "target_level": str(entry["target_level"]),
        "mode": str(entry.get("mode", "require")),
        "default_applicable": bool(entry.get("default_applicable", True)),
        "condition": cond_dict,
        "evidence": evidence,
        "remediation": remediation,
    }
    return {**fields, "control_digest": rigor_canonical_digest(fields)}


def validate_pack_licence(
    licence: str,
    *,
    repository: str | None = None,
    hybrid_owner_decision_ref: str | None = None,
    coord_root: Path | None = None,
    sealed_decision_digests: AbstractSet[str] | None = None,
) -> str:
    """Enforce V04-NOTE-06 and return the signed licence string with verified decision citation."""
    if licence == BASELINE_LICENCE and hybrid_owner_decision_ref is None:
        return BASELINE_LICENCE
    if hybrid_owner_decision_ref is None:
        raise ValueError(
            "V04-NOTE-06: non-baseline or hybrid licence requires a recorded Owner decision ref"
        )
    match = DECISION_RECORD_RE.fullmatch(hybrid_owner_decision_ref.strip())
    if match is None:
        raise ValueError("V04-NOTE-06: decision ref must match 'Decision record: sha256:<64-hex>'")
    digest = match.group(1)
    digests = (
        frozenset(sealed_decision_digests)
        if sealed_decision_digests is not None
        else (
            frozenset(_decision_index(coord_root, licence, repository))
            if coord_root is not None
            else frozenset()
        )
    )
    if digest not in digests:
        raise ValueError(
            f"V04-NOTE-06: decision sha256:{digest} not found in sealed OWNER_DECISION records"
        )
    return f"{licence} (Decision record: sha256:{digest})"


def compile_standard_packs(
    standards_doc: dict[str, object],
    *,
    signer: PackSigner,
    pack_version: str = "1.0.0",
    source_uri_prefix: str = "urn:anulum:ordinantia:standards",
    licence: str = BASELINE_LICENCE,
    hybrid_owner_decision_ref: str | None = None,
    coord_root: Path | None = None,
    sealed_decision_digests: AbstractSet[str] | None = None,
) -> dict[str, dict[str, object]]:
    """Compile ``standards.json`` into signed RIGOR StandardPack v1.1 dicts using ``signer``."""
    if getattr(signer, "is_dry_run", False) and (
        "-dry-run" not in pack_version or ":dry-run:" not in source_uri_prefix
    ):
        raise ValueError(
            "dry-run signer requires prerelease '-dry-run' pack_version and ':dry-run:' source_uri"
        )
    effective_licence = validate_pack_licence(
        licence,
        hybrid_owner_decision_ref=hybrid_owner_decision_ref,
        coord_root=coord_root,
        sealed_decision_digests=sealed_decision_digests,
    )
    raw_entries = _pack_entries(standards_doc)
    grouped: dict[str, list[dict[str, object]]] = {}
    for entry in raw_entries:
        pack_id = str(entry["pack_id"])
        grouped.setdefault(pack_id, []).append(entry)

    packs: dict[str, dict[str, object]] = {}
    for pack_id in sorted(grouped):
        entries = sorted(grouped[pack_id], key=_entry_id)
        controls = [_build_control(pack_id, entry) for entry in entries]
        source_digest = rigor_canonical_digest(entries)
        payload: dict[str, object] = {
            "schema_version": PACK_SCHEMA_VERSION,
            "signature_domain": STANDARD_PACK_SIGNATURE_DOMAIN,
            "pack_id": pack_id,
            "version": pack_version,
            "source_uri": f"{source_uri_prefix}:{pack_id}",
            "source_digest": source_digest,
            "licence": effective_licence,
            "controls": controls,
        }
        payload_digest = rigor_canonical_digest(payload)
        sig_hex = signer.sign_pack_payload_digest(payload_digest)
        signature: dict[str, str] = {
            "schema_version": PACK_SIGNATURE_SCHEMA_VERSION,
            "algorithm": ED25519_ALGORITHM,
            "signature_domain": STANDARD_PACK_SIGNATURE_DOMAIN,
            "key_id": signer.key_id,
            "payload_digest": payload_digest,
            "signature_hex": sig_hex,
            "signature_digest": hashlib.sha256(bytes.fromhex(sig_hex)).hexdigest(),
        }
        body = {**payload, "signature": signature}
        packs[pack_id] = {**body, "pack_digest": rigor_canonical_digest(body)}
    return packs


def _oscal_control(pack_id: str, entry: dict[str, object]) -> dict[str, object]:
    """Return one standard or practice as an OSCAL control with its namespaced properties."""
    entry_id = _entry_id(entry)
    entry_class = str(entry.get("class", "practice"))
    values = [
        ("class", entry_class),
        ("audit-domain", str(entry["audit_domain"])),
        ("target-level", str(entry["target_level"])),
        ("rigor-control-id", f"{pack_id}/{entry_id}"),
    ]
    if "practice_id" in entry:
        for source in _PRACTICE_SOURCES:
            mapping = cast(dict[str, object], entry[source])
            values += [(source, identifier) for identifier in cast(list[str], mapping["ids"])]
            if mapping["no_counterpart"] is not None:
                values.append((f"{source}-no-counterpart", str(mapping["no_counterpart"])))
    else:
        needed = "true" if entry["version_confirmation_needed"] else "false"
        values.append(("version-confirmation-needed", needed))
        values += [("ics", code) for code in cast(list[str], entry.get("ics_codes", []))]
    return {
        "id": entry_id,
        "class": entry_class.lower(),
        "title": str(entry["title"]),
        "props": [
            {"name": name, "ns": ORDINANTIA_OSCAL_NS, "value": value} for name, value in values
        ],
    }


def export_oscal_catalog(
    standards_doc: dict[str, object],
    *,
    last_modified_utc: str = "2026-12-07T00:00:00Z",
) -> dict[str, object]:
    """Export ``standards.json`` as a deterministic NIST OSCAL 1.1.2 Catalog JSON object."""
    by_pack: dict[str, list[dict[str, object]]] = {}
    for entry in _pack_entries(standards_doc):
        by_pack.setdefault(str(entry["pack_id"]), []).append(entry)

    groups: list[dict[str, object]] = [
        {
            "id": pack_id,
            "title": f"UWG Pack {pack_id}",
            "controls": [
                _oscal_control(pack_id, entry) for entry in sorted(by_pack[pack_id], key=_entry_id)
            ],
        }
        for pack_id in sorted(by_pack)
    ]

    catalog_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://anulum.li/ordinantia/oscal/v1"))
    return {
        "catalog": {
            "uuid": catalog_uuid,
            "metadata": {
                "title": "ORDINANTIA Unified Work Graph Standards Catalog",
                "last-modified": last_modified_utc,
                "version": str(standards_doc.get("catalog_version", "1.0.0")),
                "oscal-version": OSCAL_VERSION,
            },
            "groups": groups,
        }
    }

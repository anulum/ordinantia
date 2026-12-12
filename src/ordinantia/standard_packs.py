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
from pathlib import Path
from typing import Final, Protocol, cast, runtime_checkable

from ordinantia.condition_dsl import ConditionExpression
from ordinantia.jcs import rigor_canonical_digest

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
    """Return all ``OWNER_DECISION_*.md`` files under ``coord_root``."""
    if not coord_root.is_dir():
        return []
    roots = [sub for name in ("planning", "handovers") if (sub := coord_root / name).is_dir()]
    patterns = ("OWNER_DECISION_*.md", "*/OWNER_DECISION_*.md", "*/*/OWNER_DECISION_*.md")
    candidates: list[Path] = [p for sub in roots for pat in patterns for p in sub.glob(pat)]
    candidates.extend(coord_root.glob("OWNER_DECISION_*.md"))
    if not roots:
        candidates.extend(p for pat in patterns[1:] for p in coord_root.glob(pat))
    return [p for p in candidates if p.is_file()]


def sealed_owner_decision_dates(coord_root: Path) -> dict[str, str]:
    """Return ``{sha256_hex: 'YYYY-MM-DD'}`` for sealed ``OWNER_DECISION_*.md`` files."""
    dates: dict[str, str] = {}
    for path in _iter_owner_decision_files(coord_root):
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        match = _DECISION_DATE_RE.search(path.name) or _DECISION_DATE_RE.search(
            raw.decode("utf-8", errors="replace")[:2048]
        )
        if match is not None:
            dates[digest] = f"{match.group(1)}-{match.group(2)}-{match.group(3)}"
    return dates


def sealed_owner_decision_digests(coord_root: Path) -> frozenset[str]:
    """Return SHA-256 hex digests of every sealed ``OWNER_DECISION_*.md`` under ``coord_root``."""
    return frozenset(
        hashlib.sha256(path.read_bytes()).hexdigest()
        for path in _iter_owner_decision_files(coord_root)
    )


def load_standards_registry(path: Path = STANDARDS_REGISTRY_PATH) -> dict[str, object]:
    """Load and validate ``standards.json`` structural invariants."""
    raw = json.loads(path.read_text(encoding="utf-8"))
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
        if (
            not item.get("upstream_source_verified", False)
            and not item["version_confirmation_needed"]
        ):
            raise ValueError(
                f"unverified standard {std_id} must set version_confirmation_needed=true"
            )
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
    std_id = str(entry["standard_id"])
    fields: dict[str, object] = {
        "schema_version": PACK_COMPONENT_SCHEMA_VERSION,
        "control_id": f"{pack_id}/{std_id}",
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
        else (sealed_owner_decision_digests(coord_root) if coord_root is not None else frozenset())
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
    raw_entries = cast(list[dict[str, object]], standards_doc["standards"])
    grouped: dict[str, list[dict[str, object]]] = {}
    for entry in raw_entries:
        pack_id = str(entry["pack_id"])
        grouped.setdefault(pack_id, []).append(entry)

    packs: dict[str, dict[str, object]] = {}
    for pack_id in sorted(grouped):
        entries = sorted(grouped[pack_id], key=lambda item: str(item["standard_id"]))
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


def export_oscal_catalog(
    standards_doc: dict[str, object],
    *,
    last_modified_utc: str = "2026-12-07T00:00:00Z",
) -> dict[str, object]:
    """Export ``standards.json`` as a deterministic NIST OSCAL 1.1.2 Catalog JSON object."""
    raw_entries = cast(list[dict[str, object]], standards_doc["standards"])
    by_pack: dict[str, list[dict[str, object]]] = {}
    for entry in raw_entries:
        by_pack.setdefault(str(entry["pack_id"]), []).append(entry)

    groups: list[dict[str, object]] = []
    for pack_id in sorted(by_pack):
        controls: list[dict[str, object]] = []
        for entry in sorted(by_pack[pack_id], key=lambda item: str(item["standard_id"])):
            std_id = str(entry["standard_id"])
            ics = cast(list[str], entry.get("ics_codes", []))
            props: list[dict[str, str]] = [
                {"name": "class", "ns": ORDINANTIA_OSCAL_NS, "value": str(entry["class"])},
                {
                    "name": "audit-domain",
                    "ns": ORDINANTIA_OSCAL_NS,
                    "value": str(entry["audit_domain"]),
                },
                {
                    "name": "target-level",
                    "ns": ORDINANTIA_OSCAL_NS,
                    "value": str(entry["target_level"]),
                },
                {
                    "name": "rigor-control-id",
                    "ns": ORDINANTIA_OSCAL_NS,
                    "value": f"{pack_id}/{std_id}",
                },
                {
                    "name": "version-confirmation-needed",
                    "ns": ORDINANTIA_OSCAL_NS,
                    "value": "true" if entry["version_confirmation_needed"] else "false",
                },
            ]
            for code in ics:
                props.append({"name": "ics", "ns": ORDINANTIA_OSCAL_NS, "value": code})
            controls.append(
                {
                    "id": std_id,
                    "class": str(entry["class"]).lower(),
                    "title": str(entry["title"]),
                    "props": props,
                }
            )
        groups.append({"id": pack_id, "title": f"UWG Pack {pack_id}", "controls": controls})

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

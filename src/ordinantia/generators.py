# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — deterministic public-surface generators and conformance attestations (D09 r4)
"""Generate COMPLIANCE.md, PRACTICES.md, README Standards (P10), AGENTS.md, DSSE & OD-5."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Final, cast

from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.publication_gate import (
    APPROVED_DEVELOPMENT_STATEMENT as APPROVED_DEVELOPMENT_STATEMENT,
)
from ordinantia.publication_gate import (
    APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT as APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT,
)
from ordinantia.publication_gate import (
    INTERNAL_PREVIEW_MARKER as INTERNAL_PREVIEW_MARKER,
)
from ordinantia.publication_gate import (
    INTERNAL_PREVIEW_NOTICE as INTERNAL_PREVIEW_NOTICE,
)
from ordinantia.publication_gate import (
    PublicationGateError as PublicationGateError,
)
from ordinantia.publication_gate import (
    check_publication_completeness as check_publication_completeness,
)
from ordinantia.publication_gate import (
    enforce_publication_gate as enforce_publication_gate,
)
from ordinantia.scanner import FRAMEWORK_STANDARD_IDS, OPENSSF_BADGE_LEVELS
from ordinantia.schema_validation import validate_instance
from ordinantia.standard_packs import (
    BASELINE_LICENCE,
    DECISION_RECORD_RE,
    ED25519_ALGORITHM,
    PackSigner,
    sealed_owner_decision_dates,
    validate_pack_licence,
)

HYBRID_RESERVATION_SENTENCE: Final = (
    "Hybrid and bespoke licensing reserved by the rights holder; commercial licences available."
)
BASELINE_LICENCE_STATEMENT: Final = f"AGPL-3.0-or-later (baseline). {HYBRID_RESERVATION_SENTENCE}"
PENDING_REGENERATION_MARKER: Final = "<!-- tier0v2:hand-written pending-regeneration -->"
STANDARDS_START_MARKER: Final = "<!-- standards:start -->"
STANDARDS_END_MARKER: Final = "<!-- standards:end -->"
LOGO_START_MARKER: Final = "<!-- logo-block:start -->"
LOGO_END_MARKER: Final = "<!-- logo-block:end -->"
LOCK_HEADER_RE: Final = re.compile(
    r"<!--\s*uwg-generated:\s*effective_profile_lock=sha256:([0-9a-f]{64})\s*-->"
)
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_INTERNAL_ID_RE: Final = re.compile(r"\b([A-Z]{2,8})-[1-9][0-9]*\b(?!\.)")
_NON_ITEM_PREFIXES: Final[frozenset[str]] = frozenset(
    {
        "AGPL",
        "GPL",
        "LGPL",
        "BSD",
        "MPL",
        "EPL",
        "EUPL",
        "OFL",
        "CC",
        "ISO",
        "IEC",
        "IEEE",
        "NIST",
        "RFC",
        "CVE",
        "CWE",
        "SHA",
        "UTF",
        "SPDX",
        "DO",
        "ED",
        "ML",
        "EU",
        "SP",
        "SLSA",
        "FIPS",
        "ASME",
        "PCI",
        "SOC",
        "OSPS",
        "PEP",
        "CEN",
        "CLC",
        "ITU",
        "EN",
        "ENDF",
        "ECMA",
        "OCI",
        "WCAG",
        "TLP",
        "CVSS",
        "SSVC",
        "EPSS",
        "ASVS",
        "MASVS",
        "LLM",
        "OR",
        "BIS",
        "NQA",
        "RG",
        "SSG",
        "CFR",
        "INCF",
        "TUF",
        "CODATA",
        "OCFL",
    }
)
_VENDOR_LEAK_RE: Final = re.compile(
    r"\b(?:anthropic|openai|google|claude-opus|claude-sonnet|gpt-4|gpt-5|gemini-\d)\b",
    re.IGNORECASE,
)
_TDM_HEADING_RE: Final = re.compile(
    r"^(#{1,6})\s+[^\n]*(?:text[- ]and[- ]data[- ]mining|\bTDM\b|scraping)[^\n]*$",
    re.IGNORECASE | re.MULTILINE,
)
_BADGE_LINE_RE: Final = re.compile(
    r"(?:!\[[^\]]*\]\([^)]*(?:badge|shields\.io|bestpractices\.dev|reuse\.software|scorecard|zenodo\.org|codecov\.io)[^)]*\)"
    r"|<img\b[^>]*src=[\"'][^\"']*(?:badge|shields\.io|bestpractices\.dev|reuse\.software|scorecard|zenodo\.org|codecov\.io)[^\"']*[\"'])",
    re.IGNORECASE,
)
_VALID_STATUSES: Final[frozenset[str]] = frozenset(
    {"certified", "conformance-tested", "implements", "aligned", "planned"}
)
_PROMOTED_STATUSES: Final[frozenset[str]] = frozenset(
    {"certified", "conformance-tested", "implements"}
)
_REUSE_IDS: Final[frozenset[str]] = frozenset({"reuse-3.3", "reuse-3.3-spdx"})
_GATE_IDS: Final[frozenset[str]] = frozenset(
    {
        "openssf-best-practices",
        "nist-ssdf-sp-800-218",
        "pep-561-typed-packages",
        "conventional-commits-1.0",
        "cyclonedx-1.6-purl-cle",
        "osv-schema",
        "iso-29110-9001-33001",
        "github-ci-workflows",
    }
)
_ATTESTATION_IDS: Final[frozenset[str]] = frozenset({"slsa-v1.0", "in-toto-statement-v1-dsse"})
_REUSE_SPDX_RE: Final = re.compile(r'SPDX-License-Identifier\s*=\s*"([^"]+)"')
DSSE_PAYLOAD_TYPE_IN_TOTO: Final = "application/vnd.in-toto+json"


def compute_effective_profile_lock(profile: dict[str, object]) -> str:
    """Compute the deterministic RFC 8785 JCS SHA-256 ``EffectiveProfileLock`` digest."""
    return jcs_sha256(profile)


def _format_lock_comment(lock_sha256: str) -> str:
    return f"<!-- uwg-generated: effective_profile_lock=sha256:{lock_sha256} -->"


def _validate_standards_rows(standards: Sequence[dict[str, object]]) -> None:
    """Enforce status vocabulary, R41/E1 per-standard evidence, E2 framework mapping and E3."""
    seen_evidence: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for row in standards:
        std_id = str(row.get("standard_id", ""))
        status = str(row.get("status", ""))
        if status not in _VALID_STATUSES:
            raise ValueError(f"unsupported standard status: {status!r}")
        if status == "planned" and row.get("applicability_signed_off") is not True:
            raise ValueError(
                f"VAL-30/E3: public 'planned' standard {std_id!r} requires "
                "applicability_signed_off=True"
            )
        if status in _PROMOTED_STATUSES:
            ev_sha = cast(str | None, row.get("evidence_sha256"))
            ev_url = cast(str | None, row.get("public_ci_run_url"))
            if not (ev_sha or ev_url):
                raise ValueError(f"R41: standard {std_id!r} with status {status!r} lacks evidence")
            if std_id in FRAMEWORK_STANDARD_IDS:
                mapping_sha = str(row.get("practice_mapping_sha256") or "")
                if _HEX64_RE.fullmatch(mapping_sha) is None:
                    raise ValueError(
                        f"VAL-30/E2: framework standard {std_id!r} requires 64-hex "
                        "practice_mapping_sha256 before claiming promoted status"
                    )
                if (
                    std_id == "openssf-best-practices"
                    and str(row.get("achieved_badge_level", "")).strip().lower()
                    not in OPENSSF_BADGE_LEVELS
                ):
                    raise ValueError(
                        "VAL-30/E2: openssf-best-practices requires achieved_badge_level "
                        "in {'passing', 'silver', 'gold'}"
                    )
            if ev_sha:
                checker_rows = tuple(
                    str(r) for r in cast(list[object], row.get("checker_rows", []))
                )
                art_paths = tuple(
                    str(a["path"])
                    for a in cast(list[dict[str, str]], row.get("evidence_artifacts", []))
                )
                sig = (checker_rows, art_paths)
                prev = seen_evidence.get(ev_sha)
                if prev is not None and (not art_paths or prev == sig):
                    raise ValueError(
                        f"VAL-30/E1: omnibus evidence_sha256 reused on {std_id!r} without "
                        "distinct per-standard checker_rows/evidence_artifacts"
                    )
                seen_evidence[ev_sha] = sig
        title = str(row.get("title", ""))
        if any(
            m.group(1) not in _NON_ITEM_PREFIXES for m in _INTERNAL_ID_RE.finditer(title)
        ) or _VENDOR_LEAK_RE.search(title):
            raise ValueError(f"VAL-30: forbidden public token in standard title: {title!r}")


def _format_evidence_cell(row: dict[str, object]) -> str:
    """Format per-standard Checker r8 row IDs plus specific artefact/tool-report digests (E1)."""
    checker_rows = [str(r) for r in cast(list[object], row.get("checker_rows", []))]
    artifacts = cast(list[dict[str, str]], row.get("evidence_artifacts", []))
    status = str(row.get("status", ""))
    std_id = str(row.get("standard_id", ""))

    if artifacts:
        if len(artifacts) == 1:
            art_desc = f"`{artifacts[0]['path']}` (`sha256:{artifacts[0]['sha256']}`)"
        else:
            parts = ", ".join(f"`{a['path']}` (`sha256:{a['sha256'][:16]}…`)" for a in artifacts)
            art_desc = f"{parts}; set `sha256:{row['evidence_sha256']}`"
        prefix = f"rows `{', '.join(checker_rows)}` — " if checker_rows else ""
        cell = f"{prefix}{art_desc}"
    elif row.get("public_ci_run_url"):
        cell = str(row["public_ci_run_url"])
    elif row.get("evidence_sha256"):
        cell = f"`sha256:{row['evidence_sha256']}`"
    elif checker_rows and status == "aligned":
        suffix = " (practice mapping pending)" if std_id in FRAMEWORK_STANDARD_IDS else " (partial)"
        return f"rows `{', '.join(checker_rows)}`{suffix}"
    else:
        return "—"

    mapping_sha = cast(str | None, row.get("practice_mapping_sha256"))
    if mapping_sha:
        badge = cast(str | None, row.get("achieved_badge_level"))
        badge_note = f", badge `{badge}`" if badge else ""
        cell += f"; mapping `sha256:{mapping_sha[:16]}…`{badge_note}"
    return cell


def _extract_reuse_spdx_summary(reuse_toml_text: str) -> tuple[str, ...]:
    """Return sorted unique SPDX identifiers declared in ``REUSE.toml``."""
    return tuple(sorted(set(_REUSE_SPDX_RE.findall(reuse_toml_text))))


def build_inhouse_ai_statement(
    standards: Sequence[dict[str, object]],
    *,
    plural: bool = False,
    production_k2_release_attested: bool = False,
) -> str:
    """Build the R36 strict in-house development statement with evidence-gated control claims."""
    subject = "These repositories are" if plural else "This repository is"
    core = (
        f"{subject} developed using the owner's in-house agentic engineering system "
        "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS under the owner's full "
        "accountability."
    )
    verified_ids = {
        str(row["standard_id"])
        for row in standards
        if str(row.get("status", "")) in _PROMOTED_STATUSES
        and bool(row.get("evidence_sha256") or row.get("public_ci_run_url"))
    }
    controls: list[str] = []
    if verified_ids & _GATE_IDS:
        controls.append("deterministic static analysis and verification gates")
    if verified_ids & _REUSE_IDS:
        controls.append("REUSE 3.3 provenance headers")
    if production_k2_release_attested and (verified_ids & _ATTESTATION_IDS):
        controls.append("cryptographically signed release attestations")
    if not controls:
        return core
    joined = ", ".join(controls[:-1]) + f" and {controls[-1]}" if len(controls) > 1 else controls[0]
    return f"{core} Verified engineering controls include {joined}."


def _resolve_decision_date(
    digest: str,
    *,
    coord_root: Path | None,
    sealed_decision_dates: Mapping[str, str] | None,
) -> str:
    """Resolve the sealed ``YYYY-MM-DD`` decision date for ``digest`` (never hand-typed)."""
    dates = (
        dict(sealed_decision_dates)
        if sealed_decision_dates is not None
        else (sealed_owner_decision_dates(coord_root) if coord_root is not None else {})
    )
    date_str = dates.get(digest)
    if not date_str:
        raise ValueError(f"R2: sealed decision date missing for Decision record: sha256:{digest}")
    return date_str


def _format_licensing_lines(
    profile: dict[str, object],
    *,
    coord_root: Path | None,
    sealed_decision_digests: AbstractSet[str] | None,
    sealed_decision_dates: Mapping[str, str] | None,
) -> tuple[str, list[str]]:
    """Return ``(summary_licence, licensing_section_lines)`` obeying RIGOR R2 public citation."""
    licence = str(profile.get("licence", BASELINE_LICENCE))
    decision_ref = cast(str | None, profile.get("hybrid_owner_decision_ref"))
    effective_digests: AbstractSet[str] | None = sealed_decision_digests
    if effective_digests is None and sealed_decision_dates is not None:
        effective_digests = frozenset(sealed_decision_dates.keys())
    validate_pack_licence(
        licence,
        hybrid_owner_decision_ref=decision_ref,
        coord_root=coord_root,
        sealed_decision_digests=effective_digests,
    )
    if licence == BASELINE_LICENCE and decision_ref is None:
        return BASELINE_LICENCE, [BASELINE_LICENCE_STATEMENT]
    match = DECISION_RECORD_RE.fullmatch(str(decision_ref).strip())
    digest = match.group(1) if match is not None else ""
    decision_date = _resolve_decision_date(
        digest,
        coord_root=coord_root,
        sealed_decision_dates=sealed_decision_dates,
    )
    citation_line = (
        f"{licence}, by decision of the rights holder ({decision_date}). "
        f"Decision record: sha256:{digest}"
    )
    return citation_line, [citation_line, HYBRID_RESERVATION_SENTENCE]


def generate_compliance_md(
    profile: dict[str, object],
    *,
    coord_root: Path | None = None,
    sealed_decision_digests: AbstractSet[str] | None = None,
    sealed_decision_dates: Mapping[str, str] | None = None,
    reuse_toml_text: str | None = None,
    existing_text: str | None = None,
    internal_preview: bool = False,
) -> str:
    """Generate deterministic ``COMPLIANCE.md`` bound to ``EffectiveProfileLock``."""
    repo_name = str(profile["repository"])
    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    if not internal_preview:
        enforce_publication_gate(profile)

    _summary_lic, lic_lines = _format_licensing_lines(
        profile,
        coord_root=coord_root,
        sealed_decision_digests=sealed_decision_digests,
        sealed_decision_dates=sealed_decision_dates,
    )

    deployable = bool(profile.get("deployable_and_sellable", False))
    r21_determination = cast(str | None, profile.get("regulatory_determination_text"))
    r21_digest = cast(str | None, profile.get("regulatory_determination_sha256"))
    if not deployable:
        reg_status = "not yet applicable"
    elif r21_determination and r21_digest and len(r21_digest) == 64:
        r21_date = _resolve_decision_date(
            r21_digest,
            coord_root=coord_root,
            sealed_decision_dates=sealed_decision_dates,
        )
        reg_status = (
            f"{r21_determination}, by decision of the rights holder ({r21_date}). "
            f"Decision record: sha256:{r21_digest}"
        )
    else:
        reg_status = "pending determination"

    lock_sha = compute_effective_profile_lock(profile)
    replaced_marker = existing_text is not None and PENDING_REGENERATION_MARKER in existing_text

    lines = [
        _format_lock_comment(lock_sha),
    ]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    lines.extend(
        [
            f"# Compliance — {repo_name}",
            "",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
        ]
    )
    if replaced_marker:
        lines.append("- **Regeneration Note:** Replaced pending-regeneration hand-written marker.")
    lines.extend(
        [
            "",
            "## Applicable Standards",
            "",
            "| Standard | Edition / Version | Status | Evidence |",
            "|---|---|---|---|",
        ]
    )
    for row in sorted(standards, key=lambda r: str(r["standard_id"])):
        edition = str(row.get("edition_or_version", "current"))
        ev = _format_evidence_cell(row)
        lines.append(
            f"| `{row['standard_id']}` ({row['title']}) | `{edition}` | `{row['status']}` | {ev} |"
        )

    lines.extend(["", "## Licensing", "", *lic_lines])
    if reuse_toml_text:
        spdx_ids = _extract_reuse_spdx_summary(reuse_toml_text)
        if spdx_ids:
            lines.append(f"- **Per-Path REUSE SPDX Licences:** {', '.join(spdx_ids)}")

    ai_statement = build_inhouse_ai_statement(
        standards,
        plural=False,
        production_k2_release_attested=bool(profile.get("production_k2_release_attested", False)),
    )
    lines.extend(
        [
            "",
            "## Security, Data and Export Controls",
            "",
            f"- **Security Disclosure:** `{profile.get('security_contact', 'SECURITY.md')}`",
            f"- **Data Categories:** `{profile.get('data_classification', 'no personal data')}`",
            f"- **Export Control:** `{profile.get('export_control', 'not yet applicable')}`",
            "",
            "## Regulatory Applicability (EU CRA / EU PLD 2024/2853)",
            "",
            f"- **Product-Law Status (`deployable_and_sellable={str(deployable).lower()}`):** "
            f"{reg_status}",
            "",
            "## Artificial Intelligence Development Statement",
            "",
            ai_statement,
            "",
        ]
    )
    return "\n".join(lines)


def generate_practices_md(
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> str:
    """Generate deterministic ``PRACTICES.md`` mapped to OpenSSF Best Practices and NIST SSDF."""
    if not internal_preview:
        enforce_publication_gate(profile)
    repo_name = str(profile["repository"])
    lock_sha = compute_effective_profile_lock(profile)
    lines = [_format_lock_comment(lock_sha)]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    lines.extend(
        [
            f"# Engineering Practices — {repo_name}",
            "",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
            "",
            "## OpenSSF Best Practices and NIST SP 800-218 (SSDF v1.1) Mapping",
            "",
            "| Practice | OpenSSF Best Practices | NIST SSDF v1.1 |",
            "|---|---|---|",
            "| Deterministic static analysis and strict typing "
            "| `static_analysis` | `PW.7`, `PW.8` |",
            "| Unit and branch coverage gates | `test`, `test_continuous_integration` | `PW.8` |",
            "| Pinned read-only CI workflows | `build_repeatable` | `PO.3`, `PS.1` |",
            "| REUSE 3.3 per-file licensing and SBOM export "
            "| `license_location` | `PS.3`, `RV.1` |",
            "| Independent cross-seat review and signed receipts "
            "| `change_control` | `PW.7`, `PS.2` |",
            "",
        ]
    )
    return "\n".join(lines)


def _find_comment_markers(text: str, key: str) -> list[re.Match[str]]:
    return list(re.finditer(rf"<!--\s*{re.escape(key)}\s*-->", text))


def _extract_badge_lines(block_text: str) -> list[str]:
    """Extract existing badge lines in order so rendering never deletes any badge."""
    preserved: list[str] = []
    for line in block_text.splitlines():
        stripped = line.strip()
        if stripped and _BADGE_LINE_RE.search(stripped) and stripped not in preserved:
            preserved.append(stripped)
    return preserved


def render_readme_standards_section(
    readme_text: str,
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> str:
    """Render ``<!-- standards:start -->...<!-- standards:end -->`` obeying Checker r8 P10."""
    if not internal_preview:
        enforce_publication_gate(profile)
    l0_hits = _find_comment_markers(readme_text, "logo-block:start")
    l1_hits = _find_comment_markers(readme_text, "logo-block:end")
    if len(l0_hits) != 1 or len(l1_hits) != 1 or l0_hits[0].end() > l1_hits[0].start():
        raise ValueError(
            "OD-1/R35/P10: README.md must contain one "
            "<!-- logo-block:start -->...<!-- logo-block:end --> pair"
        )
    l0, l1 = l0_hits[0], l1_hits[0]
    tail = readme_text[l1.end() :].lstrip("\n\r\t ")
    first_tdm = _TDM_HEADING_RE.match(tail)
    if first_tdm is None:
        raise ValueError(
            "OD-1/R35/P10: TDM and scraping reservation heading must follow <!-- logo-block:end -->"
        )
    level = len(first_tdm.group(1))
    if re.search(rf"^#{{1,{level}}}\s", tail[first_tdm.end() :], re.MULTILINE):
        raise ValueError(
            "OD-1/R35/P10: TDM and scraping reservation must be the last README section"
        )

    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    lock_sha = compute_effective_profile_lock(profile)

    s0_hits = _find_comment_markers(readme_text, "standards:start")
    s1_hits = _find_comment_markers(readme_text, "standards:end")
    preserved_badges: list[str] = []

    if s0_hits or s1_hits:
        if (
            len(s0_hits) != 1
            or len(s1_hits) != 1
            or not (s0_hits[0].end() <= s1_hits[0].start() < s1_hits[0].end() <= l0.start())
            or readme_text[s1_hits[0].end() : l0.start()].strip()
        ):
            raise ValueError(
                "OD-1/R35/P10: malformed <!-- standards:start -->...<!-- standards:end --> pair"
            )
        s0, s1 = s0_hits[0], s1_hits[0]
        preserved_badges = _extract_badge_lines(readme_text[s0.end() : s1.start()])
        prefix = readme_text[: s0.start()]
        suffix = readme_text[s1.end() :]
    else:
        if re.search(r"^## Standards\b", readme_text[: l0.start()], re.MULTILINE):
            raise ValueError(
                "OD-1/R35/P10: existing ## Standards lacks "
                "<!-- standards:start -->...<!-- standards:end --> markers"
            )
        prefix = readme_text[: l0.start()].rstrip() + "\n\n"
        suffix = "\n\n" + readme_text[l0.start() :]

    block_lines = [
        STANDARDS_START_MARKER,
        "## Standards",
        "",
        _format_lock_comment(lock_sha),
    ]
    if internal_preview:
        block_lines.append(INTERNAL_PREVIEW_MARKER)
    block_lines.append("")
    if preserved_badges:
        block_lines.extend(preserved_badges)
        block_lines.append("")
    block_lines.extend(
        [
            "Conformance and engineering practices are tracked in [COMPLIANCE.md](COMPLIANCE.md) "
            "and [PRACTICES.md](PRACTICES.md).",
            "",
        ]
    )
    for row in sorted(standards, key=lambda r: str(r["standard_id"])):
        edition = str(row.get("edition_or_version", "current"))
        block_lines.append(f"- `{row['standard_id']}` (`{edition}`) — `{row['status']}`")
    block_lines.append(STANDARDS_END_MARKER)
    return prefix + "\n".join(block_lines) + suffix


def generate_public_agents_md(
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> str:
    """Generate clean public ``AGENTS.md`` (R31) with zero internal paths or vendor names."""
    repo_name = str(profile["repository"])
    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    if not internal_preview:
        enforce_publication_gate(profile)
    lock_sha = compute_effective_profile_lock(profile)
    ai_statement = build_inhouse_ai_statement(
        standards,
        plural=False,
        production_k2_release_attested=bool(profile.get("production_k2_release_attested", False)),
    )
    lines = [_format_lock_comment(lock_sha)]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    lines.extend(
        [
            f"# Public Agent Engineering Guide — {repo_name}",
            "",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
            "",
            "## Verification Gates",
            "",
            "1. Run static linting, strict typing and unit tests with 100% branch coverage.",
            "2. Run REUSE 3.3 licensing checks and repository preflight checks before landing.",
            "3. Never edit generated compliance files by hand; regenerate from the profile lock.",
            "",
            "## Development Accountability",
            "",
            ai_statement,
            "",
        ]
    )
    return "\n".join(lines)


def generate_conformance_attestation(
    profile: dict[str, object],
    *,
    signer: PackSigner,
    generated_at_utc: str,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Generate a schema-valid in-toto Statement v1 + DSSE conformance attestation."""
    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    if not internal_preview:
        enforce_publication_gate(profile)
    lock_sha = compute_effective_profile_lock(profile)
    predicate: dict[str, object] = {
        "schema_version": "conformance_predicate.v1",
        "repository": str(profile["repository"]).lower(),
        "release_version": str(profile.get("release_version", "0.1.0")),
        "effective_profile_lock_sha256": lock_sha,
        "generated_at_utc": generated_at_utc,
        "standards": [
            {
                "standard_id": str(r["standard_id"]),
                "title": str(r["title"]),
                "status": str(r["status"]),
                "evidence_sha256": r.get("evidence_sha256"),
                "public_ci_run_url": r.get("public_ci_run_url"),
                "target_stage": r.get("target_stage"),
            }
            for r in sorted(standards, key=lambda item: str(item["standard_id"]))
        ],
    }
    errors = validate_instance("conformance_predicate.v1", predicate)
    if errors:
        raise ValueError("; ".join(errors))

    statement: dict[str, object] = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": str(profile["repository"]),
                "digest": {"sha256": lock_sha},
            }
        ],
        "predicateType": "https://anulum.li/attestations/uwg.conformance.v1",
        "predicate": predicate,
    }
    payload_bytes = canonicalise_jcs(statement).encode("utf-8")
    payload_digest = hashlib.sha256(payload_bytes).hexdigest()
    sig_hex = signer.sign_pack_payload_digest(payload_digest)
    envelope: dict[str, object] = {
        "payloadType": DSSE_PAYLOAD_TYPE_IN_TOTO,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": signer.key_id,
                "algorithm": ED25519_ALGORITHM,
                "sig": base64.b64encode(bytes.fromhex(sig_hex)).decode("ascii"),
                "payload_sha256": payload_digest,
            }
        ],
    }
    if internal_preview:
        envelope["internal_preview"] = True
    return envelope


def generate_discoverability_metadata(
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Generate deterministic repository topics, keywords and schema.org JSON-LD (R37)."""
    if not internal_preview:
        enforce_publication_gate(profile)
    repo_name = str(profile["repository"])
    raw_topics = cast(list[str], profile.get("topics", []))
    topics = sorted({t.strip().lower() for t in raw_topics if t.strip()})
    licence = str(profile.get("licence", BASELINE_LICENCE))
    return {
        "repository": repo_name,
        "internal_preview": internal_preview,
        "publishable": not internal_preview,
        "topics": topics,
        "json_ld": {
            "@context": "https://schema.org",
            "@type": "SoftwareSourceCode",
            "name": repo_name,
            "license": licence,
            "keywords": topics,
            "codeRepository": str(profile.get("repository_url", "")),
        },
    }


def generate_ecosystem_profile_aggregate(
    profiles: Sequence[dict[str, object]],
    *,
    coord_root: Path | None = None,
    sealed_decision_dates: Mapping[str, str] | None = None,
    provenance_root_label: str | None = None,
    provenance_root_sha256: str | None = None,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Build the ecosystem followed-practices aggregate obeying E1–E3 and D09 r4 (R45)."""
    if not internal_preview and not profiles:
        raise PublicationGateError(("profiles list must not be empty for public aggregate",))
    status_counts: dict[str, int] = {s: 0 for s in sorted(_VALID_STATUSES)}
    rows: list[dict[str, object]] = []
    all_standards: list[dict[str, object]] = []
    all_attested = bool(profiles)
    per_repo_sections: list[str] = []
    distinct_evidence_digests: set[str] = set()

    for prof in sorted(profiles, key=lambda p: str(p["repository"])):
        standards = cast(list[dict[str, object]], prof["standards"])
        _validate_standards_rows(standards)
        if not internal_preview:
            enforce_publication_gate(prof)
        all_standards.extend(standards)
        all_attested = all_attested and bool(prof.get("production_k2_release_attested", False))
        summary_lic, _lic_lines = _format_licensing_lines(
            prof,
            coord_root=coord_root,
            sealed_decision_digests=None,
            sealed_decision_dates=sealed_decision_dates,
        )
        lock_sha = compute_effective_profile_lock(prof)
        repo_counts: dict[str, int] = {s: 0 for s in sorted(_VALID_STATUSES)}
        for st in standards:
            s_val = str(st["status"])
            status_counts[s_val] += 1
            repo_counts[s_val] += 1
            ev_sha = cast(str | None, st.get("evidence_sha256"))
            if ev_sha:
                distinct_evidence_digests.add(ev_sha)
        pending_count = int(cast(int, prof.get("pending_signoff_count", 0)))
        rows.append(
            {
                "repository": str(prof["repository"]),
                "licence": summary_lic,
                "scope_domains": list(cast(list[str], prof.get("scope_domains", ["general"]))),
                "effective_profile_lock_sha256": lock_sha,
                "standard_count": len(standards),
                "conformance_tested_count": repo_counts["conformance-tested"],
                "implements_count": repo_counts["implements"],
                "aligned_count": repo_counts["aligned"],
                "planned_count": repo_counts["planned"],
                "pending_signoff_count": pending_count,
                "verified_count": sum(
                    1 for st in standards if str(st["status"]) in _PROMOTED_STATUSES
                ),
            }
        )
        domains_csv = ", ".join(cast(list[str], prof.get("scope_domains", ["general"])))
        sec_lines = [
            f"### `{prof['repository']}`",
            "",
            f"- **Licence:** {summary_lic}",
            f"- **Scope Domains:** `{domains_csv}`",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
            f"- **Default-Catalogue Rows Pending Group Sign-Off (Omitted):** `{pending_count}`",
            "",
            "| Standard | Title | Edition / Version | Status | Evidence |",
            "|---|---|---|---|---|",
        ]
        for st in sorted(standards, key=lambda item: str(item["standard_id"])):
            edition = str(st.get("edition_or_version", "current"))
            ev = _format_evidence_cell(st)
            sec_lines.append(
                f"| `{st['standard_id']}` | {st['title']} | `{edition}` | `{st['status']}` | {ev} |"
            )
        sec_lines.append("")
        per_repo_sections.append("\n".join(sec_lines))

    md_lines: list[str] = []
    if internal_preview:
        md_lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    md_lines.extend(
        [
            "# Ecosystem Standards & Practices Aggregate",
            "",
            f"- **Repositories Covered:** `{len(rows)}`",
            f"- **Status Distribution:** `{json.dumps(status_counts, sort_keys=True)}`",
            f"- **Distinct Per-Standard Evidence Digests:** `{len(distinct_evidence_digests)}`",
        ]
    )
    if provenance_root_sha256:
        root_lbl = provenance_root_label or "Checker r8b TSV"
        md_lines.append(f"- **Provenance Root ({root_lbl}):** `sha256:{provenance_root_sha256}`")
    md_lines.extend(
        [
            "",
            "## Applicability and EffectiveProfileLock Methodology",
            "",
            "1. **Per-Standard Evidence (E1):** Every `conformance-tested` or `implements` claim "
            "cites the exact Checker r8 row identifier(s) that passed (`y`) together with the "
            "SHA-256 digest of the specific committed artefact, CI workflow, or conformance tool "
            "report. Any sealed Checker TSV digest is recorded solely as the provenance root "
            "above, never substituted as per-standard evidence.",
            "2. **Practice Frameworks & Badge Programmes (E2):** Multi-practice frameworks "
            "(`nist-ssdf-sp-800-218`, `openssf-best-practices`, `owasp-asvs-masvs-agentic`, "
            "`iso-29110-9001-33001`) report `aligned` unless backed by a sealed "
            "practice-by-practice mapping record and (for OpenSSF Best Practices) an achieved "
            "badge level (`passing`, `silver`, or `gold`).",
            "3. **Group-Signed-Off Applicability Only (E3):** Public profiles show `planned` "
            "standards strictly where the owning group has signed off applicability in the "
            "repository registry. Default-catalogue standards whose group applicability sign-off "
            "is still pending are omitted from public claims and counted separately as pending "
            "group sign-off.",
            "4. **Binding:** Each repository's active standards set and per-standard evidence "
            "digests are bound deterministically to an RFC 8785 JCS SHA-256 "
            "`EffectiveProfileLock`.",
            "",
            "## Repository Summary",
            "",
            "| Repository | Licence | Active | `conformance-tested` | `implements` | `aligned` "
            "| Pending Sign-Off (Omitted) | `EffectiveProfileLock` |",
            "|---|---|---:|---:|---:|---:|---:|---|",
        ]
    )
    for r in rows:
        md_lines.append(
            f"| `{r['repository']}` | {r['licence']} | {r['standard_count']} | "
            f"{r['conformance_tested_count']} | {r['implements_count']} | "
            f"{r['aligned_count']} | {r['pending_signoff_count']} | "
            f"`sha256:{str(r['effective_profile_lock_sha256'])[:16]}...` |"
        )
    md_lines.extend(["", "## Per-Repository Active Standards", ""])
    md_lines.extend(per_repo_sections)
    md_lines.extend(
        [
            "## Development Statement",
            "",
            build_inhouse_ai_statement(
                all_standards,
                plural=True,
                production_k2_release_attested=all_attested,
            ),
            "",
        ]
    )
    return {
        "internal_preview": internal_preview,
        "publishable": not internal_preview,
        "repositories": rows,
        "status_counts": status_counts,
        "distinct_evidence_digest_count": len(distinct_evidence_digests),
        "provenance_root_sha256": provenance_root_sha256,
        "markdown": "\n".join(md_lines),
    }

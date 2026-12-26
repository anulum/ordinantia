# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — Fail-closed publication completeness gate
"""Refuse public practice emission for any incomplete repository; keep previews internal."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

APPROVED_DEVELOPMENT_STATEMENT: Final[str] = (
    "These repositories are developed with ANULUM's in-house agentic system, "
    "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, under the accountability "
    "of the rights holder, Miroslav Šotek (ANULUM). Verified engineering controls include "
    "deterministic static analysis and verification gates and REUSE 3.3 provenance headers."
)
APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT: Final[str] = (
    "This repository is developed with ANULUM's in-house agentic system, "
    "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, under the accountability "
    "of the rights holder, Miroslav Šotek (ANULUM). Verified engineering controls include "
    "deterministic static analysis and verification gates and REUSE 3.3 provenance headers."
)
INTERNAL_PREVIEW_MARKER: Final[str] = "<!-- uwg-internal-preview: do-not-publish -->"
INTERNAL_PREVIEW_NOTICE: Final[str] = (
    "> **INTERNAL PREVIEW (DO NOT PUBLISH):** Repository practice adoption is incomplete; "
    "public emission is blocked by the publication completeness gate."
)

PRACTICE_ROWS: Final = frozenset(
    f"{group}{number:02d}"
    for group, last in (("F", 38), ("P", 14), ("C", 50), ("R", 25), ("T", 7))
    for number in range(1, last + 1)
    if (group, number) != ("F", 33)
)
_PROMOTED_STATUSES: Final[frozenset[str]] = frozenset(
    {"certified", "conformance-tested", "implements"}
)
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")


class PublicationGateError(ValueError):
    """Raised when a public-surface generator refuses an incomplete repository profile."""

    def __init__(self, reasons: tuple[str, ...]) -> None:
        self.reasons: Final[tuple[str, ...]] = reasons
        detail = "; ".join(reasons)
        super().__init__(f"publication completeness gate refused incomplete repository: {detail}")


def _artifact_paths(artifacts: object) -> frozenset[str]:
    if not isinstance(artifacts, list):
        raise ValueError("E1 requires a list of evidence artifacts")
    paths = set()
    for item in artifacts:
        if not isinstance(item, Mapping):
            raise ValueError("E1 requires a mapping for each artifact")
        path = item.get("path")
        digest = item.get("sha256")
        if not isinstance(path, str) or not path.strip() or path in paths:
            raise ValueError("E1 requires distinct nonempty artifact paths")
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            raise ValueError("E1 requires an artifact SHA-256")
        paths.add(path)
    return frozenset(paths)


class EvidenceIndex:
    """Track every promoted evidence signature across one complete profile."""

    def __init__(self, statuses: object = None) -> None:
        self._statuses = statuses
        self._seen: dict[str, set[tuple[frozenset[str], frozenset[str]]]] = {}

    def _practices(self, refs: object) -> frozenset[str]:
        if not isinstance(refs, list):
            raise ValueError("E1 requires a list of checker rows")
        accepted = set()
        for ref in refs:
            if not isinstance(ref, str) or ref not in PRACTICE_ROWS or ref in accepted:
                raise ValueError("E1 requires distinct, ratified checker rows")
            if (
                isinstance(self._statuses, Mapping)
                and str(self._statuses.get(ref)).strip().lower() != "y"
            ):
                raise ValueError(f"E1 cited practice {ref} has no passing result")
            accepted.add(ref)
        return frozenset(accepted)

    def add(self, row: Mapping[str, object]) -> None:
        """Reject unsupported claims and reused digests without distinct evidence."""
        refs = self._practices(row.get("checker_rows", []))
        paths = _artifact_paths(row.get("evidence_artifacts", []))
        digest = row.get("evidence_sha256")
        url = row.get("public_ci_run_url")
        if digest is None and isinstance(url, str) and url.strip():
            return
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            raise ValueError("R41/E1 requires a SHA-256 digest or public CI run")
        uses = self._seen.setdefault(digest, set())
        if uses and (
            not paths or any(not previous for _, previous in uses) or (refs, paths) in uses
        ):
            raise ValueError(
                "VAL-30/E1: omnibus evidence_sha256 without distinct per-standard evidence"
            )
        uses.add((refs, paths))


def _standard_reasons(standards: list[object], statuses: object) -> list[str]:
    reasons: list[str] = []
    index = EvidenceIndex(statuses)
    for idx, row in enumerate(standards):
        if not isinstance(row, Mapping):
            reasons.append(f"standards[{idx}] must be a mapping")
            continue
        std_id = str(row.get("standard_id", ""))
        status = str(row.get("status", ""))
        if status == "planned":
            reasons.append(f"standard {std_id!r} has status 'planned'")
        elif status == "aligned":
            reasons.append(
                f"standard {std_id!r} is only 'aligned' "
                "(partial or unmapped; full implementation required)"
            )
        elif status not in _PROMOTED_STATUSES:
            reasons.append(f"standard {std_id!r} has incomplete status {status!r}")
        else:
            try:
                index.add(row)
            except ValueError as error:
                reasons.append(f"standard {std_id!r} {error}")
    return reasons


def profile_flag_issues(profile: Mapping[str, object]) -> list[str]:
    """Require literal booleans for supplied release, visibility and regulatory flags."""
    return [
        f"{key} must be a boolean"
        for key in ("production_k2_release_attested", "is_public", "deployable_and_sellable")
        if key in profile and type(profile[key]) is not bool
    ]


def _public_issues(profile: Mapping[str, object]) -> list[str]:
    issues = profile_flag_issues(profile)
    if (
        profile.get("is_public") is False
        or str(profile.get("access", "public")).strip().lower() != "public"
    ):
        issues.append("non-public repository profile")
    return issues


def _check_practice_rows(
    raw_rows: object, profile: Mapping[str, object], reasons: list[str]
) -> None:
    if not isinstance(raw_rows, Mapping) or not raw_rows:
        reasons.append("missing or empty checker_row_statuses (ratified practice rows required)")
    else:
        missing = PRACTICE_ROWS.difference(raw_rows)
        if missing:
            reasons.append("missing practice rows: " + ", ".join(sorted(missing)))
        if not PRACTICE_ROWS.issuperset(raw_rows):
            reasons.append("unknown practice rows in checker_row_statuses")
        has_na = False
        for row_id in sorted(PRACTICE_ROWS.intersection(raw_rows)):
            raw_status = raw_rows[row_id]
            cell = str(raw_status).strip().lower()
            if cell == "n/a":
                has_na = True
            elif cell != "y":
                reasons.append(f"practice row {row_id!r} is not complete ({raw_status!r})")
        if has_na and profile.get("na_applicability_signed_off") is not True:
            reasons.append(
                "n/a practice rows require explicit group applicability sign-off "
                "(na_applicability_signed_off must be true)"
            )


def check_publication_completeness(profile: Mapping[str, object]) -> tuple[str, ...]:
    """Return refusal reasons preventing public emission; empty tuple means complete."""
    reasons = _public_issues(profile)

    raw_rows = profile.get("checker_row_statuses")
    _check_practice_rows(raw_rows, profile, reasons)

    raw_pending = profile.get("pending_signoff_count")
    if (
        isinstance(raw_pending, bool)
        or not isinstance(raw_pending, int)
        or raw_pending != 0
        or bool(profile.get("pending_applicability_signoff"))
    ):
        reasons.append("pending_signoff_count must be present and 0 before public emission")

    if profile.get("owner_cells_settled") is not True or bool(profile.get("unsettled_owner_cells")):
        reasons.append("unsettled owner-only cells remain (owner_cells_settled must be true)")

    if profile.get("deployable_and_sellable") is True:
        reg_text = str(profile.get("regulatory_determination_text") or "").strip()
        reg_sha = str(profile.get("regulatory_determination_sha256") or "")
        if not reg_text or _HEX64_RE.fullmatch(reg_sha) is None:
            reasons.append(
                "deployable_and_sellable repository has pending regulatory determination "
                "(owner-only cell unsettled)"
            )

    if bool(profile.get("blocking_findings")) or bool(profile.get("triage_items")):
        reasons.append("scanner blocking_findings or triage_items remain unresolved")

    raw_standards = profile.get("standards")
    if not isinstance(raw_standards, list) or not raw_standards:
        reasons.append("standards list must not be empty")
    else:
        reasons.extend(_standard_reasons(raw_standards, raw_rows))

    return tuple(reasons)


def enforce_publication_gate(profile: Mapping[str, object]) -> None:
    """Fail closed with ``PublicationGateError`` if ``profile`` is not ready to publish."""
    reasons = check_publication_completeness(profile)
    if reasons:
        raise PublicationGateError(reasons)

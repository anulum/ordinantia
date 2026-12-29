# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline UWG v0.4 validator (VAL-01..VAL-33) and CPM-Submodular-WSJF engine
"""Enforce all 33 blocking UWG v0.4 validation rules offline and explain CPM-Submodular-WSJF."""

from __future__ import annotations

import math
import re
from collections import UserList, deque
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from graphlib import CycleError, TopologicalSorter
from typing import Final, cast

from ordinantia.condition_dsl import ConditionExpression, require_json_scalar
from ordinantia.history import HistoryPin, history_available, valid_oid
from ordinantia.jcs import jcs_sha256
from ordinantia.journal import check_envelope
from ordinantia.obligations import _TOKEN, follow_up
from ordinantia.registries import (
    RegistrySource,
    load_classes,
    load_namespaces,
    load_owners,
    load_repositories,
    validate_namespace_hook_safety,
)
from ordinantia.schema_validation import WorkItemSchema

_REF_RE = re.compile(r"^(item|repo|commit|seat|transcript|record|artifact):[^\s]+$")
_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$")
_INTERNAL_ID_RE = re.compile(r"\b([A-Z]{2,8})-[1-9][0-9]*\b(?!\.)")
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
        "BCP",
    }
)


def _has_internal_work_item_id(text: str) -> bool:
    """Return True iff ``text`` contains an internal ``<NS>-<N>`` work-item identifier."""
    return any(m.group(1) not in _NON_ITEM_PREFIXES for m in _INTERNAL_ID_RE.finditer(text))


_SECRET_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN\s+PRIVATE\s+KEY)"
)
_PII_RE = re.compile(
    r"(?:\b\d{3}-\d{2}-\d{4}\b|\bpatient_id\b|\bbiometric_raw\b|\bhealth_diagnosis\b|\beeg_raw_sample\b)",
    re.IGNORECASE,
)
_FORBIDDEN_VOCAB: Final[tuple[str, ...]] = (
    "synergy",
    "delve",
    "tapestry",
    "game-changer",
    "revolutionary",
)
_VENDOR_LEAK_RE = re.compile(
    r"\b(?:anthropic|openai|google|claude-opus|claude-sonnet|gpt-4|gpt-5|gemini-\d)\b",
    re.IGNORECASE,
)
_LOCK_HEADER_RE = re.compile(
    r"<!--\s*uwg-generated:\s*effective_profile_lock=sha256:([0-9a-f]{64})\s*-->"
)
_AGGREGATE_HEADER_RE = re.compile(
    r"<!--\s*uwg-generated:\s*ecosystem_aggregate=sha256:([0-9a-f]{64})\s*-->"
)
_README_PLANNED_RE = re.compile(
    r"(?:—\s*`planned`|\bstatus:\s*`?planned`?\b|\bplanned\b)",
    re.IGNORECASE,
)
_MD_BADGE_RE = re.compile(r"!\[([^\]]*)\]\(\s*<?([^)\s>]+)")
_THIRD_PARTY_VERIFIER_BADGE_RE = re.compile(
    r"^https?://(?:"
    r"img\.shields\.io/(?:pypi|github|conda|codecov|librariesio|readthedocs|ossf-scorecard|zenodo)/"
    r"|(?:www\.)?bestpractices\.dev/projects/\d+/badge"
    r"|api\.reuse\.software/badge/|api\.(?:securityscorecards|scorecard)\.dev/projects/"
    r"|github\.com/[^/]+/[^/]+/actions/workflows/[^/]+/badge\.svg"
    r"|zenodo\.org/badge/|codecov\.io/"
    r")",
    re.IGNORECASE,
)
_SELF_ASSERTED_CONFORMANCE_RE = re.compile(
    r"\b(?:ISO[- _]*\d*|SOC[- _]*2|GDPR|CRA|PLD|NIST|SSDF|SLSA|FIPS|OSPS)\b"
    r".{0,24}\b(?:compliant|certified|conformant|verified|gold|silver|level[- _]*[1-4])\b",
    re.IGNORECASE,
)
_VALID_EVIDENCE_KINDS: Final[frozenset[str]] = frozenset(
    {"measured_command", "file_line_sha256", "live_service_probe", "advisory_feed"}
)
_SINGLE_USE_ONLY_ACTIONS: Final[frozenset[str]] = frozenset(
    {"site_deploy", "indexnow", "dns_tls_geoip", "account_change", "spending"}
)
_PUBLIC_SURFACES: Final[frozenset[str]] = frozenset(
    {
        "README.md",
        "COMPLIANCE.md",
        "PRACTICES.md",
        "AGENTS.md",
        "CHANGELOG.md",
        "CITATION.cff",
        ".zenodo.json",
        "codemeta.json",
        "docs/llms.txt",
        "release_notes",
        "zenodo_record",
        "github_profile",
        "web_surface",
        "media_surface",
    }
)
_BAND_ORDER: Final[tuple[str, ...]] = ("P0", "P1", "P2", "P3", "P4")
_SEV_COD: Final[dict[str, float]] = {
    "S0": 100.0,
    "S1": 60.0,
    "S2": 30.0,
    "S3": 12.0,
    "S4": 4.0,
}
_SEV_BAND: Final[dict[str, str]] = {"S0": "P0", "S1": "P1", "S2": "P2", "S3": "P3", "S4": "P4"}


@dataclass(frozen=True)
class ValidationFinding:
    """One blocking violation reported by the offline UWG validator."""

    rule: str
    subject: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        """Serialise the finding to a JSON-friendly dictionary."""
        return {"rule": self.rule, "subject": self.subject, "detail": self.detail}


def _parse_utc(value: object) -> datetime | None:
    """Parse a strict calendar-valid RFC 3339 UTC timestamp ending in ``Z``."""
    if not isinstance(value, str) or _UTC_RE.fullmatch(value) is None:
        return None
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None


def _is_valid_transcript_ref(entry: object) -> bool:
    """Return True iff ``entry`` is a typed ``{provider, session_id, model_id}`` ref."""
    if not isinstance(entry, dict):
        return False
    return all(
        isinstance(entry.get(k), str) and len(str(entry.get(k))) >= 2
        for k in ("provider", "session_id", "model_id")
    )


def dependency_graph(items: list[dict[str, object]]) -> dict[str, set[str]]:
    """Map each consumer to unique prerequisites across schema and offline edge forms."""
    graph: dict[str, set[str]] = {}
    for item in items:
        src = str(item.get("id", ""))
        graph.setdefault(src, set())
        for edge in cast(list[dict[str, object]], item.get("edges", [])):
            kind = edge["kind"]
            target = str(edge["target"])
            if kind == "blocks":
                graph.setdefault(target, set()).add(src)
            elif kind not in {"constrains_only", "remediates"}:
                graph[src].add(target)
    return graph


def snapshot_dependencies(items: list[dict[str, object]]) -> dict[str, set[str]]:
    """Include containment and obligation links in addition to declared blocking edges."""
    deps = dependency_graph(items)
    for row in items:
        if row.get("parent") is not None:
            deps.setdefault(str(row["parent"]), set()).add(str(row["id"]))
    for link in follow_up({"items": items}):
        deps[str(link["parent"])].update(str(task) for task in cast(list[str], link["fulfils"]))
    return deps


def _check_val01_acyclic(items: list[dict[str, object]], out: list[ValidationFinding]) -> None:
    """VAL-01: Detect blocking cycles without consuming the Python stack."""
    try:
        TopologicalSorter(dependency_graph(items)).prepare()
    except CycleError as exc:
        out.append(ValidationFinding("VAL-01", min(exc.args[1]), "blocking edge cycle detected"))


def _estimate(item: dict[str, object]) -> float | None:
    """Check both estimates before giving the flat offline field precedence."""
    requirements = item.get("requires", {})
    if not isinstance(requirements, dict):
        raise ValueError("requires must be an object for estimate_hours")
    estimate = None
    for source in (requirements, item):
        if "estimate_hours" not in source:
            continue
        value = require_json_scalar(source["estimate_hours"], "estimate_hours")
        if (type(value) is not int and type(value) is not float) or value < 0.1:
            raise ValueError("estimate_hours must be a number of at least 0.1")
        estimate = float(value)
    return estimate


def _check_val02_ids_refs(
    bundle: dict[str, object],
    items: list[dict[str, object]],
    known_ns: set[str],
    out: list[ValidationFinding],
) -> set[str]:
    """VAL-02: Global ID/alias uniqueness, reference grammar and namespace hook safety."""
    for ns in cast(list[str], bundle.get("candidate_namespaces", [])):
        for err in validate_namespace_hook_safety(ns):
            out.append(ValidationFinding("VAL-02", ns, err))
    seen: set[str] = set()
    for item in items:
        item_id = str(item.get("id", ""))
        if item_id in seen:
            out.append(ValidationFinding("VAL-02", item_id, "duplicate work item ID"))
        seen.add(item_id)
        for alias in cast(list[str], item.get("legacy_ids", [])):
            if alias in seen:
                out.append(ValidationFinding("VAL-02", alias, "duplicate legacy alias"))
            seen.add(alias)
        ns_code = str(item.get("owner_group", ""))
        if known_ns and ns_code not in known_ns:
            out.append(ValidationFinding("VAL-02", item_id, f"unknown namespace {ns_code!r}"))
        for ref in cast(list[str], item.get("references", [])):
            if _REF_RE.fullmatch(ref) is None:
                out.append(ValidationFinding("VAL-02", item_id, f"malformed reference {ref!r}"))
    return seen


def _landing_ok(row: dict[str, object], pin: HistoryPin | None) -> bool:
    tree = row.get("landed_tree")
    if row.get("landed") is not True or not valid_oid(tree) or tree != row.get("approved_tree"):
        return False
    if pin is not None:
        return row.get("measured_commit") == pin.measured and history_available(
            pin, cast(str, tree)
        )
    if "measured_commit" in row or row.get("history_required", False) is not False:
        return False
    stand_in = row.get("stand_in_base_tree")
    return row.get("base_is_ancestor") is True or (
        valid_oid(stand_in) and stand_in == row.get("canonical_base_tree")
    )


def _landings_ok(rows: object, required: dict[str, HistoryPin]) -> bool:
    if not isinstance(rows, list) or not rows:
        return False
    pending = required.copy()
    for row in rows:
        if not isinstance(row, dict):
            return False
        repo = row.get("repository", "")
        if not isinstance(repo, str) or not _landing_ok(row, required.get(repo)):
            return False
        pending.pop(repo, None)
    return not pending


def requires_severity(kind: str) -> bool:
    """Apply VAL-13's severity rule consistently to drafts and work bundles."""
    return kind not in ("container", "review")


def _affirmative(expr: ConditionExpression) -> bool:
    """Require positive evidence for protected facts without changing DSL semantics."""
    protected = any(
        ref.startswith(("record.sealed.", "record.owner-decision."))
        or re.fullmatch(r"review\..+\.verdict", ref)
        for ref in expr.references
    )
    if not protected:
        return True
    if expr.operator == "all":
        return all(_affirmative(child) for child in expr.children)
    if expr.operator != "eq":
        return False
    if expr.reference.startswith("review."):
        return expr.value == "LAND"
    return expr.value is True


def _matches_binding(expr: ConditionExpression, key: str, expected: str) -> bool:
    """Reject alternative branches and conflicting values for a named binding."""
    if expr.operator == "all":
        return all(_matches_binding(child, key, expected) for child in expr.children)
    if expr.reference == key:
        return expr.operator == "eq" and expr.value == expected
    return key not in expr.references


def _matches_scope(expr: ConditionExpression, spec: object) -> bool:
    """Check declared scope consistency without opening a draft-supplied record path."""
    key = "binding.scope_sha256"
    if not isinstance(spec, dict) or "scope_sha256" not in spec:
        return key not in expr.references
    digest = spec["scope_sha256"]
    return (
        isinstance(digest, str)
        and re.fullmatch(r"[a-f0-9]{64}", digest) is not None
        and key in expr.references
        and _matches_binding(expr, key, digest)
    )


def checked_condition(gate: dict[str, object], item_id: str | None) -> ConditionExpression:
    """Check protected facts and, for a closed definition, its item and evidence scope."""
    expr = ConditionExpression.from_dict(gate.get("condition"))
    if item_id is not None:
        if not _matches_binding(expr, "binding.item", item_id):
            raise ValueError("invalid condition item binding")
        if not _matches_scope(expr, gate.get("spec")):
            raise ValueError("invalid condition scope binding")
    if not _affirmative(expr):
        raise ValueError("protected evidence must be affirmative")
    return expr


def _check_conditions(
    gates: object,
    context: object,
    item_id: str,
    done: bool,
    out: list[ValidationFinding],
) -> None:
    """Keep legacy gates without expressions, but never skip an explicit condition."""
    if not isinstance(gates, list):
        out.append(ValidationFinding("VAL-03", item_id, "acceptance must be an array"))
        return
    for gate in gates:
        if not isinstance(gate, dict):
            out.append(ValidationFinding("VAL-03", item_id, "invalid acceptance gate"))
            continue
        if "condition" not in gate and gate.get("kind") != "condition":
            continue
        try:
            expr = checked_condition(gate, item_id if done else None)
            if done and not _gate_passed(expr, context, item_id):
                out.append(ValidationFinding("VAL-03", item_id, "acceptance condition false"))
        except ValueError as exc:
            out.append(ValidationFinding("VAL-03", item_id, f"fail-closed condition: {exc}"))


def _observed_leaf(expr: ConditionExpression, context: dict[str, object]) -> bool | None:
    """Missing evidence is unknown. A supplied null is a known value."""
    cursor: object = context
    for part in expr.reference.split("."):
        if not isinstance(cursor, dict):
            raise ValueError("invalid observation path")
        if part not in cursor:
            return None
        cursor = cursor[part]
    values = cursor if isinstance(cursor, (list, tuple)) else (cursor,)
    for value in values:
        require_json_scalar(value, "condition observation")
    return expr.evaluate(context)


def _observed_truth(expr: ConditionExpression, context: dict[str, object]) -> bool | None:
    """Fold every child before deciding, including operands after a decisive sibling."""
    if expr.operator == "not":
        child = _observed_truth(expr.children[0], context)
        return None if child is None else not child
    if expr.operator in ("all", "any"):
        results = tuple(_observed_truth(child, context) for child in expr.children)
        decisive = expr.operator == "any"
        if decisive in results:
            return decisive
        return None if None in results else not decisive
    return _observed_leaf(expr, context)


def _gate_passed(expr: ConditionExpression, context: object, item_id: str) -> bool:
    """Enforce an explicit task binding independently of the expression result."""
    if not isinstance(context, dict):
        raise ValueError("invalid observation context")
    if "binding.item" in expr.references:
        binding = context.get("binding")
        if not isinstance(binding, dict) or binding.get("item") != item_id:
            raise ValueError("missing or wrong item binding")
    result = _observed_truth(expr, context)
    if result is None:
        raise ValueError("unresolved condition observation")
    return result


def _native_children(items: list[dict[str, object]]) -> dict[str, list[str]]:
    """Index native parent links once, regardless of the order of the rows."""
    children: dict[str, list[str]] = {}
    for row in items:
        parent = row.get("parent")
        if isinstance(parent, str):
            children.setdefault(parent, []).append(str(row.get("id", "")))
    return children


def _history_rows(value: object) -> list[dict[str, object]] | None:
    """Distinguish malformed history from an empty list of records."""
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        return None
    return value


def _receipt_history_valid(value: object, *, execution: bool) -> bool:
    """Validate transcript lists before examining execution or review evidence."""
    rows = _history_rows(value)
    if rows is None or (execution and not rows):
        return False
    for row in rows:
        refs = row.get("transcripts")
        if not isinstance(refs, list) or not refs or not all(map(_is_valid_transcript_ref, refs)):
            return False
        if execution and not row.get("host"):
            return False
    return True


def _item_history(
    item: dict[str, object], field: str, out: list[ValidationFinding]
) -> list[dict[str, object]]:
    """Report malformed actor histories before checking separation and retries."""
    rows = _history_rows(item.get(field, []))
    if rows is None:
        out.append(ValidationFinding("VAL-04", str(item.get("id", "")), f"invalid {field} history"))
        return []
    return rows


def _execution_expiries(
    item_id: str,
    item: dict[str, object],
    segments: list[dict[str, object]],
    out: list[ValidationFinding],
) -> int:
    """Reconcile execution histories once, excluding review and landing leases."""
    count = sum(seg.get("ended_by") == "lease_expired" for seg in segments)
    receipt = item.get("receipt")
    if item.get("state") != "done" or not isinstance(receipt, dict):
        return count
    history = _history_rows(receipt.get("segments")) or []
    reasons = [seg["ended_by"] for seg in history if "ended_by" in seg]
    if not reasons:  # Legacy transcript references carry no execution outcomes.
        return count
    reported = reasons.count("lease_expired")
    if len(reasons) != len(history) or ("segments" in item and reported != count):
        out.append(ValidationFinding("VAL-11", item_id, "inconsistent execution expiry history"))
    return max(count, reported)


def _check_attempts(
    item_id: str,
    item: dict[str, object],
    segments: list[dict[str, object]],
    out: list[ValidationFinding],
) -> None:
    # VAL-11 counts expired leases only. A clean handoff consumes no attempt.
    unclean = _execution_expiries(item_id, item, segments, out)
    cap = item.get("max_unclean_attempts")
    if "max_unclean_attempts" not in item:
        if unclean:
            out.append(ValidationFinding("VAL-11", item_id, "missing max_unclean_attempts"))
    elif type(cap) is not int or cap < 0:
        out.append(ValidationFinding("VAL-11", item_id, "invalid max_unclean_attempts"))
    elif unclean > cap:
        out.append(
            ValidationFinding("VAL-11", item_id, "unclean lease_expired attempt cap exceeded")
        )
    remaining = item.get("scratch_reaped_bytes_remaining", 0)
    if type(remaining) is not int or remaining != 0:
        out.append(ValidationFinding("VAL-11", item_id, "scratch directory not reaped to 0 B"))


def _check_review_separation(
    item_id: str,
    item: dict[str, object],
    segments: list[dict[str, object]],
    reviews: list[dict[str, object]],
    out: list[ValidationFinding],
) -> None:
    """Compare all reviewers with executors since the last clean rewrite."""
    active_seats: set[str] = set()
    active_vendors: set[str] = set()
    for seg in segments:
        if seg.get("clean_rewrite") is True:
            active_seats.clear()
            active_vendors.clear()
        active_seats.add(str(seg.get("seat", "")))
        active_vendors.add(str(seg.get("vendor", "")))
    cross_vendor = bool(item.get("cross_vendor", True))
    for rev in reviews:
        r_seat = str(rev.get("seat", ""))
        r_vendor = str(rev.get("vendor", ""))
        if r_seat in active_seats:
            out.append(ValidationFinding("VAL-16", item_id, "executor/reviewer seat separation"))
        if cross_vendor and r_vendor in active_vendors:
            out.append(ValidationFinding("VAL-04", item_id, "all-segment cross-vendor separation"))


def _check_review_policy(
    item_id: str,
    item: dict[str, object],
    segments: list[dict[str, object]],
    reviews: list[dict[str, object]],
    out: list[ValidationFinding],
) -> None:
    """Enforce vendor restrictions and the blind review timeline."""
    # VAL-05: security_non_openai enforced on claim and review
    if item.get("lane_policy") == "security_non_openai":
        for actor in (*segments, *reviews):
            if str(actor.get("vendor", "")).lower() in {"openai", "codex"}:
                out.append(
                    ValidationFinding("VAL-05", item_id, "OpenAI vendor forbidden on security lane")
                )

    # VAL-06: blind_replay strict chronological order commit < reveal < verify
    for rev in reviews:
        if rev.get("blind_commit_sha256"):
            t_c = _parse_utc(rev.get("blind_committed_at_utc"))
            t_r = _parse_utc(rev.get("revealed_at_utc"))
            t_v = _parse_utc(rev.get("verified_at_utc"))
            if t_c is None or t_r is None or t_v is None or not (t_c < t_r < t_v):
                out.append(
                    ValidationFinding(
                        "VAL-06", item_id, "blind_replay requires commit<reveal<verify"
                    )
                )


def _check_verified_landing(
    item_id: str,
    item: dict[str, object],
    kind: str,
    state: str,
    history: dict[str, dict[str, HistoryPin]],
    out: list[ValidationFinding],
) -> None:
    """Check definition stability and the landing evidence for completed code."""
    # VAL-07: definition_sha256 immutability vs verified_definition_sha256
    def_sha = item.get("definition_sha256")
    ver_sha = item.get("verified_definition_sha256")
    if ver_sha is not None and def_sha != ver_sha:
        out.append(ValidationFinding("VAL-07", item_id, "normative edit invalidated verification"))

    # VAL-08: code item done only via landed, tree equality, base ancestry or stand-in base
    if state == "done" and kind in {"task", "code", "release"}:
        if item.get("was_landed") is not True:
            out.append(ValidationFinding("VAL-08", item_id, "code item done without landed state"))
        if not _landings_ok(item.get("work_landings"), history.get(item_id, {})):
            out.append(ValidationFinding("VAL-08", item_id, "missing or invalid landing evidence"))


def _check_publication_permit(
    item_id: str,
    item: dict[str, object],
    kind: str,
    permits_by_id: dict[str, dict[str, object]],
    out: list[ValidationFinding],
) -> None:
    """Require an appropriate owner permit for external actions."""
    # VAL-09: release/deployment/external publishing needs valid OWNER permit
    action_kind = str(item.get("publish_action_kind", ""))
    if kind in {"release", "deployment"} or action_kind:
        pid = str(item.get("permit_id", ""))
        permit = permits_by_id.get(pid)
        if permit is None:
            out.append(ValidationFinding("VAL-09", item_id, "missing OWNER permit"))
        elif action_kind in _SINGLE_USE_ONLY_ACTIONS and permit.get("mode") != "single_use":
            out.append(
                ValidationFinding("VAL-09", item_id, f"{action_kind} requires single_use permit")
            )


def _nonnegative(value: object, field: str) -> float:
    """Read a finite JSON number without coercing strings or booleans."""
    number = require_json_scalar(value, field)
    if isinstance(number, bool) or not isinstance(number, (int, float)) or number < 0:
        raise ValueError(f"{field} must be a non-negative number")
    return float(number)


def _local_priority(item: dict[str, object]) -> tuple[float, int]:
    """Keep the cost of delay and the inherited priority band independent."""
    severity = str(item.get("severity", "S2")).replace("P", "S", 1)
    cost = _SEV_COD.get(severity, 30.0)
    if "strategic_weight" in item:
        cost *= _nonnegative(item["strategic_weight"], "strategic_weight")
        require_json_scalar(cost, "strategic_weight cost")
    return cost, _BAND_ORDER.index(_SEV_BAND.get(severity, "P2"))


def _check_priority_fields(
    item_id: str, item: dict[str, object], kind: str, out: list[ValidationFinding]
) -> None:
    """Report independent estimate and weight errors against the item that supplied them."""
    try:
        estimate = _estimate(item)
    except ValueError as exc:
        out.append(ValidationFinding("VAL-13", item_id, str(exc)))
    else:
        if estimate is None and kind != "container":
            out.append(
                ValidationFinding("VAL-13", item_id, "missing required field estimate_hours")
            )
    if "strategic_weight" in item:
        try:
            _local_priority(item)
        except ValueError as exc:
            out.append(ValidationFinding("VAL-13", item_id, str(exc)))


def _check_required_fields(
    item_id: str, item: dict[str, object], kind: str, out: list[ValidationFinding]
) -> None:
    """Check work metadata and request routing."""
    # VAL-13: non-container completeness (exempt untriaged kind: review from severity per RIGOR B1)
    _check_priority_fields(item_id, item, kind, out)
    if kind != "container":
        required_keys = ["owner_group", "class", "intake"]
        if requires_severity(kind):
            required_keys.append("severity")
        for req_k in required_keys:
            if item.get(req_k) is None:
                out.append(ValidationFinding("VAL-13", item_id, f"missing required field {req_k}"))
    if kind == "request" and (not item.get("consumer_namespace") or not item.get("due_utc")):
        out.append(ValidationFinding("VAL-13", item_id, "request requires consumer and due date"))


def _check_completion_receipt(
    item_id: str, item: dict[str, object], out: list[ValidationFinding]
) -> None:
    """VAL-15 and VAL-17 require typed history and UTC timestamps on completion."""
    receipt = item.get("receipt")
    if not isinstance(receipt, dict):
        out.append(ValidationFinding("VAL-15", item_id, "done item missing completion receipt"))
        return
    if not _receipt_history_valid(receipt.get("segments"), execution=True):
        out.append(
            ValidationFinding("VAL-15", item_id, "receipt segments missing typed transcripts/host")
        )
    if not _receipt_history_valid(receipt.get("reviews", []), execution=False):
        out.append(
            ValidationFinding("VAL-15", item_id, "receipt reviews missing typed transcripts (E1)")
        )
    if receipt.get("trailers_match_receipt") is False:
        out.append(ValidationFinding("VAL-15", item_id, "commit trailers differ from receipt"))
    if item.get("published_externally") is True:
        pubs = receipt.get("publications")
        if (
            not isinstance(pubs, list)
            or not pubs
            or any(
                not isinstance(p, dict) or not p.get("kind") or not p.get("locator") for p in pubs
            )
        ):
            out.append(
                ValidationFinding(
                    "VAL-15",
                    item_id,
                    "published item receipt missing valid publications[] entries (SDAE B2)",
                )
            )


def _check_dates_and_children(
    item_id: str,
    item: dict[str, object],
    kind: str,
    state: str,
    items_by_id: dict[str, dict[str, object]],
    native_children: dict[str, list[str]],
    out: list[ValidationFinding],
) -> None:
    """Check UTC dates and require all children of a closed container to be done."""
    for ts_field in ("created_at_utc", "due_utc"):
        if item.get(ts_field) is not None and _parse_utc(item.get(ts_field)) is None:
            out.append(ValidationFinding("VAL-17", item_id, f"invalid UTC timestamp in {ts_field}"))

    # VAL-18: executable 100% rule (container closes only when all children/obligations done)
    if kind in {"container", "programme"} and state == "done":
        children = cast(list[str], item.get("children", []))
        for child_id in dict.fromkeys([*children, *native_children.get(item_id, [])]):
            child = items_by_id.get(child_id)
            if child is None or child.get("state") != "done":
                out.append(
                    ValidationFinding("VAL-18", item_id, f"container closed before {child_id} done")
                )


def _delivery_text(value: object) -> bool:
    """Require a usable reference or label."""
    return isinstance(value, str) and bool(value.strip())


def _conformance_record(value: object) -> bool:
    """Check the four fields of a completion receipt's conformance record."""
    if not isinstance(value, dict) or value.keys() != {
        "tool",
        "version",
        "report_sha256",
        "executable_sha256",
    }:
        return False
    if not _delivery_text(value["tool"]) or not _delivery_text(value["version"]):
        return False
    for key in ("report_sha256", "executable_sha256"):
        digest = value[key]
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            return False
    return True


def _delivery_evidence(value: object) -> bool:
    """Accept an evidence reference or a nonempty list of receipt records."""
    if isinstance(value, list):
        return bool(value) and all(_conformance_record(row) for row in value)
    return _delivery_text(value)


def _check_deliverable(
    item_id: str, item: dict[str, object], state: str, out: list[ValidationFinding]
) -> None:
    """Check the external handoff and partner requirements of VAL-24 through VAL-28."""
    if not _delivery_evidence(item.get("conformance_evidence")):
        out.append(ValidationFinding("VAL-24", item_id, "deliverable missing conformance_evidence"))
    if not _delivery_text(item.get("partner_profile")):
        out.append(ValidationFinding("VAL-25", item_id, "deliverable missing partner_profile"))
    if state == "done" and item.get("receiver_acceptance") not in ("accepted", "acknowledged"):
        out.append(ValidationFinding("VAL-26", item_id, "deliverable missing receiver acceptance"))
    classifications = ("public", "ecosystem_internal", "commercial_restricted", "partner_nda")
    if (
        item.get("data_classification") not in classifications
        or item.get("export_control_cleared") is not True
    ):
        out.append(
            ValidationFinding("VAL-27", item_id, "deliverable missing classification/export gate")
        )
    changed = item.get("has_defect_change", False)
    if not isinstance(changed, bool):
        out.append(ValidationFinding("VAL-28", item_id, "has_defect_change must be boolean"))
    elif changed and item.get("change_notice_sent") is not True:
        out.append(ValidationFinding("VAL-28", item_id, "deliverable defect lacks change notice"))


def _has_protected_text(item: dict[str, object]) -> bool:
    """Scan keys and values directly, without escaping text or formatting numbers."""
    pending: list[object] = [item]
    seen: set[int] = set()
    while pending:
        value = pending.pop()
        if isinstance(value, bytes | bytearray):
            value = value.decode("utf-8", errors="replace")
        if isinstance(value, str):
            if _PII_RE.search(value):
                return True
        elif isinstance(value, (Mapping, list, tuple, set, frozenset, deque, UserList)):
            if id(value) in seen:
                continue
            seen.add(id(value))
            pending.extend(value)
            if isinstance(value, Mapping):
                pending.extend(value.values())
    return False


def _check_record_protection(
    item_id: str,
    item: dict[str, object],
    frozen_digests: dict[str, str],
    out: list[ValidationFinding],
) -> None:
    """Check privacy, designated roles and frozen artefacts."""
    # VAL-31: zero personal, biometric or health/PHI data in UWG records
    if _has_protected_text(item):
        out.append(ValidationFinding("VAL-31", item_id, "personal/biometric/PHI data detected"))

    # VAL-32: lease capabilities (land & publish reserved to designated lander/manager)
    lease_cap = str(item.get("lease_capability", "build"))
    if lease_cap in {"land", "publish"} and not item.get("actor_is_designated_lander", False):
        out.append(
            ValidationFinding(
                "VAL-32", item_id, f"capability {lease_cap!r} requires designated lander"
            )
        )

    # VAL-33: pinned-artefact & frozen-contract immutability
    for path, sha in cast(dict[str, str], item.get("modified_frozen_paths", {})).items():
        if path in frozen_digests and frozen_digests[path] != sha:
            out.append(
                ValidationFinding(
                    "VAL-33", item_id, f"frozen artefact {path!r} mutated without waiver"
                )
            )


def _check_item_rules(
    item: dict[str, object],
    items_by_id: dict[str, dict[str, object]],
    native_children: dict[str, list[str]],
    permits_by_id: dict[str, dict[str, object]],
    frozen_digests: dict[str, str],
    history: dict[str, dict[str, HistoryPin]],
    out: list[ValidationFinding],
) -> None:
    """Enforce item-scoped rules VAL-03..VAL-18, VAL-20, VAL-24..28, VAL-31..33."""
    item_id = str(item.get("id", ""))
    kind = str(item.get("kind", "task"))
    state = str(item.get("state", "draft"))
    claimable = bool(item.get("claimable", False))
    gates = item.get("acceptance", [])

    # VAL-03: Claimable items have >=1 executable gate; containers not claimable
    if kind == "container" and claimable:
        out.append(ValidationFinding("VAL-03", item_id, "container item must not be claimable"))
    if claimable and gates == []:
        out.append(ValidationFinding("VAL-03", item_id, "claimable item lacks acceptance gate"))
    # Evaluate any attached RIGOR v1.1 condition fail-closed
    _check_conditions(gates, item.get("gate_context", {}), item_id, state == "done", out)

    # VAL-04 & VAL-16: All-segment cross-vendor & cross-seat separation
    segments = _item_history(item, "segments", out)
    reviews = _item_history(item, "reviews", out)
    _check_review_separation(item_id, item, segments, reviews, out)
    _check_review_policy(item_id, item, segments, reviews, out)
    _check_verified_landing(item_id, item, kind, state, history, out)
    _check_publication_permit(item_id, item, kind, permits_by_id, out)
    # VAL-10: verified_qualified does not satisfy verified_exact without cited qualification
    if item.get("required_disposition") == "verified_exact":
        for rev in reviews:
            if rev.get("disposition") == "verified_qualified" and not rev.get("qualification"):
                out.append(
                    ValidationFinding("VAL-10", item_id, "verified_qualified lacks qualification")
                )

    _check_attempts(item_id, item, segments, out)
    _check_required_fields(item_id, item, kind, out)
    # VAL-14: file integrity digest matches computed canonical JCS digest
    rec_digest = item.get("recorded_file_sha256")
    comp_digest = item.get("computed_file_sha256")
    if rec_digest is not None and rec_digest != comp_digest:
        out.append(ValidationFinding("VAL-14", item_id, "hand-edit digest mismatch"))
    if state == "done":
        _check_completion_receipt(item_id, item, out)
    _check_dates_and_children(item_id, item, kind, state, items_by_id, native_children, out)
    # VAL-20: origin must be intake record or registered-template changeset
    origin = str(item.get("origin_kind", "intake"))
    if origin not in {"intake", "changeset"}:
        out.append(ValidationFinding("VAL-20", item_id, f"unapproved origin {origin!r}"))
    if kind == "deliverable":
        _check_deliverable(item_id, item, state, out)
    _check_record_protection(item_id, item, frozen_digests, out)


def _priority_hours(
    by_id: dict[str, dict[str, object]], item_ids: frozenset[str]
) -> dict[str, float]:
    """Check the full graph before scoring and retain only the requested divisors."""
    estimates: dict[str, float] = {}
    for uid, row in by_id.items():
        estimate = _estimate(row)
        if uid in item_ids:
            estimates[uid] = 1.0 if estimate is None else max(0.25, estimate)
        parent = row.get("parent")
        if parent is not None and (not isinstance(parent, str) or parent not in by_id):
            raise ValueError("unresolved priority parent")
    return estimates


def _fan_out_log(costs: list[float]) -> float:
    """Compute log(1 + total) even if only the intermediate sum overflows."""
    try:
        return math.log1p(math.fsum(costs))
    except OverflowError:
        # All inputs are finite and non-negative. Only a positive sum can overflow.
        scale = max(costs)
        scaled = math.fsum(cost / scale for cost in costs)
        return math.log(scale) + math.log(scaled + 1.0 / scale)


def explain_priority(
    item_id: str,
    items: list[dict[str, object]],
    *,
    lambda_fan: float = 0.15,
) -> dict[str, object]:
    """Compute and explain CPM-Submodular-WSJF score and non-dilutive inherited band."""
    return explain_priorities(frozenset({item_id}), items, lambda_fan=lambda_fan)[item_id]


def explain_priorities(
    item_ids: frozenset[str],
    items: list[dict[str, object]],
    *,
    lambda_fan: float = 0.15,
) -> dict[str, dict[str, object]]:
    """Propagate costs once across the full graph before selecting output IDs."""
    by_id = {str(i["id"]): i for i in items}
    missing = item_ids.difference(by_id)
    if missing:
        raise ValueError(f"unknown work item: {min(missing)}")
    if len(by_id) != len(items):
        raise ValueError("duplicate work item")
    factor = _nonnegative(lambda_fan, "lambda_fan")
    estimates = _priority_hours(by_id, item_ids)
    consumers: dict[str, set[str]] = {k: set() for k in by_id}
    # Intersecting a set with a dict iterates the full mapping even for a leaf.
    known = frozenset(by_id)
    for child, parents in snapshot_dependencies(items).items():
        if child in by_id:
            for parent in parents.intersection(known):
                consumers[parent].add(child)

    scores: dict[str, tuple[float, int, float, float]] = {}
    for uid in TopologicalSorter(consumers).static_order():
        own, band = _local_priority(by_id[uid])
        if not consumers[uid]:
            scores[uid] = own, band, 0.0, own
            continue
        children = [scores[key] for key in sorted(consumers[uid])]
        costs = [child[0] for child in children]
        bonus = factor * _fan_out_log(costs)
        effective = max([own, *costs]) + bonus
        require_json_scalar(effective, "effective_cod")
        floor = min([band, *(child[1] for child in children)])
        scores[uid] = effective, floor, bonus, own

    result: dict[str, dict[str, object]] = {}
    for item_id in sorted(item_ids):
        eff_cod, band_idx, fan_bonus, own_cost = scores[item_id]
        score = eff_cod / estimates[item_id]
        require_json_scalar(score, "wsjf_score")
        result[item_id] = {
            "item_id": item_id,
            "own_cod": round(own_cost, 4),
            "effective_cod": round(eff_cod, 4),
            "fan_out_bonus": round(fan_bonus, 4),
            "inherited_band": _BAND_ORDER[band_idx],
            "wsjf_score": round(score, 4),
        }
    return result


def _check_obligations(
    bundle: dict[str, object],
    items: dict[str, dict[str, object]],
    findings: list[ValidationFinding],
) -> None:
    """Resolve obligation sub-IDs through fulfils, even across namespaces."""
    records = cast(list[dict[str, object]], bundle.get("items", []))
    if not all(isinstance(i.get("id"), str) and _TOKEN.fullmatch(str(i["id"])) for i in records):
        findings.append(ValidationFinding("VAL-02", "bundle", "malformed work item ID"))
        return
    if len(items) != len(records):
        return
    try:
        rows = follow_up({"items": [], **bundle})
    except (KeyError, ValueError, TypeError, AttributeError):
        findings.append(
            ValidationFinding("VAL-18", "bundle", "invalid obligation history or links")
        )
        return
    for row in rows:
        key = str(row["parent"])
        parent = items[key]
        if (
            parent.get("kind") in {"container", "programme"}
            and parent.get("state") == "done"
            and row["open"]
        ):
            findings.append(ValidationFinding("VAL-18", key, f"unresolved obligation {row['id']}"))


def _validate_events(events: object) -> None:
    if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
        raise ValueError("expected event records")
    if all("uwgseq" in event for event in events):
        _validate_legacy_chain(events)
        return
    tips: dict[str, str] = {}
    ids: set[str] = set()
    for seq, event in enumerate(events, 1):
        check_envelope(event, seq, tips)
        if event["id"] in ids:
            raise ValueError("duplicate event")
        ids.add(event["id"])


def _validate_legacy_chain(events: list[dict[str, object]]) -> None:
    previous: str | None = None
    last = 0
    for event in events:
        if event.keys() & {"seq", "schema_version", "prev_event_sha256", "jcs_sha256"}:
            raise ValueError("mixed event formats")
        seq = event["uwgseq"]
        if type(seq) is not int or seq <= last:
            raise ValueError("non-monotonic uwgseq")
        if previous is not None and event.get("prevsha256") != previous:
            raise ValueError("broken legacy chain")
        previous = jcs_sha256(event)
        last = seq


def _approval_sets(
    cs: dict[str, object], findings: list[ValidationFinding]
) -> tuple[set[str], set[str]]:
    """Read structured v1 approvals and the older offline summary representation."""
    from ordinantia.schema_validation import validate_instance

    if cs.get("schema_version") == "plan_changeset.v1":
        if not validate_instance("plan_changeset.v1", cs):
            records = cast(list[dict[str, str]], cs["approvals"])
            return {row["namespace"] for row in records}, set(
                cast(list[str], cs["pending_requests"])
            )
    else:
        names, pending = cs.get("approvals", []), cs.get("pending_namespaces", [])
        if (
            isinstance(names, list)
            and isinstance(pending, list)
            and all(isinstance(value, str) for value in names + pending)
        ):
            return set(names), set(pending)
    findings.append(
        ValidationFinding("VAL-22", str(cs.get("changeset_id", "")), "invalid approval records")
    )
    return set(), set()


def _check_vocabulary_and_events(
    items: list[dict[str, object]], bundle: dict[str, object], findings: list[ValidationFinding]
) -> None:
    """Check vocabulary and the event hash chain."""
    # VAL-12: Forbidden vocabulary / vendor disclosure + unbroken JCS event hash chain
    for item in items:
        text = f"{item.get('title', '')} {item.get('outcome', '')}".lower()
        for bad_word in _FORBIDDEN_VOCAB:
            if bad_word in text:
                findings.append(
                    ValidationFinding("VAL-12", str(item.get("id")), f"forbidden term {bad_word!r}")
                )
    try:
        _validate_events(bundle.get("events", []))
    except (ValueError, TypeError, OverflowError, RecursionError):
        findings.append(ValidationFinding("VAL-12", "events", "invalid event history"))


def _check_commits_and_pins(bundle: dict[str, object], findings: list[ValidationFinding]) -> None:
    """Check post-cutover commits and priority overrides."""
    # VAL-19: No orphan commits on post-cut-over main (unless exempted bot/break-glass)
    for commit in cast(list[dict[str, object]], bundle.get("main_commits", [])):
        if (
            commit.get("cutover_active")
            and not commit.get("work_item_trailer")
            and not commit.get("owner_break_glass")
        ):
            findings.append(
                ValidationFinding("VAL-19", str(commit.get("sha")), "orphan commit on main")
            )

    # VAL-21: Priority pins require reason and valid UTC expiry
    for pin in cast(list[dict[str, object]], bundle.get("priority_pins", [])):
        if not pin.get("reason") or _parse_utc(pin.get("expires_at_utc")) is None:
            findings.append(
                ValidationFinding("VAL-21", str(pin.get("item_id")), "pin missing reason/expiry")
            )


def _check_changesets(
    bundle: dict[str, object], owners_map: dict[str, object], findings: list[ValidationFinding]
) -> None:
    """Require approved changes or explicit pending stubs."""
    # VAL-22: Change-set publication approvals + optimistic concurrency + RIGOR admission
    for cs in cast(list[dict[str, object]], bundle.get("changesets", [])):
        cs_id = str(cs.get("changeset_id", ""))
        approvals, pending = _approval_sets(cs, findings)
        for ns in cast(list[str], cs.get("namespaces", [])):
            if ns not in approvals and ns not in pending:
                findings.append(
                    ValidationFinding("VAL-22", cs_id, f"namespace {ns!r} lacks approval or stub")
                )
            if owners_map and ns in owners_map and ns in approvals and not cs.get("approver_role"):
                findings.append(ValidationFinding("VAL-22", cs_id, "missing approver_role"))
        if cs.get("base_definition_mismatch") is True:
            findings.append(ValidationFinding("VAL-22", cs_id, "optimistic concurrency mismatch"))
        if not cs.get("plan_admission_attestation_sha256"):
            findings.append(ValidationFinding("VAL-22", cs_id, "missing PlanAdmissionAttestation"))


def _check_sarif_intake(bundle: dict[str, object], findings: list[ValidationFinding]) -> None:
    """Check external evidence and redaction."""
    # VAL-23 & VAL-29: Epistemic Level A/B evidence on SARIF intake + secret redactor
    for res in cast(list[dict[str, object]], bundle.get("sarif_intake", [])):
        rid = str(res.get("ruleId", "sarif"))
        if res.get("evidence_kind") not in _VALID_EVIDENCE_KINDS or not res.get("evidence_ref"):
            findings.append(
                ValidationFinding("VAL-23", rid, "SARIF intake lacks Level A/B evidence")
            )
        if _SECRET_RE.search(str(res.get("message", ""))):
            findings.append(
                ValidationFinding("VAL-29", rid, "unredacted secret/token in external intake")
            )


def _check_surface_disclosures(
    surface: str, content: str, findings: list[ValidationFinding]
) -> None:
    """Prevent disclosure of internal identifiers, vendor names and private previews."""
    if _has_internal_work_item_id(content):
        findings.append(
            ValidationFinding("VAL-30", surface, "internal work-item ID leaked on public surface")
        )
    if _VENDOR_LEAK_RE.search(content):
        findings.append(
            ValidationFinding("VAL-30", surface, "vendor/model name leaked on public surface")
        )
    if "uwg-internal-preview: do-not-publish" in content:
        findings.append(
            ValidationFinding(
                "VAL-30",
                surface,
                "internal preview surface cannot be published publicly",
            )
        )


def _check_surface_headers(
    surface: str, content: str, pub: dict[str, object], findings: list[ValidationFinding]
) -> None:
    """Verify generation digests and status on published profiles."""
    expected_lock = pub.get("expected_lock_sha256")
    if isinstance(expected_lock, str) and expected_lock:
        m_lock = _LOCK_HEADER_RE.search(content)
        if m_lock is None or m_lock.group(1) != expected_lock:
            findings.append(
                ValidationFinding(
                    "VAL-30",
                    surface,
                    "generated surface EffectiveProfileLock mismatch or hand edit",
                )
            )
    expected_agg = pub.get("expected_aggregate_sha256")
    if isinstance(expected_agg, str) and expected_agg:
        m_agg = _AGGREGATE_HEADER_RE.search(content)
        if m_agg is None or m_agg.group(1) != expected_agg:
            findings.append(
                ValidationFinding(
                    "VAL-30",
                    surface,
                    "generated surface ecosystem_aggregate mismatch or hand edit",
                )
            )
    if (
        (isinstance(expected_agg, str) and bool(expected_agg))
        or surface in {"README.md", "PROFILE_README.md"}
    ) and _README_PLANNED_RE.search(content):
        findings.append(
            ValidationFinding(
                "VAL-30",
                surface,
                "planned status forbidden on README or profile public surface",
            )
        )


def _check_surface_badges(surface: str, content: str, findings: list[ValidationFinding]) -> None:
    """Distinguish third-party verification from self-asserted conformance."""
    for alt_text, badge_url in _MD_BADGE_RE.findall(content):
        if _THIRD_PARTY_VERIFIER_BADGE_RE.match(badge_url):
            continue
        if _SELF_ASSERTED_CONFORMANCE_RE.search(f"{alt_text} {badge_url}"):
            findings.append(
                ValidationFinding(
                    "VAL-30",
                    surface,
                    "unverified self-asserted standard conformance badge",
                )
            )


def _check_surface_claims(
    surface: str, pub: dict[str, object], findings: list[ValidationFinding]
) -> None:
    """Require evidence for every implementation or certification claim."""
    for claim in cast(list[dict[str, object]], pub.get("claims", [])):
        status = str(claim.get("status", ""))
        if status in {"implements", "conformance-tested", "certified"} and not claim.get(
            "has_test_evidence"
        ):
            findings.append(
                ValidationFinding("VAL-30", surface, f"status {status!r} lacks R41 test evidence")
            )


def validate_work_bundle(
    bundle: dict[str, object],
    *,
    registry_dir: RegistrySource | None = None,
    history: dict[str, dict[str, HistoryPin]] | None = None,
) -> tuple[ValidationFinding, ...]:
    """Run all 33 blocking UWG v0.4 validation rules offline.

    Supply trusted history pins by item ID and repository identity. History-dependent
    landings without an external pin fail even if their stand-in trees match.
    """
    findings: list[ValidationFinding] = []
    known_ns: set[str] = set()
    owners_map: dict[str, object] = {}
    if registry_dir is not None:
        ns_doc = load_namespaces(registry_dir)
        known_ns = {
            str(e["code"]) for e in cast(list[dict[str, object]], ns_doc.get("namespaces", []))
        }
        load_repositories(registry_dir)
        owners_map = cast(dict[str, object], load_owners(registry_dir).get("namespaces", {}))

    items = cast(list[dict[str, object]], bundle.get("items", []))
    items_by_id = {str(i.get("id", "")): i for i in items}
    permits_by_id = {
        str(p.get("permit_id", "")): p
        for p in cast(list[dict[str, object]], bundle.get("permits", []))
    }
    frozen_digests = cast(dict[str, str], bundle.get("frozen_artefacts", {}))

    pins = history if history is not None else {}
    _check_val01_acyclic(items, findings)
    _check_val02_ids_refs(bundle, items, known_ns, findings)
    _check_obligations(bundle, items_by_id, findings)
    native_children = _native_children(items)
    for item in items:
        _check_item_rules(
            item, items_by_id, native_children, permits_by_id, frozen_digests, pins, findings
        )
    _check_vocabulary_and_events(items, bundle, findings)
    _check_commits_and_pins(bundle, findings)
    _check_changesets(bundle, owners_map, findings)
    _check_sarif_intake(bundle, findings)
    # VAL-30: Public-surface overclaim guard (R41 test evidence, internal IDs, vendor leaks)
    for pub in cast(list[dict[str, object]], bundle.get("public_surfaces", [])):
        surface = str(pub.get("surface", ""))
        content = str(pub.get("content", ""))
        is_public = pub.get("is_public", True) is not False and (
            surface in _PUBLIC_SURFACES or bool(surface)
        )
        if is_public:
            _check_surface_disclosures(surface, content, findings)
            _check_surface_headers(surface, content, pub, findings)
            _check_surface_badges(surface, content, findings)
        _check_surface_claims(surface, pub, findings)

    return tuple(findings)


def migration_grade_findings(
    bundle: dict[str, object], registry_dir: RegistrySource, *, schema: WorkItemSchema | None = None
) -> tuple[ValidationFinding, ...]:
    """Check migration vocabulary without translating source grades or priority bands."""
    rows = load_classes(registry_dir).get("classes")
    items = bundle.get("items")
    if not isinstance(rows, list) or not rows or not isinstance(items, list) or not items:
        raise ValueError("migration requires class rows and work items")
    registered: set[str] = set()
    for row in rows:
        code = row.get("code") if isinstance(row, dict) else None
        if not isinstance(code, str) or not code.strip() or code in registered:
            raise ValueError("invalid or duplicate class")
        registered.add(code)

    contract = schema or WorkItemSchema()
    properties = cast(dict[str, dict[str, list[object]]], contract.document()["properties"])
    classes = properties["class"]["enum"]
    grades = properties["severity"]["enum"]
    findings: list[ValidationFinding] = []
    for item in items:
        subject = str(item.get("id", ""))
        label = item.get("class")
        if label not in classes:
            findings.append(
                ValidationFinding("D08-CLASS", subject, "class absent from work_item.v1")
            )
        elif label not in registered:
            findings.append(
                ValidationFinding("D08-CLASS", subject, "class absent from classes.json")
            )
        severity = item.get("severity")
        if severity not in grades or (
            severity is None and item.get("kind") not in ("container", "review")
        ):
            findings.append(
                ValidationFinding("D08-GRADE", subject, "explicit work_item.v1 severity required")
            )
    return tuple(findings)

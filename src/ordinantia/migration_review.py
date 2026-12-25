# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline migration batch review
"""Check a self-contained draft set without disclosing or changing its contents."""

import unicodedata
from collections import defaultdict
from graphlib import CycleError, TopologicalSorter
from typing import cast

from ordinantia.records import Record
from ordinantia.registries import (
    RegistrySnapshot,
    load_classes,
    load_lanes,
    load_namespaces,
    load_repositories,
    validate_registries,
)
from ordinantia.schema_validation import WorkItemSchema
from ordinantia.validator import (
    migration_grade_findings,
    snapshot_dependencies,
    validate_work_bundle,
)

_Policy = tuple[str, frozenset[str], bool]


def _lane_policies(registry: RegistrySnapshot, keys: set[str]) -> dict[tuple[str, str], _Policy]:
    """Require a single unambiguous policy per declared namespace lane."""
    policies: dict[tuple[str, str], _Policy] = {}
    for entry in cast(list[Record], load_namespaces(registry)["namespaces"]):
        owner = str(entry["code"])
        rows = load_lanes(owner, registry).get("lanes")
        declared = entry.get("lanes")
        if not isinstance(rows, list) or not isinstance(declared, list):
            raise ValueError("invalid lane roster")
        codes: set[str] = set()
        for row in rows:
            code, policy = _lane_entry(row, keys)
            codes.add(code)
            policies[owner, code] = policy
        if (
            len(codes) != len(rows)
            or len(codes) != len(declared)
            or codes != {key for key in declared if isinstance(key, str)}
        ):
            raise ValueError("inconsistent lane roster")
    return policies


def _binding(row: Record, keys: set[str]) -> frozenset[str]:
    """Only absence means unrestricted. Reject ambiguous or stale registry entries."""
    if "bound_repositories" not in row:
        return frozenset()
    values = row["bound_repositories"]
    if not isinstance(values, list) or not values:
        raise ValueError("invalid repository binding")
    allowed: set[str] = set()
    for key in values:
        if not isinstance(key, str) or key not in keys or key in allowed:
            raise ValueError("invalid repository binding")
        allowed.add(key)
    return frozenset(allowed)


def _lane_entry(row: object, keys: set[str]) -> tuple[str, _Policy]:
    if not isinstance(row, dict):
        raise ValueError("invalid lane entry")
    code, policy = row.get("code"), row.get("lane_policy")
    if not isinstance(code, str) or policy not in ("standard", "security_non_openai"):
        raise ValueError("invalid lane policy")
    return code, (policy, _binding(row, keys), "exclusive_seat_constraint" in row)


def _assignment_checks(
    owner: str, targets: set[str], records: dict[str, Record], issues: set[str]
) -> None:
    """Name the decision needed without echoing a repository or seat."""
    for key in targets.intersection(records):
        repo = records[key]
        if repo["owner_group"] != owner:
            issues.add("confirm_cross_group")
        if repo.get("owner_resolution_needed"):
            issues.add("confirm_repository_owner")
        if "exclusive_seat_constraint" in repo:
            issues.add("confirm_restricted_assignment")


def _target_checks(
    items: list[Record],
    registry: RegistrySnapshot,
    issues: dict[str, set[str]],
    *,
    check_assignments: bool,
) -> None:
    repos = cast(list[Record], load_repositories(registry)["repositories"])
    records = {str(repo["repo_key"]): repo for repo in repos}
    keys = set(records)
    policies = _lane_policies(registry, keys)
    for item in items:
        local = issues[str(item["id"])]
        targets = set(cast(list[str], item["repositories"]))
        if check_assignments:
            _assignment_checks(str(item["owner_group"]), targets, records, local)
        if not keys.issuperset(targets):
            local.add("unknown_repository")
        policy = policies.get((str(item["owner_group"]), str(item["lane"])))
        if policy is None:
            local.add("unknown_lane")
            continue
        expected, bound, restricted = policy
        if check_assignments and restricted:
            local.add("confirm_restricted_assignment")
        if expected != item["lane_policy"]:
            local.add("lane_policy_mismatch")
        if bound and bound.isdisjoint(targets):
            local.add("no_bound_target")
        elif bound and not bound.issuperset(targets):
            local.add("additional_target")


def _unresolved(value: str) -> bool:
    """Compare the whole answer only. Never rewrite the source or a pinned value."""
    visible = "".join(ch for ch in value if unicodedata.category(ch) not in {"Cc", "Cf"})
    answer = unicodedata.normalize("NFKC", visible).strip().casefold()
    return answer in {"", "tbd", "todo", "fixme", "tbc", "unknown", "to be determined"}


def _answer_checks(item: Record, issues: set[str]) -> None:
    """Check explicit answers after schema validation, including gate positions."""
    for field in ("title", "outcome"):
        if _unresolved(str(item[field])):
            issues.add(f"unresolved_{field}")
    if _unresolved(str(cast(Record, item["intake"])["record_ref"])):
        issues.add("unresolved_record_ref")
    for pos, gate in enumerate(cast(list[Record], item["acceptance"]), 1):
        if str(gate["gate_id"]).strip() and _unresolved(str(gate["gate_id"])):
            issues.add(f"unresolved_gate_id_{pos}")
        spec = cast(Record, gate.get("spec", {}))
        if (
            "criterion" in spec
            and isinstance(spec["criterion"], str)
            and _unresolved(spec["criterion"])
        ):
            issues.add(f"unresolved_criterion_{pos}")


def _local_checks(item: Record, ids: set[str], issues: set[str], *, migration: bool) -> None:
    namespace = str(item["id"]).partition("-")[0]
    if namespace != "draft" and namespace != item["owner_group"]:
        issues.add("namespace_mismatch")
    if "definition_sha256" not in item:
        issues.add("missing_digest")
    if item["claimable"]:
        issues.add("claimable")
    if migration and cast(Record, item["intake"])["source"] != "migration":
        issues.add("not_migration")
    if item.get("parent") and item["parent"] not in ids:
        issues.add("missing_parent")
    if any(edge["target"] not in ids for edge in cast(list[Record], item["edges"])):
        issues.add("missing_target")


def _propagate(graph: dict[str, set[str]], held: set[str]) -> set[str]:
    """Walk reverse blocking edges once, including reversed blocks declarations."""
    consumers: dict[str, set[str]] = defaultdict(set)
    for child, parents in graph.items():
        for parent in parents:
            consumers[parent].add(child)
    queue = list(held)
    indirect: set[str] = set()
    while queue:
        for child in consumers[queue.pop()]:
            if child not in held and child not in indirect:
                indirect.add(child)
                queue.append(child)
    return indirect


def _cycle_holds(graph: dict[str, set[str]], ids: set[str]) -> set[str]:
    """Collect every cycle and its dependents, including disconnected components."""
    sorter = TopologicalSorter(graph)
    try:
        sorter.prepare()
    except CycleError:
        # Nodes left after draining ready work are cyclic or depend on a cycle.
        unresolved = ids.copy()
        while sorter.is_active():
            ready = sorter.get_ready()
            unresolved.difference_update(ready)
            sorter.done(*ready)
        return unresolved
    return set()


def _check_classes(registry: RegistrySnapshot, schema: WorkItemSchema) -> None:
    """Check the whole vocabulary even when all used names exist on both sides."""
    rows = load_classes(registry).get("classes")
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("code"), str) for row in rows
    ):
        raise ValueError("invalid class registry")
    labels = [row.get("code") for row in rows]
    properties = cast(dict[str, dict[str, list[str]]], schema.document()["properties"])
    expected = properties["class"]["enum"]
    if len(labels) != len(expected) or set(labels) != set(expected):
        raise ValueError("incompatible work classes")


def closed_review(
    items: list[Record],
    rows: list[Record],
    registry: RegistrySnapshot,
    schema: WorkItemSchema,
    *,
    migration: bool = True,
    check_assignments: bool = False,
) -> tuple[list[Record], Record]:
    """Report when invalid shapes prevent checking closure for the entire batch."""
    if validate_registries(registry):
        raise ValueError("invalid migration registries")
    _check_classes(registry, schema)
    mode = "closed_migration" if migration else "closed_plan"
    metadata: Record = {mode: True, "registry_sha256": registry.sha256}
    if any("schema" in cast(list[str], row["issues"]) for row in rows):
        return rows, {**metadata, "closure_skipped": "schema"}
    by_position = {cast(int, row["position"]): row for row in rows}
    ids = {str(item["id"]) for item in items}
    issues: dict[str, set[str]] = defaultdict(set)
    aliases = _alias_owners(items)
    _target_checks(items, registry, issues, check_assignments=check_assignments)
    if check_assignments:
        metadata["assignments_checked"] = True
    for position, item in enumerate(items, 1):
        local = issues[str(item["id"])]
        _local_checks(item, ids, local, migration=migration)
        _answer_checks(item, local)
        if position in by_position:
            local.update(cast(list[str], by_position[position]["issues"]))
    bundle: Record = {"items": items}
    for finding in validate_work_bundle(bundle, registry_dir=registry) + migration_grade_findings(
        bundle, registry, schema=schema
    ):
        _attribute(issues, ids, aliases, finding.rule, finding.subject)
    graph = snapshot_dependencies(items)
    for uid in _cycle_holds(graph, ids):
        issues[uid].add("cycle_or_dependent")
    for child in _propagate(graph, {uid for uid, codes in issues.items() if codes}):
        issues[child].add("blocked_dependency")
    return _positional_report(items, issues, by_position), metadata


def _alias_owners(items: list[Record]) -> dict[str, set[str]]:
    """Index all positions claiming an alias, independent of input order."""
    aliases: dict[str, set[str]] = defaultdict(set)
    for item in items:
        for alias in cast(list[str], item.get("legacy_ids", [])):
            aliases[alias].add(str(item["id"]))
    return aliases


def _attribute(
    issues: dict[str, set[str]],
    ids: set[str],
    aliases: dict[str, set[str]],
    rule: str,
    subject: str,
) -> None:
    """Report a VAL-02 collision on every claimant, regardless of declaration order."""
    if rule == "VAL-02" and subject in aliases:
        for owner in aliases[subject]:
            issues[owner].add(rule)
    elif subject not in ids:
        raise ValueError("unattributed migration finding")
    if subject in ids:
        issues[subject].add(rule)


def _positional_report(
    items: list[Record], issues: dict[str, set[str]], by_position: dict[int, Record]
) -> list[Record]:
    """Retain input order and gate positions without carrying any source fields."""
    result = []
    for index, item in enumerate(items, 1):
        codes = issues[str(item["id"])]
        if codes:
            prior = by_position.get(index, {})
            result.append(
                {
                    "position": index,
                    "issues": sorted(codes),
                    "incomplete_gates": prior.get("incomplete_gates", []),
                }
            )
    return result

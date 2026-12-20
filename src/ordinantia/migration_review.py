# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline migration batch review
"""Check a self-contained draft set without disclosing or changing its contents."""

from collections import defaultdict
from graphlib import CycleError, TopologicalSorter
from typing import cast

from ordinantia.records import Record
from ordinantia.registries import RegistrySnapshot, validate_registries
from ordinantia.validator import (
    migration_grade_findings,
    snapshot_dependencies,
    validate_work_bundle,
)


def _local_checks(item: Record, ids: set[str], issues: set[str]) -> None:
    if "definition_sha256" not in item:
        issues.add("missing_digest")
    if item["claimable"]:
        issues.add("claimable")
    if cast(Record, item["intake"])["source"] != "migration":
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


def closed_findings(
    items: list[Record], rows: list[Record], registry: RegistrySnapshot
) -> list[Record]:
    """Extend positional draft diagnostics only when every projected shape is valid."""
    if validate_registries(registry):
        raise ValueError("invalid migration registries")
    by_position = {cast(int, row["position"]): row for row in rows}
    if any("schema" in cast(list[str], row["issues"]) for row in rows):
        return rows
    ids = {str(item["id"]) for item in items}
    issues: dict[str, set[str]] = defaultdict(set)
    for position, item in enumerate(items, 1):
        local = issues[str(item["id"])]
        _local_checks(item, ids, local)
        if position in by_position:
            local.update(cast(list[str], by_position[position]["issues"]))
    bundle: Record = {"items": items}
    for finding in validate_work_bundle(bundle, registry_dir=registry) + migration_grade_findings(
        bundle, registry
    ):
        if finding.subject not in ids:
            raise ValueError("unattributed migration finding")
        issues[finding.subject].add(finding.rule)
    graph = snapshot_dependencies(items)
    for uid in _cycle_holds(graph, ids):
        issues[uid].add("cycle_or_dependent")
    for child in _propagate(graph, {uid for uid, codes in issues.items() if codes}):
        issues[child].add("blocked_dependency")
    return _positional_report(items, issues, by_position)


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

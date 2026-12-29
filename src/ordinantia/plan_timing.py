# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — private finish times and deadline margins for pinned plans
"""Project an outstanding plan without admitting, ranking or assigning work."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Context, Decimal, Inexact, localcontext
from graphlib import TopologicalSorter
from pathlib import Path
from typing import cast

from .context import read_plan, review_drafts
from .jcs import rigor_canonical_digest, rigor_json
from .records import Record
from .validator import _parse_utc, snapshot_dependencies


@dataclass(frozen=True)
class _Task:
    duration: Decimal
    due: Decimal | None
    hard: bool


@dataclass(frozen=True)
class _Finish:
    start: Decimal
    end: Decimal
    predecessor: str | None


type _Limit = tuple[Decimal, str]


def _second(text: str) -> Decimal:
    """Use all fractional digits, even when the calendar parser retains only six."""
    stamp = _parse_utc(text)
    if stamp is None:
        raise ValueError("expected a UTC instant")
    seconds = stamp.toordinal() * 86400 + stamp.hour * 3600 + stamp.minute * 60 + stamp.second
    return Decimal(seconds) + Decimal("0." + text[:-1].partition(".")[2])


def _task(item: Record, origin: Decimal) -> _Task:
    # Containers group existing work. Programmes can have effort of their own.
    estimate = cast(Record, item["requires"])["estimate_hours"]
    duration = Decimal(0) if item["kind"] == "container" else Decimal(str(estimate)) * 3600
    due = cast(Record | None, item.get("due"))
    if due is None:
        return _Task(duration, None, False)
    return _Task(duration, _second(str(due["at_utc"])) - origin, due["hard"] is True)


def _forward(tasks: dict[str, _Task], graph: dict[str, set[str]]) -> dict[str, _Finish]:
    """Remember one deterministic witness for each longest incoming path."""
    times: dict[str, _Finish] = {}
    for uid in TopologicalSorter(graph).static_order():
        previous = min(graph[uid], key=lambda key: (-times[key].end, key), default=None)
        start = Decimal(0) if previous is None else times[previous].end
        times[uid] = _Finish(start, start + tasks[uid].duration, previous)
    return times


def _backward(
    tasks: dict[str, _Task],
    graph: dict[str, set[str]],
    times: dict[str, _Finish],
    end: Decimal,
) -> tuple[dict[str, Decimal], dict[str, _Limit]]:
    """Propagate the project finish and hard deadlines as independent constraints."""
    latest = dict.fromkeys(tasks, end)
    limits = {key: (t.due, key) for key, t in tasks.items() if t.hard and t.due is not None}
    for uid in reversed(times):
        duration = tasks[uid].duration
        for parent in graph[uid]:
            latest[parent] = min(latest[parent], latest[uid] - duration)
            if uid in limits:
                due, source = limits[uid]
                bound = (due - duration, source)
                limits[parent] = min(bound, limits.get(parent, bound))
    return latest, limits


def _path(times: dict[str, _Finish], uid: str | None) -> list[str]:
    result = []
    while uid is not None:
        result.append(uid)
        uid = times[uid].predecessor
    return result[::-1]


def _seconds(value: Decimal) -> str:
    """Return decimal seconds without binary rounding or redundant zeroes."""
    return format(value.normalize(), "f")


def _detail(
    uid: str,
    task: _Task,
    timing: _Finish,
    latest: Decimal,
    limit: _Limit | None,
) -> Record:
    return {
        "id": uid,
        "start_seconds": _seconds(timing.start),
        "finish_seconds": _seconds(timing.end),
        "project_slack_seconds": _seconds(latest - timing.end),
        "own_due_slack_seconds": None if task.due is None else _seconds(task.due - timing.end),
        "hard_slack_seconds": None if limit is None else _seconds(limit[0] - timing.end),
        "limiting_deadline": None if limit is None else limit[1],
    }


def _qualifiers(items: list[Record], tasks: dict[str, _Task], times: dict[str, _Finish]) -> Record:
    """Report advisory dates and assumptions which can change the time estimate."""
    declared = {ref for row in items for ref in cast(list[str], row.get("obligations", []))}
    covered = {ref for row in items for ref in cast(list[str], row.get("fulfils", []))}
    soft = [
        task.due - times[key].end
        for key, task in tasks.items()
        if task.due is not None and not task.hard
    ]
    return {
        "unassigned_obligations": len(declared - covered),
        "early_handoffs_assumed_done": sum(
            edge.get("min_disposition", "done") != "done"
            for row in items
            for edge in cast(list[Record], row["edges"])
            if edge["kind"] not in {"remediates", "constrains_only"}
        ),
        "soft_deadlines": len(soft),
        "late_soft_deadlines": sum(value < 0 for value in soft),
    }


def _project(items: list[Record], start: str, item_id: str | None, include_all: bool) -> Record:
    origin = _second(start)
    tasks = {str(item["id"]): _task(item, origin) for item in items}
    graph = snapshot_dependencies(items)
    times = _forward(tasks, graph)
    last = min(tasks, key=lambda key: (-times[key].end, key))
    end = times[last].end
    latest, limits = _backward(tasks, graph, times, end)
    margins = {
        key: task.due - times[key].end
        for key, task in tasks.items()
        if task.due is not None and task.hard
    }
    worst = min(margins, key=lambda key: (margins[key], key), default=None)
    selected = [item_id] if item_id is not None else sorted(tasks) if include_all else []
    return {
        "start_utc": start,
        "assumptions": "all_outstanding_unlimited_capacity_finish_to_start",
        **_qualifiers(items, tasks, times),
        "work_seconds": _seconds(sum((t.duration for t in tasks.values()), Decimal(0))),
        "duration_seconds": _seconds(end),
        "longest_path": _path(times, last),
        "hard_deadlines": len(margins),
        "late_hard_deadlines": sum(value < 0 for value in margins.values()),
        "tightest_hard_path": _path(times, worst),
        "tightest_hard_slack_seconds": None if worst is None else _seconds(margins[worst]),
        "items": [
            _detail(key, tasks[key], times[key], latest[key], limits.get(key)) for key in selected
        ],
    }


_PATHS = ("longest_path", "tightest_hard_path")


def _compact(report: Record, rows: list[Record]) -> Record:
    """Keep the original representation unless both paths together save bytes."""
    index = {str(row["id"]): n for n, row in enumerate(rows, 1)}
    result = report.copy()
    result["path_positions"] = {
        key: [index[uid] for uid in cast(list[str], result.pop(key))] for key in _PATHS
    }
    result["expanded_sha256"] = rigor_canonical_digest(report)
    return result if len(rigor_json(result).encode()) < len(rigor_json(report).encode()) else report


def _positions(value: object, rows: list[Record]) -> list[str]:
    if not isinstance(value, list) or len(value) > len(rows):
        raise ValueError("invalid path length")
    if any(type(n) is not int or not 1 <= n <= len(rows) for n in value):
        raise ValueError("invalid path position")
    if len(set(value)) != len(value):
        raise ValueError("repeated path position")
    return [str(rows[n - 1]["id"]) for n in value]


def _expanded(report: Record, rows: list[Record], expected_digest: str) -> Record:
    result = report.copy()
    paths = result.pop("path_positions")
    if not isinstance(paths, dict) or paths.keys() != set(_PATHS) or paths.keys() & result.keys():
        raise ValueError("ambiguous timing paths")
    if result.pop("expanded_sha256", None) != expected_digest:
        raise ValueError("wrong timing digest")
    for key in _PATHS:
        result[key] = _positions(paths[key], rows)
    return result


def expand_timing(path: Path, report: Record, *, expected: str, expected_digest: str) -> Record:
    """Recover either form using the exact plan and an independent full report digest."""
    fixed = {
        "mode": "offline",
        "command": "plan-timing",
        "draft_only": True,
        "permitted_effects": [],
        "status": "projected",
        "source_sha256": expected,
    }
    if any(rigor_json(report.get(key)) != rigor_json(value) for key, value in fixed.items()):
        raise ValueError("expected an offline projection for this plan")
    items, _, schema, _ = read_plan(path, expected=expected)
    if not isinstance(items, list) or schema != report.get("work_schema_sha256"):
        raise ValueError("wrong timing source")
    full = _expanded(report, items, expected_digest) if "path_positions" in report else report
    if rigor_canonical_digest(full) != expected_digest:
        raise ValueError("changed timing result")
    return full


def plan_timing(
    path: Path,
    *,
    expected: str,
    registry: Path,
    registry_pin: str,
    schema_pin: str,
    start: str,
    item_id: str | None,
    include_all: bool,
    compact_paths: bool = False,
) -> Record:
    """Explain the timing of a closed offline revision under a stated starting instant."""
    report = review_drafts(
        path,
        expected=expected,
        closed_plan=registry,
        expected_registry=registry_pin,
        expected_work_schema=schema_pin,
        check_assignments=True,
    )
    report["command"] = "plan-timing"
    if report["findings"]:
        return {**report, "status": "review_required"}
    # Review and read must see the same bytes. Keep the native reader's definition checks.
    checked, _, _, _ = read_plan(path, expected=expected)
    items = cast(list[Record], checked)
    try:
        with localcontext(Context(prec=34)) as ctx:
            ctx.traps[Inexact] = True
            projection = _project(items, start, item_id, include_all)
    except Inexact as exc:
        raise ValueError("time precision exceeded") from exc
    full = {**report, "status": "projected", **projection}
    return _compact(full, items) if compact_paths else full

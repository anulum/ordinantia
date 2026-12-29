# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline timing through native plan commands
"""Check project and deadline slack independently at the public command boundary."""

from __future__ import annotations

import hashlib
import io
import json
from itertools import combinations, pairwise
from pathlib import Path
from typing import Any

import pytest

from ordinantia.cli import main
from ordinantia.jcs import rigor_canonical_digest, rigor_json
from ordinantia.plan_timing import expand_timing
from ordinantia.registries import SYNTHETIC_REGISTRY_DIR, RegistrySnapshot
from ordinantia.schema_validation import WorkItemSchema

type Row = dict[str, Any]
_START = "2026-12-31T23:00:00Z"
_EXAMPLE = Path(__file__).parent / "fixtures/positive/work_item.v1.json"


def _task(number: int, hours: float, *inputs: int) -> Row:
    row: Row = json.loads(_EXAMPLE.read_bytes())
    del row["definition_sha256"]
    row.update(
        id=f"ALPHA-{number}",
        claimable=False,
        owner_group="ALPHA",
        lane="CORE",
        repositories=["alpha-core"],
        legacy_ids=[],
        obligations=[],
        edges=[{"kind": "depends_on", "target": f"ALPHA-{k}"} for k in inputs],
        due=None,
    )
    row["intake"]["source"] = "request"
    row["requires"]["estimate_hours"] = hours
    return row


def _command(*args: str) -> tuple[int, Row]:
    stream = io.StringIO()
    code = main(list(args), stdout=stream)
    body = json.loads(stream.getvalue())
    assert body["mode"] == "offline" and body["permitted_effects"] == []
    return code, body


def _save(tmp: Path, rows: list[Row]) -> list[str]:
    raw, output = tmp / "raw.json", tmp / "plan.json"
    raw.write_text(json.dumps(rows), encoding="utf-8")
    code, _ = _command("plan-write", "--file", str(raw), "--output", str(output))
    assert code == 0
    return [
        "plan-timing",
        "--file",
        str(output),
        "--expect-sha256",
        hashlib.sha256(output.read_bytes()).hexdigest(),
        "--closed-plan",
        str(SYNTHETIC_REGISTRY_DIR),
        "--expect-registry-sha256",
        RegistrySnapshot(SYNTHETIC_REGISTRY_DIR).sha256,
        "--expect-work-schema-sha256",
        WorkItemSchema().sha256,
        "--start-utc",
        _START,
    ]


def test_hard_deadline_is_not_the_project_end(tmp_path: Path) -> None:
    """A shorter branch runs late even when it can slip against the graph finish."""
    root, early, other = _task(1, 2), _task(2, 1), _task(3, 4)
    root["edges"] = [{"kind": "blocks", "target": "ALPHA-2"}]
    early["due"] = {"at_utc": "2027-01-01T01:30:00Z", "hard": True}
    early["edges"] = [
        {"kind": "constrains_only", "target": "ALPHA-5"},
        {"kind": "remediates", "target": "ALPHA-4"},
    ]
    other["edges"] = [
        {"kind": "needs_artifact", "target": "ALPHA-1", "min_disposition": "verified_interface"}
    ]
    other["due"] = {"at_utc": "2027-01-01T04:00:00Z", "hard": False}
    join = _task(4, 1, 2, 3)
    join["due"] = {"at_utc": "2027-01-01T07:00:00Z", "hard": True}
    args = _save(tmp_path, [join, _task(5, 9), root, early, other])
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    status, report = _command(*args, "--all-items")
    assert status == 0 and report["status"] == "projected"
    assert report["command"] == "plan-timing" and report["start_utc"] == _START
    assert report["source_sha256"] == args[4] and report["registry_sha256"] == args[8]
    assert report["work_schema_sha256"] == args[10]
    assert report["assignments_checked"] is report["closed_plan"] is report["draft_only"] is True
    assert report["work_seconds"] == "61200" and report["duration_seconds"] == "32400"
    assert report["longest_path"] == ["ALPHA-5"]
    assert report["tightest_hard_path"] == ["ALPHA-1", "ALPHA-2"]
    assert report["tightest_hard_slack_seconds"] == "-1800"
    assert (report["hard_deadlines"], report["late_hard_deadlines"]) == (2, 1)
    assert (report["soft_deadlines"], report["late_soft_deadlines"]) == (1, 1)
    assert report["early_handoffs_assumed_done"] == 1
    first, second, third, fourth, fifth = report["items"]
    assert first == {
        "id": "ALPHA-1",
        "start_seconds": "0",
        "finish_seconds": "7200",
        "project_slack_seconds": "7200",
        "hard_slack_seconds": "-1800",
        "limiting_deadline": "ALPHA-2",
        "own_due_slack_seconds": None,
    }
    assert second["project_slack_seconds"] == "18000"
    assert third["own_due_slack_seconds"] == "-3600" and third["hard_slack_seconds"] == "3600"
    assert third["limiting_deadline"] == "ALPHA-4"
    assert fourth["start_seconds"] == "21600" and fourth["own_due_slack_seconds"] == "3600"
    assert fifth["project_slack_seconds"] == "0" and fifth["hard_slack_seconds"] is None
    assert fifth["limiting_deadline"] is None
    assert _command(*args) == (0, {**report, "items": []})
    assert _command(*args, "--item-id", "ALPHA-1") == (0, {**report, "items": [first]})
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}


def test_parent_and_fulfilment_limit_their_prerequisites(tmp_path: Path) -> None:
    """Containment adds no duplicate effort and missing fulfilment stays visible."""
    parent, child, follow = _task(1, 99), _task(2, 1), _task(3, 2)
    parent.update(
        kind="container",
        acceptance=[],
        obligations=["ALPHA-1/ob-01", "ALPHA-1/ob-02"],
        due={"at_utc": "2027-01-01T01:00:00Z", "hard": True},
    )
    child["parent"] = "ALPHA-1"
    follow["fulfils"] = ["ALPHA-1/ob-01"]
    args = _save(tmp_path, [child, follow, parent])
    code, report = _command(*args, "--all-items")
    assert code == 0
    assert report["duration_seconds"] == "7200" and report["work_seconds"] == "10800"
    assert report["unassigned_obligations"] == 1
    assert report["tightest_hard_path"] == ["ALPHA-3", "ALPHA-1"]
    assert report["late_hard_deadlines"] == 0 and report["hard_deadlines"] == 1
    assert [row["hard_slack_seconds"] for row in report["items"]] == ["0", "3600", "0"]
    assert all(row["limiting_deadline"] == "ALPHA-1" for row in report["items"])


def test_no_deadline_has_no_hard_limit(tmp_path: Path) -> None:
    """Unconstrained parallel paths tie independently of input order."""
    args = _save(tmp_path, [_task(3, 0.3, 2, 1), _task(2, 0.1), _task(1, 0.1)])
    code, report = _command(*args)
    assert code == 0 and report["longest_path"] == ["ALPHA-1", "ALPHA-3"]
    assert report["tightest_hard_path"] == [] and report["tightest_hard_slack_seconds"] is None
    assert report["hard_deadlines"] == report["soft_deadlines"] == 0
    assert report["work_seconds"] == "1800" and report["duration_seconds"] == "1440"


def test_fractional_deadlines_and_equal_branches(tmp_path: Path) -> None:
    """Two equally tight successors bind the parent deterministically across midnight."""
    rows = [_task(3, 0.5, 1), _task(2, 0.5, 1), _task(1, 0.5)]
    for row in rows[:2]:
        row["due"] = {"at_utc": "2027-01-01T00:00:00.000000003Z", "hard": True}
    args = _save(tmp_path, rows)
    args[-1] = "2026-12-31T23:00:00.000000004Z"
    code, report = _command(*args, "--item-id", "ALPHA-1")
    assert code == 0 and report["tightest_hard_path"] == ["ALPHA-1", "ALPHA-2"]
    assert report["items"][0]["hard_slack_seconds"] == "-0.000000001"
    assert report["items"][0]["limiting_deadline"] == "ALPHA-2"
    assert report["late_hard_deadlines"] == 2


def test_timing_refuses_changed_inputs_and_undefined_dates(tmp_path: Path) -> None:
    """Never return a partial calculation or echo private input on refusal."""
    args = _save(tmp_path, [_task(1, 1)])
    refused = (
        4,
        {
            "mode": "offline",
            "command": "plan-timing",
            "status": "invalid_input",
            "permitted_effects": [],
        },
    )
    for flag in ("--expect-sha256", "--expect-work-schema-sha256", "--expect-registry-sha256"):
        changed = args.copy()
        changed[changed.index(flag) + 1] = "0" * 64
        assert _command(*changed) == refused
    for start in (
        "2026-02-29T00:00:00Z",
        "2026-12-31T23:00:00+00:00",
        "2026-12-31T23:00:00." + "1" * 40 + "Z",
    ):
        assert _command(*args[:-1], start) == refused
    assert _command(*args, "--item-id", "missing-private-text") == refused


def test_closed_review_holds_a_cycle_without_partial_results(tmp_path: Path) -> None:
    """The timing projection may only use a complete reviewed graph."""
    args = _save(tmp_path, [_task(1, 1, 2), _task(2, 2, 1)])
    code, report = _command(*args, "--all-items")
    assert code == 2 and report["status"] == "review_required"
    assert [f["position"] for f in report["findings"]] == [1, 2]
    assert all("cycle_or_dependent" in f["issues"] for f in report["findings"])
    assert "items" not in report and "duration_seconds" not in report


def _paths(nodes: tuple[int, ...], edges: set[tuple[int, int]]) -> list[tuple[int, ...]]:
    """List all paths by subset enumeration, independently of the timing algorithm."""
    return [
        path
        for length in range(1, len(nodes) + 1)
        for path in combinations(nodes, length)
        if set(pairwise(path)) <= edges
    ]


def _small_graphs() -> tuple[list[Row], list[tuple[int, ...]], dict[int, int], dict[int, int]]:
    rows: list[Row] = []
    paths: list[tuple[int, ...]] = []
    hours: dict[int, int] = {}
    deadlines: dict[int, int] = {}
    # One independent component for each subset of the six possible forward edges.
    for mask in range(64):
        nodes = tuple(range(4 * mask + 1, 4 * mask + 5))
        edges = {edge for i, edge in enumerate(combinations(nodes, 2)) if mask & (1 << i)}
        paths.extend(_paths(nodes, edges))
        for i, node in enumerate(nodes):
            hours[node] = (mask + i) % 3 + 1
            row = _task(node, hours[node], *sorted(a for a, b in edges if b == node))
            if i in {1, 3}:
                deadlines[node] = i + 2 + (mask % 4)
                clock = deadlines[node] - 1  # The scenario starts an hour before midnight.
                row["due"] = {"at_utc": f"2027-01-01T{clock:02}:00:00Z", "hard": True}
            rows.append(row)
    return list(reversed(rows)), paths, hours, deadlines


def test_every_four_task_forward_graph(tmp_path: Path) -> None:
    """Compare all 64 edge sets with exhaustive path sums in one pinned call."""
    rows, paths, hours, deadlines = _small_graphs()
    status, report = _command(*_save(tmp_path, rows), "--all-items")
    assert status == 0 and report["hard_deadlines"] == len(deadlines) == 128
    observed = {row["id"]: row for row in report["items"]}
    assert len(observed) == 256
    totals = {path: sum(hours[node] for node in path) for path in paths}
    end = max(totals.values())
    assert report["duration_seconds"] == str(3600 * end)
    for number in hours:
        row = observed[f"ALPHA-{number}"]
        finish = max(cost for path, cost in totals.items() if path[-1] == number)
        through = {path: cost for path, cost in totals.items() if number in path}
        assert row["finish_seconds"] == str(3600 * finish)
        assert row["start_seconds"] == str(3600 * (finish - hours[number]))
        assert row["project_slack_seconds"] == str(3600 * (end - max(through.values())))
        limit = min(
            (
                (deadlines[p[-1]] - cost, f"ALPHA-{p[-1]}")
                for p, cost in through.items()
                if p[-1] in deadlines
            ),
            default=None,
        )
        assert row["limiting_deadline"] == (None if limit is None else limit[1])
        assert row["hard_slack_seconds"] == (None if limit is None else str(3600 * limit[0]))


def test_compact_timing_round_trip(tmp_path: Path) -> None:
    """Recover each ID in traversal order, even when the file has the reverse order."""
    tasks = [_task(1, 1), *(_task(i, 1, i - 1) for i in range(2, 25))]
    tasks[15]["due"] = {"at_utc": "2027-01-01T06:00:00Z", "hard": True}
    args = _save(tmp_path, tasks[::-1])
    status, full = _command(*args, "--item-id", "ALPHA-13")
    code, small = _command(*args, "--item-id", "ALPHA-13", "--compact-paths")
    assert code == status == 0
    assert full["longest_path"] == [row["id"] for row in tasks]
    assert full["tightest_hard_path"] == full["longest_path"][:16]
    assert small["path_positions"] == {
        "longest_path": list(range(24, 0, -1)),
        "tightest_hard_path": list(range(24, 8, -1)),
    }
    digest = rigor_canonical_digest(full)
    assert small["expanded_sha256"] == digest
    before = rigor_json(small)
    assert len(before.encode()) < len(rigor_json(full).encode())
    path = Path(args[2])
    restored = expand_timing(path, small, expected=args[4], expected_digest=digest)
    assert rigor_json(restored) == rigor_json(full)
    assert before == rigor_json(small)
    _check_changes(small, path, args[4], digest)
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="wrong revision"):
        expand_timing(path, small, expected=args[4], expected_digest=digest)


def _check_changes(report: Row, path: Path, pin: str, digest: str) -> None:
    paths = report["path_positions"]
    invalid: list[object] = [None, [True], [1.0], [0], [-1], [25], [1, 1], [1] * 25, [2, 1]]
    changes: list[Row] = [
        {"draft_only": 1},
        {"permitted_effects": ["claim"]},
        {"status": "review_required"},
        {"work_schema_sha256": "f" * 64},
        {"items": []},
        {"longest_path": []},
        {"path_positions": []},
        {"path_positions": {"longest_path": []}},
        {"path_positions": {**paths, "unknown": []}},
        *({"path_positions": {**paths, "longest_path": bad}} for bad in invalid),
    ]
    for change in changes:
        with pytest.raises(ValueError):
            expand_timing(path, {**report, **change}, expected=pin, expected_digest=digest)
    with pytest.raises(ValueError, match="wrong timing digest"):
        expand_timing(path, report, expected=pin, expected_digest="f" * 64)


def test_compact_request_keeps_a_short_report_intact(tmp_path: Path) -> None:
    """Use the full response when a digest and row numbers would take more bytes."""
    args = _save(tmp_path, [_task(1, 2)])
    code, report = _command(*args)
    assert code == 0
    assert _command(*args, "--compact-paths") == (0, report)
    assert (
        expand_timing(
            Path(args[2]), report, expected=args[4], expected_digest=rigor_canonical_digest(report)
        )
        == report
    )

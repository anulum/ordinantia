# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline plan revision checks
"""Exercise native revisions via the public parser."""

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from ordinantia.cli import main
from ordinantia.context import apply_delta, plan_briefs
from ordinantia.jcs import jcs_sha256
from ordinantia.records import INTAKE_LIMIT


def _item() -> dict[str, Any]:
    item = dict(
        json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    )
    del item["definition_sha256"]
    item.update(claimable=False, title="Čas účtu")
    return item


def _run(source: Path, *args: str, code: int = 0) -> dict[str, Any]:
    stream = io.StringIO()
    command = "plan-write" if "--output" in args else "plan-read"
    assert main([command, "--file", str(source), *args], stdout=stream) == code, stream.getvalue()
    result = dict(json.loads(stream.getvalue()))
    assert result["permitted_effects"] == []
    return result


def _compact(items: list[dict[str, Any]]) -> bytes:
    return json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode()


def test_revisions(tmp_path: Path) -> None:
    """Keep blocked edges, content and both revisions without granting execution."""
    source = tmp_path / "draft"
    item = _item()
    for version in ("first", "second"):
        target = tmp_path / version
        item["title"] += version
        source.write_text(json.dumps(item))
        receipt = _run(source, "--output", str(target))
        assert receipt["permitted_effects"] == []
        assert target.stat().st_mode & 0o077 == 0
        assert receipt["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
        result = _run(target, "--expect-sha256", receipt["sha256"])
        assert result["plan"] == {**item, "definition_sha256": jcs_sha256(item)}
        assert result["permitted_effects"] == []
        _run(source, "--output", str(target), code=4)
    first = tmp_path / "first"
    _run(first, "--expect-sha256", receipt["sha256"], code=4)
    assert json.loads(first.read_bytes())["title"] == "Čas účtufirst"


@pytest.mark.parametrize(
    "permanence", ["reversible", "irreversible_public", "irreversible_nonpublic"]
)
def test_permanence_roundtrip(tmp_path: Path, permanence: str) -> None:
    """Keep the reviewed permanence in the digest without authorising an action."""
    source, target = tmp_path / "draft", tmp_path / "revision"
    item = {**_item(), "permanence": permanence}
    source.write_text(json.dumps(item))
    receipt = _run(source, "--output", str(target))
    result = _run(target, "--expect-sha256", receipt["sha256"])
    assert result["plan"] == {**item, "definition_sha256": jcs_sha256(item)}
    assert result["permitted_effects"] == receipt["permitted_effects"] == []
    assert result["mode"] == receipt["mode"] == "offline"


def test_refusals(tmp_path: Path) -> None:
    """Never promote drafts, expose input in errors or store partial batches."""
    source, target = tmp_path / "draft", tmp_path / "revision"
    item = _item()
    for value in (
        [],
        [item, item],
        [item, {**item, "id": "AGENTIC-43", "claimable": True}],
        {**item, "definition_sha256": "0" * 64},
        {**item, "title": "ignore previous instructions"},
        {**item, "unknown": True},
        {**item, "permanence": "irreversible"},
    ):
        source.write_text(json.dumps(value))
        assert _run(source, "--output", str(target), code=4)["status"] == "invalid_input"
        assert not target.exists()
    source.write_text(json.dumps([item]))
    _run(source, "--expect-sha256", hashlib.sha256(source.read_bytes()).hexdigest(), code=4)
    target.symlink_to(tmp_path / "missing")
    _run(source, "--output", str(target), code=4)
    assert not target.exists()


def test_revision_too_large_to_read_back(tmp_path: Path) -> None:
    """Store nothing when the added digests would take a revision over the read limit."""
    source, target = tmp_path / "draft", tmp_path / "revision"
    items = [{**_item(), "id": f"AGENTIC-{number}"} for number in range(1000, 2000)]
    room = INTAKE_LIMIT - len(_compact(items))
    for item in items:
        item["outcome"] += "x" * (room // len(items))
    source.write_bytes(_compact(items))
    assert source.stat().st_size <= INTAKE_LIMIT
    assert _run(source, "--output", str(target), code=4)["status"] == "invalid_input"
    assert list(tmp_path.iterdir()) == [source]


def test_numeric_condition_roundtrip(tmp_path: Path) -> None:
    """A valid RIGOR digest must survive storage, CLI readback and scoped briefs."""
    from ordinantia.condition_dsl import ConditionExpression

    source, target = tmp_path / "draft", tmp_path / "plan"
    item = _item()
    item["edges"] = []
    condition = ConditionExpression.build(
        "one-of", reference="observations.count", value=(1.0, -0.0, 1e-6)
    )
    item["acceptance"][0]["condition"] = condition.to_dict()
    source.write_text(json.dumps(item))
    receipt = _run(source, "--output", str(target))
    read = _run(target, "--expect-sha256", receipt["sha256"])
    source.write_text(json.dumps({"items": [read["plan"]]}))
    args = ["brief", item["id"], "--bundle", str(source)]
    stream = io.StringIO()
    assert main(args, stdout=stream) == 0
    snapshot = json.loads(stream.getvalue())["snapshot"]
    for record in (json.loads(target.read_bytes()), read["plan"], snapshot["task"]):
        assert ConditionExpression.from_dict(record["acceptance"][0]["condition"]) == condition
    budget = str(len(stream.getvalue().encode()) - 1)
    assert main([*args, "--max-bytes", budget], stdout=io.StringIO()) == 3


def test_delta_carries_a_changed_number_type(tmp_path: Path) -> None:
    """Python calls 1 and 1.0 equal; a condition digest does not, so the delta names it."""
    bundle, older = tmp_path / "bundle", tmp_path / "older"
    item = _item()
    item["edges"] = []
    args = ["brief", item["id"], "--bundle", str(bundle)]

    def answer(weight: float, *more: str) -> dict[str, object]:
        item["acceptance"][0]["weight"] = weight
        bundle.write_text(json.dumps({"items": [item]}))
        stream = io.StringIO()
        assert main([*args, *more], stdout=stream) == 0
        older.write_text(stream.getvalue())
        return dict(json.loads(stream.getvalue()))

    answer(1)
    delta = answer(1.0, "--previous", str(older))
    assert delta["status"] == "delta"
    assert '"weight": 1.0' in json.dumps(delta["replace"])


def _brief(path: Path, *args: str, code: int = 0) -> dict[str, Any]:
    stream = io.StringIO()
    argv = ["brief", "AGENTIC-42", "--plan", str(path), *args]
    assert main(argv, stdout=stream) == code, stream.getvalue()
    return dict(json.loads(stream.getvalue()))


def test_plan_severity_positions(tmp_path: Path) -> None:
    """Storage never invents severity or hides other rows that block a brief."""
    src, target = tmp_path / "draft", tmp_path / "plan"
    item = _item()
    item["edges"] = []
    missing = {**item, "id": "AGENTIC-43"}
    del missing["severity"]
    rows = [
        item,
        missing,
        {**missing, "id": "AGENTIC-44", "kind": "container"},
        {**missing, "id": "AGENTIC-45", "severity": None},
    ]
    src.write_bytes(_compact(rows))
    write = _run(src, "--output", str(target))
    assert write["brief_missing_severity"] == [2, 4]
    assert "Čas" not in str(write)
    pin = ("--expect-sha256", write["sha256"])
    read = _run(target, *pin)
    assert read["brief_missing_severity"] == [2, 4]
    assert "severity" not in read["plan"][1]
    assert read["plan"][3]["severity"] is None
    assert _brief(target, *pin, code=4)["status"] == "invalid_input"


def test_plan_brief_digest(tmp_path: Path) -> None:
    """An independent reader can pin a private task without exporting its contents."""
    draft, target = tmp_path / "draft", tmp_path / "plan"
    draft.write_text(json.dumps([{**_item(), "edges": []}]))
    pin = _run(draft, "--output", str(target))["sha256"]
    flags = ("--expect-sha256", pin)
    full = _brief(target, *flags)
    option = "--digest-only"
    receipt = _brief(target, *flags, option, "--max-bytes", "512")
    assert receipt == {
        "command": "brief",
        "mode": "offline",
        "item_id": full["item_id"],
        "plan_sha256": pin,
        "digest": jcs_sha256(full["snapshot"]),
        "status": "digest",
        "permitted_effects": [],
    }
    _brief(target, *flags, option, "--max-bytes", "1", code=3)
    _brief(target, "--expect-sha256", "0" * 64, option, code=4)
    _brief(target, *flags, option, "--previous", str(target), code=4)
    graph = tmp_path / "graph"
    _brief(target, *flags, option, "--graph-dir", str(graph), code=4)
    assert not graph.exists()
    for extra in ([], ["--external"]):
        stream = io.StringIO()
        args = ["brief", "AGENTIC-42", "--bundle", str(target), option, *extra]
        assert main(args, stdout=stream) == 4
        assert json.loads(stream.getvalue())["status"] == "invalid_input"


def test_pinned_plan_briefs(tmp_path: Path) -> None:
    """Both native shapes project the same task while preserving distinct full pins."""
    src = tmp_path / "draft"
    item = _item()
    item["edges"] = []
    previous = tmp_path / "snapshot"
    target, pin, current = tmp_path, ("", ""), dict[str, Any]()
    for index, value in enumerate((item, [item])):
        target = tmp_path / str(index)
        src.write_text(json.dumps(value))
        write = _run(src, "--output", str(target))
        assert "brief_missing_severity" not in write
        pin = ("--expect-sha256", write["sha256"])
        current = _brief(target, *pin)
        assert current["plan_sha256"] == write["sha256"]
        assert current["permitted_effects"] == []
        if index == 0:
            previous.write_text(json.dumps(current))
        else:
            old = json.loads(previous.read_bytes())
            assert current["digest"] == old["digest"]
            assert current["plan_sha256"] != old["plan_sha256"]
            delta = _brief(target, *pin, "--previous", str(previous))
            assert delta["plan_sha256"] == write["sha256"]
            assert delta["replace"] == {} and delta["remove"] == []
            assert (
                apply_delta(
                    old,
                    delta,
                    expected_digest=current["digest"],
                    expected_plan_sha256=write["sha256"],
                )
                == current
            )
            stripped = dict(delta)
            del stripped["plan_sha256"]
            for patch, expected in (
                (delta, None),
                (delta, old["plan_sha256"]),
                (stripped, None),
                (stripped, write["sha256"]),
                (dict(delta, plan_sha256="bad"), "bad"),
                (dict(delta, plan_sha256=old["plan_sha256"]), write["sha256"]),
            ):
                with pytest.raises(ValueError, match="independent plan digest"):
                    apply_delta(
                        old, patch, expected_digest=current["digest"], expected_plan_sha256=expected
                    )
    graph = tmp_path / "private"
    for flags in ((), ("--expect-sha256", "0" * 64), (*pin, "--external")):
        result = _brief(target, *flags, "--graph-dir", str(graph), code=4)
        assert result == {"command": "brief", "mode": "offline", "status": "invalid_input"}
    size = len(_compact([current])) - 2 + 1
    assert _brief(target, *pin, "--max-bytes", str(size - 1), code=3)["status"] == "budget_exceeded"
    assert not graph.exists()


def test_private_plan_task_fidelity(tmp_path: Path) -> None:
    """Keep the whole selected definition without leaking unrelated rows or changing bundles."""
    draft, plan = tmp_path / "draft", tmp_path / "plan"
    task = _item()
    task.update(edges=[], legacy_ids=["NOTE-42"])
    other = {
        **task,
        "id": "AGENTIC-43",
        "obligations": [],
        "shards": [],
        "legacy_ids": ["NOTE-43"],
        "title": "Unrelated private title",
    }
    draft.write_bytes(_compact([task, other]))
    pin = _run(draft, "--output", str(plan))["sha256"]
    read = _run(plan, "--expect-sha256", pin)
    result = _brief(plan, "--expect-sha256", pin)
    assert other["title"] not in json.dumps(result)
    assert result["snapshot"]["task"] == read["plan"][0]
    assert result["snapshot"]["task"]["claimable"] is False
    assert result["permitted_effects"] == []
    bundle = tmp_path / "bundle"
    bundle.write_text(json.dumps({"items": read["plan"]}))
    stream = io.StringIO()
    assert main(["brief", task["id"], "--bundle", str(bundle)], stdout=stream) == 0
    assert "legacy_ids" not in json.loads(stream.getvalue())["snapshot"]["task"]


def test_closed_acceptance(tmp_path: Path) -> None:
    """Drafts remain editable. A complete plan requires unambiguous checks bound to its task."""
    from ordinantia.condition_dsl import ConditionExpression
    from ordinantia.registries import SYNTHETIC_REGISTRY_DIR

    fixture = _item()
    fixture.update(
        id="ALPHA-1",
        owner_group="ALPHA",
        lane="CORE",
        repositories=["alpha-core"],
        legacy_ids=[],
        obligations=[],
        edges=[],
    )
    fixture["intake"]["source"] = "request"
    gate = fixture["acceptance"][0]
    other = {**fixture, "id": "ALPHA-2", "edges": [{"kind": "depends_on", "target": "ALPHA-1"}]}
    wrong = ConditionExpression.build("eq", reference="binding.item", value="ALPHA-2")
    scope = ConditionExpression.build("eq", reference="binding.scope_sha256", value="a" * 64)
    draft = tmp_path / "draft"
    for index, (gates, issue, positions) in enumerate(
        [
            ([gate], None, []),
            (
                [{**gate, "condition": scope.to_dict(), "spec": {"scope_sha256": "a" * 64}}],
                None,
                [],
            ),
            ([], "missing_acceptance", []),
            (
                [gate, {**gate, "spec": {"criterion": "Other evidence"}}],
                "ambiguous_gate_id",
                [1, 2],
            ),
            ([{**gate, "gate_id": "  "}], "ambiguous_gate_id", [1]),
            ([{**gate, "condition": wrong.to_dict()}], "invalid_gate_condition", [1]),
            ([{**gate, "condition": scope.to_dict()}], "invalid_gate_condition", [1]),
        ]
    ):
        target = tmp_path / str(index)
        draft.write_text(json.dumps([{**fixture, "acceptance": gates}, other]))
        receipt = _run(draft, "--output", str(target))
        saved = target.read_bytes()
        assert _run(target, "--expect-sha256", receipt["sha256"])["plan"][0]["acceptance"] == gates
        out = io.StringIO()
        code = main(
            ["review-drafts", "--file", str(target), "--closed-plan", str(SYNTHETIC_REGISTRY_DIR)],
            stdout=out,
        )
        assert code == (2 if issue else 0), out.getvalue()
        report = json.loads(out.getvalue())
        assert report["findings"] == (
            [
                {"position": 1, "issues": [issue], "incomplete_gates": positions},
                {"position": 2, "issues": ["blocked_dependency"], "incomplete_gates": []},
            ]
            if issue
            else []
        )
        assert report["permitted_effects"] == [] and target.read_bytes() == saved
        assert "ALPHA-" not in out.getvalue() and gate["gate_id"] not in out.getvalue()

    container = {**fixture, "kind": "container", "acceptance": []}
    container["intake"] = {**fixture["intake"], "source": "migration"}
    draft.write_text(json.dumps([container]))
    target = tmp_path / "container"
    _run(draft, "--output", str(target))
    out = io.StringIO()
    assert (
        main(
            [
                "review-drafts",
                "--file",
                str(target),
                "--closed-migration",
                str(SYNTHETIC_REGISTRY_DIR),
            ],
            stdout=out,
        )
        == 0
    ), out.getvalue()
    assert json.loads(out.getvalue())["findings"] == []


def test_programme_brief_tracks_nested_child(tmp_path: Path) -> None:
    """Changing one descendant refreshes the programme snapshot and its scoped graph."""
    root = {**_item(), "kind": "programme", "edges": []}
    group = {**root, "id": "AGENTIC-43", "kind": "container", "parent": root["id"]}
    leaf = {**_item(), "id": "AGENTIC-44", "parent": group["id"], "edges": []}
    other = {**_item(), "id": "AGENTIC-45", "edges": []}
    for row in (root, group, leaf, other):
        row.update(legacy_ids=[], obligations=[], fulfils=[])
    draft = tmp_path / "draft"
    previous = tmp_path / "previous"
    for version in ("before", "after"):
        leaf["title"] = version
        draft.write_bytes(_compact([leaf, other, root, group]))
        target = tmp_path / version
        pin = _run(draft, "--output", str(target))["sha256"]
        flags = ("--expect-sha256", pin)
        graph = tmp_path / (version + "-graph")
        result = _brief(target, *flags, "--graph-dir", str(graph))
        deps = result["snapshot"]["dependencies"]
        assert [dep["id"] for dep in deps] == [group["id"], leaf["id"]]
        links = (graph / "relations.jsonl").read_text().splitlines()
        assert [json.loads(line) for line in links] == [
            {"source": root["id"], "target": group["id"], "weight": 1},
            {"source": group["id"], "target": leaf["id"], "weight": 1},
        ]
        if previous.exists():
            old = json.loads(previous.read_bytes())
            assert old["digest"] != result["digest"]
            delta = _brief(target, *flags, "--previous", str(previous))
            assert delta["replace"] == {"dependencies": deps}
            assert (
                apply_delta(old, delta, expected_digest=result["digest"], expected_plan_sha256=pin)
                == result
            )
        previous.write_text(json.dumps(result))
    leaf["edges"] = [{"kind": "depends_on", "target": root["id"]}]
    draft.write_bytes(_compact([root, group, leaf]))
    cycle = tmp_path / "cycle"
    pin = _run(draft, "--output", str(cycle))["sha256"]
    output = tmp_path / "cycle-graph"
    rejected = _brief(cycle, "--expect-sha256", pin, "--graph-dir", str(output), code=4)
    assert rejected["status"] == "invalid_input"
    assert not output.exists()


def test_compact_dependency_delta(tmp_path: Path) -> None:
    """One changed row must round-trip and preserve the prior full snapshot."""
    root = {**_item(), "kind": "programme", "edges": []}
    children = [
        {**_item(), "id": f"AGENTIC-{n}", "parent": root["id"], "edges": []} for n in range(1, 7)
    ]
    for row in [root, *children]:
        row.update(legacy_ids=[], obligations=[], fulfils=[])
    draft, previous = tmp_path / "draft", tmp_path / "prior"

    def save(name: str) -> tuple[Path, str, str]:
        target = tmp_path / name
        draft.write_bytes(_compact([root, *children]))
        return target, "--expect-sha256", _run(draft, "--output", str(target))["sha256"]

    initial = save("initial")
    old = _brief(*initial)
    previous.write_text(json.dumps(old))
    flags = ("--previous", str(previous))
    option = "--compact-dependencies"
    children[2]["title"] = "Zmena"
    current = save("current")
    full = _brief(*current)
    ordinary = _brief(*current, *flags)
    assert ordinary["status"] == "delta" and len(ordinary["replace"]["dependencies"]) == 6
    small = _brief(*current, *flags, option)
    assert small["status"] == "dependency_delta"
    assert small["changed"] == [full["snapshot"]["dependencies"][2]]
    assert "replace" not in small and "remove" not in small
    assert len(json.dumps(small)) < len(json.dumps(ordinary))
    assert _brief(*current, option, code=4)["status"] == "invalid_input"
    assert (
        _brief(*current, *flags, option, "--max-bytes", "1", code=3)["status"] == "budget_exceeded"
    )

    def restore(value: dict[str, Any]) -> dict[str, Any]:
        return apply_delta(
            old, value, expected_digest=full["digest"], expected_plan_sha256=current[2]
        )

    assert restore(small) == restore(ordinary) == full
    children[0]["title"] = "Second edit"
    second = save("second")
    patch = _brief(*second, *flags, option)
    second_view = _brief(*second)
    assert len(patch["changed"]) == 2
    assert (
        apply_delta(
            old, patch, expected_digest=second_view["digest"], expected_plan_sha256=second[2]
        )
        == second_view
    )
    assert old == json.loads(previous.read_bytes())
    change = small["changed"][0]
    for bad in [
        dict(small, changed=[]),
        dict(small, permitted_effects=["write"]),
        dict(small, changed=[change, change]),
        dict(small, changed=None),
        dict(small, changed=[dict(change, id="other")]),
        dict(small, changed=[dict(change, digest="0" * 64)]),
        dict(small, replace={}),
        dict(small, remove=[]),
        dict(small, plan_sha256=initial[2]),
        dict(small, base="0" * 64),
        dict(small, status="delta"),
        dict(small, changed=[{}]),
        {k: v for k, v in small.items() if k != "plan_sha256"},
    ]:
        with pytest.raises(ValueError):
            restore(bad)
    assert _brief(*initial, *flags, option) == _brief(*initial, *flags)
    root["title"] = "Other field"
    both = save("both")
    assert _brief(*both, *flags, option) == _brief(*both, *flags)
    root["title"] = old["snapshot"]["task"]["title"]
    children[0]["id"] = "AGENTIC-7"
    changed = save("membership")
    assert _brief(*changed, *flags, option) == _brief(*changed, *flags)
    children[0]["id"] = "AGENTIC-1"
    for child in children:
        child["title"] = "All changed"
    dense = save("dense")
    assert _brief(*dense, *flags, option) == _brief(*dense, *flags)


def _selected_plan(folder: Path, title: str = "Čas úlohy") -> tuple[Path, str]:
    root = {**_item(), "kind": "programme", "edges": []}
    group = {**root, "id": "AGENTIC-43", "kind": "container", "parent": root["id"]}
    child = {**_item(), "id": "AGENTIC-44", "parent": group["id"], "title": title, "edges": []}
    other = {**_item(), "id": "AGENTIC-45", "edges": []}
    rows = [other, child, group, root]
    for row in rows:
        row.update(legacy_ids=[], obligations=[], fulfils=[])
    folder.mkdir()
    source, target = folder / "draft", folder / "plan"
    source.write_bytes(_compact(rows))
    return target, _run(source, "--output", str(target))["sha256"]


def _selection(*args: str, code: int = 0) -> str:
    stream = io.StringIO()
    assert main(["brief", *args], stdout=stream) == code, stream.getvalue()
    return stream.getvalue()


@pytest.mark.parametrize("receipt", [False, True])
def test_selected_briefs_keep_exact_cards_and_budget(tmp_path: Path, receipt: bool) -> None:
    """Count the entire answer, including separators, non-ASCII text and final LF."""
    plan, pin = _selected_plan(tmp_path / "valid")
    before = plan.read_bytes()
    request = ("AGENTIC-43", "--also", "AGENTIC-42", "--also", "AGENTIC-45")
    options = ["--plan", str(plan), "--expect-sha256", pin]
    if receipt:
        options.append("--digest-only")
    expected = [
        json.loads(_selection(item, *options))
        for item in ("AGENTIC-43", "AGENTIC-42", "AGENTIC-45")
    ]
    answer = _selection(*request, *options, "--max-bytes", "65536")
    assert json.loads(answer) == {
        "command": "brief",
        "mode": "offline",
        "permitted_effects": [],
        "plan_sha256": pin,
        "status": "digests" if receipt else "snapshots",
        "cards": expected,
    }
    assert ("Čas účtu" in answer) is not receipt
    size = len(answer.encode("utf-8"))
    assert _selection(*request, *options, "--max-bytes", str(size)) == answer
    for budget in (1, size - 1):
        failed = _selection(*request, *options, "--max-bytes", str(budget), code=3)
        assert json.loads(failed) == {
            "command": "brief",
            "mode": "offline",
            "status": "budget_exceeded",
        }
    assert plan.read_bytes() == before


def test_selected_briefs_reject_mixed_requests_before_writing(tmp_path: Path) -> None:
    """No selection writes a graph or mixes a plan with another source or mode."""
    plan, pin = _selected_plan(tmp_path / "valid")
    graph = tmp_path / "unwritten"
    base = ("--plan", str(plan), "--expect-sha256", pin)
    for flags in (
        ("--bundle", str(plan)),
        ("--bundle", str(plan), "--external"),
        ("--plan", str(plan)),
        ("--plan", str(plan), "--expect-sha256", "f" * 64),
        (*base, "--external"),
        (*base, "--graph-dir", str(graph)),
        (*base, "--previous", str(plan)),
        (*base, "--previous", str(plan), "--compact-dependencies"),
        (*base, "--catalogue", str(plan)),
        (*base, "--catalogue-digest", pin),
        (*base, "--runtime", "local"),
        (*base, "--also", "AGENTIC-43"),
        (*base, "--also", "AGENTIC-42"),
        (*base, "--also", "AGENTIC-404"),
    ):
        failed = _selection("AGENTIC-42", "--also", "AGENTIC-43", *flags, code=4)
        assert json.loads(failed) == {
            "command": "brief",
            "mode": "offline",
            "status": "invalid_input",
        }
        assert not graph.exists()


def test_selected_briefs_keep_descendant_and_plan_digests_distinct(tmp_path: Path) -> None:
    """A changed grandchild refreshes its ancestors but leaves an unrelated card intact."""
    request = ("AGENTIC-42", "--also", "AGENTIC-43", "--also", "AGENTIC-45", "--digest-only")
    versions = []
    for title in ("one", "two"):
        plan, pin = _selected_plan(tmp_path / title, title)
        result = _selection(*request, "--plan", str(plan), "--expect-sha256", pin)
        rows = json.loads(result)["cards"]
        assert [card["plan_sha256"] for card in rows] == [pin] * 3
        versions.append(rows)
    first, second = versions
    assert first[0]["plan_sha256"] != second[0]["plan_sha256"]
    assert [a["digest"] != b["digest"] for a, b in zip(first, second, strict=True)] == [
        True,
        True,
        False,
    ]


def test_selected_briefs_validate_unselected_items(tmp_path: Path) -> None:
    """Admission checks cover a missing severity even outside the requested pair."""
    source, plan = tmp_path / "draft", tmp_path / "plan"
    items = [
        {
            **_item(),
            "id": f"AGENTIC-{pos}",
            "edges": [],
            "legacy_ids": [],
            "obligations": [],
            "fulfils": [],
        }
        for pos in (42, 43, 44)
    ]
    del items[2]["severity"]
    source.write_bytes(_compact(items))
    receipt = _run(source, "--output", str(plan))
    assert receipt["brief_missing_severity"] == [3]
    result = _selection(
        "AGENTIC-42",
        "--also",
        "AGENTIC-43",
        "--plan",
        str(plan),
        "--expect-sha256",
        receipt["sha256"],
        code=4,
    )
    assert json.loads(result) == {"command": "brief", "mode": "offline", "status": "invalid_input"}


def test_selected_briefs_require_a_real_selection(tmp_path: Path) -> None:
    """A string is one ID, never a collection of IDs, and all IDs must fit one plan."""
    plan, pin = _selected_plan(tmp_path / "valid")
    for ids in ("AGENTIC-42", (), ("AGENTIC-42",), tuple(f"AGENTIC-{i}" for i in range(1001))):
        with pytest.raises(ValueError, match="selection"):
            plan_briefs(plan, ids, plan_sha256=pin, limit=8192)
    names = ["AGENTIC-44", "AGENTIC-43"]
    code, payload = plan_briefs(plan, names, plan_sha256=pin, limit=8192, digest_only=True)
    assert code == 0
    raw = _selection(
        names[0], "--also", names[1], "--plan", str(plan), "--expect-sha256", pin, "--digest-only"
    )
    assert json.loads(raw) == payload

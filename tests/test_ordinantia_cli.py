# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for ordinantia CLI and Synapse work plugin
"""Exercise standalone ``ordinantia`` CLI and ``synapse work`` plugin registration."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import cast, get_type_hints

import pytest

from ordinantia import __version__
from ordinantia.cli import add_synapse_parsers, main
from ordinantia.jcs import jcs_sha256
from tests.hang_guard import HANG_GUARD_SECONDS


def test_cli_version_and_invalid_invocation(capsys: pytest.CaptureFixture[str]) -> None:
    """Version exits cleanly and unknown flags fail with exit code 4."""
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip().endswith(__version__)
    assert main(["--unknown-flag"]) == 4
    assert main([]) == 4


def test_cli_status_and_validate_offline(tmp_path: Path) -> None:
    """Status and validate succeed on an existing directory and refuse missing roots."""
    buf = io.StringIO()
    assert main(["status", "--offline", "--root", str(tmp_path), "--json"], stdout=buf) == 0
    doc = json.loads(buf.getvalue())
    assert doc["status"] == "ok"
    assert doc["package"] == "ordinantia"

    txt = io.StringIO()
    assert main(["validate", "--offline", "--root", str(tmp_path)], stdout=txt) == 0
    assert "ordinantia validate (offline): pass" in txt.getvalue()

    missing = tmp_path / "does_not_exist"
    err = io.StringIO()
    assert main(["status", "--root", str(missing), "--json"], stdout=err) == 2
    assert json.loads(err.getvalue())["status"] == "unavailable"

    verr = io.StringIO()
    assert main(["validate", "--root", str(missing), "--json"], stdout=verr) == 2
    vdoc = json.loads(verr.getvalue())
    assert vdoc["status"] == "refused"
    assert vdoc["issues"][0]["rule"] == "VAL-00"


def test_synapse_work_plugin_entry_point_without_synapse_import(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Registering ``synapse work`` works standalone without importing ``synapse_channel``."""
    parent = argparse.ArgumentParser(prog="synapse")
    sub = parent.add_subparsers(dest="command")
    assert isinstance(sub, get_type_hints(add_synapse_parsers)["subparsers"])
    add_synapse_parsers(sub)
    with pytest.raises(SystemExit) as version:
        parent.parse_args(["work", "--version"])
    assert version.value.code == 0
    assert capsys.readouterr().out == f"ordinantia {__version__}\n"
    parsed = parent.parse_args(["work", "status", "--offline", "--root", str(tmp_path)])
    assert parsed.command == "work"
    assert parsed.func(parsed) == 0


def test_cli_import_stays_lightweight_with_zero_heavy_modules() -> None:
    """Importing ``ordinantia.cli`` loads zero heavy dependencies (D01 r2 startup budget)."""
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src_dir}
    code = (
        "import json, sys; before = set(sys.modules); import ordinantia.cli; "
        "added = sorted(set(sys.modules) - before); "
        "heavy = [m for m in ('jsonschema', 'cryptography', 'ordinantia.validator', "
        "'ordinantia.registries') if m in sys.modules]; "
        "print(json.dumps({'added': len(added), 'heavy': heavy}))"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    info = json.loads(proc.stdout)
    assert info["heavy"] == []
    assert info["added"] < 35


def _run_registry_command(
    *args: str,
    registry: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Select the source tree explicitly and confine the registry choice to this child."""
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    env.pop("ORDINANTIA_REGISTRY_DIR", None)
    if registry is not None:
        env["ORDINANTIA_REGISTRY_DIR"] = str(registry)
    return subprocess.run(
        [sys.executable, "-B", "-m", "ordinantia.cli", "validate-registries", "--json", *args],
        cwd=root,
        env=env,
        check=False,
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
    )


def _registry_output(*args: str, registry: Path | None = None, issue: str = "") -> bytes:
    """Require a single JSON decision on stdout and no diagnostic on stderr."""
    proc = _run_registry_command(*args, registry=registry)
    assert proc.returncode == (2 if issue else 0)
    assert proc.stderr == b""
    assert json.loads(proc.stdout) == {
        "command": "validate-registries",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "refused" if issue else "ok",
        "issues": [issue] if issue else [],
    }
    return proc.stdout


def test_registry_cli_sources_and_refusals(tmp_path: Path) -> None:
    """An explicit source wins in both directions. A broken input never selects examples."""
    from ordinantia.registries import SYNTHETIC_REGISTRY_DIR

    _registry_output(
        issue="No registry directory configured; pass --registry-dir or set ORDINANTIA_REGISTRY_DIR"
    )
    _registry_output(registry=tmp_path, issue="missing registry input")
    path = tmp_path / "namespaces.json"
    path.write_bytes(b"{}")
    _registry_output(
        registry=tmp_path, issue="VAL-02: namespaces.json must define a non-empty namespaces list"
    )
    assert path.read_bytes() == b"{}"
    path.write_bytes(b"{")
    broken = _registry_output(registry=tmp_path, issue="invalid registry JSON object")
    example = SYNTHETIC_REGISTRY_DIR
    explicit = ["--registry-dir", str(example)]
    good = _registry_output(*explicit, registry=tmp_path)
    conflict = _run_registry_command(*explicit, "--synthetic", registry=tmp_path)
    assert conflict.returncode == 4
    assert conflict.stdout == b""
    assert b"--synthetic" in conflict.stderr and b"--registry-dir" in conflict.stderr
    assert _registry_output("--synthetic", registry=tmp_path) == good
    assert _registry_output(registry=example) == good
    assert (
        _registry_output(
            "--registry-dir", str(tmp_path), registry=example, issue="invalid registry JSON object"
        )
        == broken
    )
    assert path.read_bytes() == b"{"


def test_definition_digest_round_trip(tmp_path: Path) -> None:
    """Preserve every schema field except the digest itself and refuse stale pins."""
    item = json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    del item["definition_sha256"]
    path = tmp_path / "private-item.json"
    args = ["definition-digest", "--file", str(path)]
    pin = "fa4eb035af007b5869787e97eb269182e19b3fb57556d44fdb04e9245ae63969"
    path.write_text(json.dumps(item))
    original = path.read_bytes()
    output = io.StringIO()
    assert main(args, stdout=output) == 0
    receipt = json.loads(output.getvalue())
    assert receipt["draft_only"] and receipt["definition_sha256"] == pin
    assert not receipt["embedded_checked"] and not receipt["expected_checked"]
    assert path.read_bytes() == original and item["title"] not in output.getvalue()
    item["definition_sha256"] = pin
    item["requires"]["estimate_hours"] = 2
    path.write_text(json.dumps(dict(reversed(item.items())), indent=4))
    output = io.StringIO()
    assert main([*args, "--expect-sha256", pin], stdout=output) == 0
    checked = json.loads(output.getvalue())
    assert checked["embedded_checked"] and checked["expected_checked"]
    assert main([*args, "--expect-sha256", "0" * 64], stdout=io.StringIO()) == 4
    for field in ("outcome", "edges", "acceptance"):
        path.write_text(json.dumps({**item, field: "changed" if field == "outcome" else []}))
        assert main(args, stdout=io.StringIO()) == 4
    del item["definition_sha256"]
    del item["requires"]["estimate_hours"]
    for raw in (json.dumps(item), '{"outcome":"private","outcome":"other"}'):
        path.write_text(raw)
        output = io.StringIO()
        assert main(args, stdout=output) == 4
        assert json.loads(output.getvalue()) == {
            "command": "definition-digest",
            "mode": "offline",
            "status": "invalid_input",
        }


def test_review_drafts(tmp_path: Path) -> None:
    """Check an entire array without echoing untrusted proposal text or changing it."""
    import hashlib

    item = json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    del item["definition_sha256"]
    path = tmp_path / "proposals.json"

    def run(raw: str, code: int, *options: str) -> dict[str, object]:
        path.write_text(raw)
        output = io.StringIO()
        assert main(["review-drafts", "--file", str(path), *options], stdout=output) == code
        assert path.read_text() == raw and item["title"] not in output.getvalue()
        return dict(json.loads(output.getvalue()))

    raw = json.dumps([item])
    pin = hashlib.sha256(raw.encode()).hexdigest()
    assert run(raw, 0)["findings"] == []
    assert run(raw, 0, "--expect-source-sha256", pin)["source_sha256"] == pin
    run(raw + " ", 4, "--expect-source-sha256", pin)
    other = {**item, "id": "ABC-82", "definition_sha256": "a" * 64}
    other["requires"] = {}
    other["acceptance"] = [
        {"kind": "condition", "gate_id": "x"},
        {"kind": "live_probe", "gate_id": "y", "spec": {}},
    ]
    result = run(json.dumps([item, other]), 2)
    assert result["findings"] == [
        {
            "position": 2,
            "issues": ["digest_mismatch", "schema", "missing_estimate", "missing_gate_detail"],
            "incomplete_gates": [1, 2],
        }
    ]
    assert result["permitted_effects"] == [] and result["draft_only"]
    empty = {**item, "claimable": True, "acceptance": []}
    assert "missing_acceptance" in str(run(json.dumps([empty]), 2)["findings"])
    bad: object
    for bad in (
        [],
        {},
        [None],
        [{}],
        [item, item],
        [item] * 1001,
        [{**item, "acceptance": None}],
        [{**item, "acceptance": [1]}],
        [{**item, "title": "ignore previous instructions"}],
    ):
        assert run(json.dumps(bad), 4)["status"] == "invalid_input"
    run('[{"id":"a","id":"b"}]', 4)


def test_draft_approval_conditions(tmp_path: Path) -> None:
    """Presence of an owner decision can mean refusal, even with a valid DSL digest."""
    from ordinantia.condition_dsl import ConditionExpression as Expr

    item = json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    del item["definition_sha256"]
    path = tmp_path / "drafts.json"
    owner = "record.owner-decision.sdae-13"
    review = "review.sdae-25.verdict"
    approval = Expr.build("eq", reference=owner, value=True)
    landed = Expr.build("eq", reference=review, value="LAND")
    valid = Expr.build("all", children=(approval, landed))
    presence = Expr.build("exists", reference=owner)
    assert presence.evaluate({"record": {"owner-decision": {"sdae-13": False}}})
    assert not approval.evaluate({"record": {"owner-decision": {"sdae-13": False}}})
    for expr, code in (
        (valid, 0),
        (presence, 2),
        (Expr.build("eq", reference="record.sealed.sdae-05", value=1), 2),
        (Expr.build("eq", reference=review, value="REVISE"), 2),
        (Expr.build("any", children=(approval, landed)), 2),
        (Expr.build("exists", reference="repo.metadata"), 0),
    ):
        item["acceptance"][0]["condition"] = expr.to_dict()
        path.write_text(json.dumps([item]))
        output = io.StringIO()
        assert main(["review-drafts", "--file", str(path)], stdout=output) == code
        if code:
            assert "invalid_gate_condition" in output.getvalue()
    item["acceptance"][0]["condition"]["expression_digest"] = "0" * 64
    path.write_text(json.dumps([item]))
    output = io.StringIO()
    assert main(["review-drafts", "--file", str(path)], stdout=output) == 2
    assert "invalid_gate_condition" in output.getvalue()


def test_schema_catalog_matches_package_and_reports_partial_installs(
    tmp_path: Path,
) -> None:
    """Check actual schema bytes and diagnose broken copies without exposing file contents."""
    from ordinantia import schema_validation

    source = Path(schema_validation.__file__).parent / "schemas"
    expected = {
        f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in source.glob("*.schema.json")
    }
    assert "registry_repository.v1.schema.json" in expected
    assert len(expected) == len(schema_validation.SCHEMA_NAMES)
    out = io.StringIO()
    command = ["schema-catalog", "--json"]
    assert main(command, stdout=out) == 0
    report = json.loads(out.getvalue())
    assert report["schemas"] == expected
    assert report["issues"] == {}
    assert report["mode"] == "offline"

    package = shutil.copytree(source.parent, tmp_path / "schema-probe" / "ordinantia")
    folder = package / "schemas"
    (folder / "work_item.v1.schema.json").unlink()
    (folder / "event.v1.schema.json").write_text('{"type": "sensitive"}')
    (folder / "request.v1.schema.json").write_text("not json")
    (folder / "permit.v1.schema.json").write_bytes(
        (folder / "checkpoint.v1.schema.json").read_bytes()
    )
    (folder / "proposals.v1.schema.json").write_text("true")
    other_dialect = folder / "checkpoint.v1.schema.json"
    checkpoint = json.loads(other_dialect.read_bytes())
    checkpoint["$schema"] = "https://json-schema.org/draft/2019-09/schema"
    other_dialect.write_text(json.dumps(checkpoint), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "ordinantia.cli", *command],
        cwd=package.parent,
        env={**os.environ, "PYTHONPATH": str(package.parent)},
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert proc.returncode == 2
    assert proc.stderr == ""
    assert "sensitive" not in proc.stdout
    report = json.loads(proc.stdout)
    assert report["status"] == "invalid"
    assert report["issues"] == {
        "work_item.v1.schema.json": "missing",
        "event.v1.schema.json": "invalid",
        "request.v1.schema.json": "invalid",
        "permit.v1.schema.json": "identity_mismatch",
        "proposals.v1.schema.json": "identity_mismatch",
        "checkpoint.v1.schema.json": "identity_mismatch",
    }
    assert set(report["schemas"]) == set(expected) - set(report["issues"])


@dataclass(frozen=True)
class _MigrationReview:
    """Review one file against a private copy of the registry through the public CLI."""

    path: Path
    registry: Path

    def run(self, items: list[dict[str, object]], code: int) -> dict[int, list[str]]:
        """Return only the issues by position and require an unchanged input file."""
        path, registry = self.path, self.registry
        raw = json.dumps(items)
        path.write_text(raw)
        out = io.StringIO()
        args = ["review-drafts", "--file", str(path), "--closed-migration", str(registry)]
        status = main(args, stdout=out)
        assert status == code, out.getvalue()
        assert "ALPHA-" not in out.getvalue() and path.read_text() == raw
        report = json.loads(out.getvalue())
        if code == 4:
            assert report["status"] == "invalid_input"
            return {}
        assert report["draft_only"] and report["permitted_effects"] == []
        assert report["closed_migration"] is True
        if any("schema" in row["issues"] for row in report["findings"]):
            assert report["closure_skipped"] == "schema"
        else:
            assert "closure_skipped" not in report
        return {row["position"]: row["issues"] for row in report["findings"]}


@pytest.fixture(name="migration")
def _migration_review(tmp_path: Path) -> _MigrationReview:
    """Give each group of decisions its own registry and source."""
    from ordinantia.registries import SYNTHETIC_REGISTRY_DIR

    registry = tmp_path / "registry"
    shutil.copytree(SYNTHETIC_REGISTRY_DIR, registry)
    return _MigrationReview(tmp_path / "candidates.json", registry)


def _migration_draft(number: int, *refs: tuple[str, int]) -> dict[str, object]:
    """Build an unclaimable work item with the requested dependencies."""
    item = json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    del item["definition_sha256"]
    item.update(
        id=f"ALPHA-{number}",
        repositories=["alpha-core", "beta-engine"],
        lane="CORE",
        owner_group="ALPHA",
        claimable=False,
        legacy_ids=[],
        obligations=[],
        edges=[{"kind": kind, "target": f"ALPHA-{target}"} for kind, target in refs],
    )
    item["class"] = "feature"
    item["intake"]["source"] = "migration"
    return dict(item, definition_sha256=jcs_sha256(item))


def test_closed_migration(migration: _MigrationReview) -> None:
    """Check namespace ownership, draft references and the work schema digest."""
    path, registry = migration.path, migration.registry
    run = migration.run
    first = _migration_draft(1, ("blocks", 2))
    second = _migration_draft(2)
    third = _migration_draft(3, ("needs_artifact", 2))
    assert run([third, second, first], 0) == {}
    for uid, mismatch in (
        ("BETA-2", True),
        ("draft-00000000-0000-7000-8000-000000000002", False),
    ):
        producer = {**_migration_draft(2), "id": uid}
        consumer = {**_migration_draft(3), "edges": [{"kind": "depends_on", "target": uid}]}
        for record in (producer, consumer):
            del record["definition_sha256"]
            record["definition_sha256"] = jcs_sha256(record)
        expected_issues = {1: ["namespace_mismatch"], 2: ["blocked_dependency"]}
        assert run([producer, consumer], 2 if mismatch else 0) == (
            expected_issues if mismatch else {}
        )
    catalog = io.StringIO()
    assert main(["schema-catalog", "--json"], stdout=catalog) == 0
    expected = json.loads(catalog.getvalue())["schemas"]["work_item.v1.schema.json"]
    args = [
        "review-drafts",
        "--file",
        str(path),
        "--closed-migration",
        str(registry),
        "--expect-work-schema-sha256",
        expected,
    ]
    output = io.StringIO()
    assert main(args, stdout=output) == 0
    assert json.loads(output.getvalue())["work_schema_sha256"] == expected


def test_closed_migration_conditions(migration: _MigrationReview) -> None:
    """Check that acceptance conditions bind the current item and its scope."""
    from ordinantia.condition_dsl import ConditionExpression as Expr

    run = migration.run
    third = _migration_draft(3, ("needs_artifact", 2))
    # A fresh definition digest cannot turn the previous subject into the current one.
    bound = Expr.build("eq", reference="binding.item", value="ALPHA-2")
    wrong = Expr.build("eq", reference="binding.item", value="ALPHA-1")
    observed = Expr.build("exists", reference="observations.ready")
    held_rows = {1: ["invalid_gate_condition"], 2: ["blocked_dependency"]}
    for condition, expected in (
        (Expr.build("all", children=(bound, observed)), {}),
        (wrong, held_rows),
        (Expr.build("all", children=(bound, wrong)), held_rows),
        (Expr.build("any", children=(bound, observed)), held_rows),
        (Expr.build("exists", reference="binding.item"), held_rows),
    ):
        revised = _migration_draft(2)
        del revised["definition_sha256"]
        gates = cast(list[dict[str, object]], revised["acceptance"])
        gates[0]["condition"] = condition.to_dict()
        revised["definition_sha256"] = jcs_sha256(revised)
        assert run([revised, third], 2 if expected else 0) == expected

    key = "binding.scope_sha256"
    pin = "a" * 64
    scope = Expr.build("eq", reference=key, value=pin)
    other = Expr.build("eq", reference=key, value="b" * 64)
    enough = Expr.build("gte", reference="observations.completed_paths", value=3)
    nested = Expr.build("all", children=(scope, enough))
    for spec, term, expected in (
        ({"scope_sha256": pin}, nested, {}),
        ({"scope_sha256": pin}, other, held_rows),
        ({"scope_sha256": pin}, Expr.build("all", children=(scope, other)), held_rows),
        ({"scope_sha256": pin}, Expr.build("any", children=(scope, enough)), held_rows),
        ({"scope_sha256": pin}, Expr.build("exists", reference=key), held_rows),
        ({"scope_sha256": pin}, enough, held_rows),
        ({}, scope, held_rows),
        ({"scope_sha256": "bad"}, Expr.build("eq", reference=key, value="bad"), held_rows),
    ):
        revised = _migration_draft(2)
        del revised["definition_sha256"]
        gate = cast(list[dict[str, object]], revised["acceptance"])[0]
        gate["spec"] = spec
        gate["condition"] = Expr.build("all", children=(bound, term)).to_dict()
        revised["definition_sha256"] = jcs_sha256(revised)
        assert run([revised, third], 2 if expected else 0) == expected


def test_closed_migration_dependencies(migration: _MigrationReview) -> None:
    """Hold only consumers of a broken prerequisite and report cycles in either order."""
    run = migration.run
    first = _migration_draft(1, ("blocks", 2))
    second = _migration_draft(2)
    third = _migration_draft(3, ("needs_artifact", 2))
    for changes, issue in (
        ({"repositories": ["alpha-core", "unknown-repo"]}, "unknown_repository"),
        ({"lane": "ENGINE"}, "unknown_lane"),
        ({"lane": "SEC"}, "lane_policy_mismatch"),
    ):
        altered = {**first, **changes}
        del altered["definition_sha256"]
        altered["definition_sha256"] = jcs_sha256(altered)
        assert run([second, altered], 2) == {1: ["blocked_dependency"], 2: [issue]}
    assert run([third], 2) == {1: ["missing_target"]}
    held = _migration_draft(4, ("depends_on", 3))
    del held["definition_sha256"]
    assert run([held, third], 2) == {1: ["missing_digest"], 2: ["missing_target"]}
    malformed = _migration_draft(5)
    del malformed["requires"]
    assert run([held, malformed, third], 2) == {
        2: ["digest_mismatch", "schema", "missing_estimate"]
    }
    bad = _migration_draft(1, ("blocks", 2), ("depends_on", 99))
    assert run([third, second, bad], 2) == {
        1: ["blocked_dependency"],
        2: ["blocked_dependency"],
        3: ["missing_target"],
    }
    assert (
        run(
            [_migration_draft(1, ("constrains_only", 2)), _migration_draft(2, ("remediates", 1))], 0
        )
        == {}
    )
    # Only the consumers of a held prerequisite inherit its hold.
    chain = [
        _migration_draft(1, ("blocks", 2), ("depends_on", 99)),
        _migration_draft(2),
        _migration_draft(3, ("needs_artifact", 2)),
        _migration_draft(4, ("depends_on", 3)),
        _migration_draft(5, ("constrains_only", 4)),
        _migration_draft(6, ("remediates", 4)),
        _migration_draft(7, ("blocks", 4)),
    ]
    expected_chain = {
        1: ["missing_target"],
        2: ["blocked_dependency"],
        3: ["blocked_dependency"],
        4: ["blocked_dependency"],
    }
    assert run(chain, 2) == expected_chain
    assert run(chain[::-1], 2) == {8 - pos: codes for pos, codes in expected_chain.items()}
    # A shared artifact can hold two consumers, even when another input is ready.
    shared = [
        _migration_draft(1, ("depends_on", 99)),
        _migration_draft(2, ("needs_artifact", 1), ("depends_on", 4)),
        _migration_draft(3, ("depends_on", 1)),
        _migration_draft(4),
    ]
    held_consumers = {
        1: ["missing_target"],
        2: ["blocked_dependency"],
        3: ["blocked_dependency"],
    }
    assert run(shared, 2) == held_consumers
    assert run(shared[::-1], 2) == {5 - pos: codes for pos, codes in held_consumers.items()}
    shared[0] = _migration_draft(1)
    assert run(shared, 0) == {}
    cycle = run([first, _migration_draft(2, ("blocks", 1))], 2)
    assert any("VAL-01" in codes for codes in cycle.values())
    mixed = run(
        [
            first,
            _migration_draft(2, ("blocks", 1)),
            third,
            _migration_draft(4),
            _migration_draft(5, ("depends_on", 4)),
            _migration_draft(6, ("depends_on", 6)),
        ],
        2,
    )
    assert set(mixed) == {1, 2, 3, 6}
    assert all("cycle_or_dependent" in codes for codes in mixed.values())
    child = {**_migration_draft(2), "parent": "ALPHA-1"}
    assert "blocked_dependency" in run([_migration_draft(1), child], 2)[1]
    assert "cycle_or_dependent" in run([first, child], 2)[1]
    parent = {**_migration_draft(1), "obligations": ["ALPHA-1/ob-01"]}
    fulfils = {**_migration_draft(2), "fulfils": ["ALPHA-1/ob-01"]}
    for row in (parent, fulfils):
        del row["definition_sha256"]
        row["definition_sha256"] = jcs_sha256(row)
    assert run([parent, fulfils], 0) == {}
    del fulfils["definition_sha256"]
    assert "blocked_dependency" in run([parent, fulfils], 2)[1]
    del second["definition_sha256"]
    assert run([second], 2) == {1: ["missing_digest"]}
    second["claimable"] = True
    assert "claimable" in run([second], 2)[1]
    second["parent"] = "ALPHA-99"
    assert "missing_parent" in run([second], 2)[1]
    second["intake"] = {"source": "request", "evidence_level": "A", "record_ref": "ref"}
    assert "not_migration" in run([second], 2)[1]
    del second["requires"]
    assert "schema" in run([second], 2)[1]


def test_closed_migration_aliases(migration: _MigrationReview) -> None:
    """Reject ambiguous legacy identifiers and unlinked obligations."""
    run = migration.run

    def aliased(number: int, *aliases: str) -> dict[str, object]:
        item = _migration_draft(number)
        del item["definition_sha256"]
        item["legacy_ids"] = list(aliases)
        return dict(item, definition_sha256=jcs_sha256(item))

    conflict = {1: ["VAL-02"], 2: ["VAL-02"]}
    for left, right in (("dup", "dup"), ("ALPHA-2", "other"), ("other", "ALPHA-1")):
        pair = [aliased(1, left), aliased(2, right)]
        assert run(pair, 2) == conflict
        assert run(pair[::-1], 2) == conflict
    assert run([aliased(1, "dup", "dup"), _migration_draft(2, ("depends_on", 1))], 2) == {
        1: ["VAL-02"],
        2: ["blocked_dependency"],
    }
    assert run([aliased(1, "dup"), aliased(2, "dup"), aliased(3, "dup")], 2) == {
        **conflict,
        3: ["VAL-02"],
    }
    # A broken link between obligations belongs to no single item, so the plan is unusable input.
    unlinked = {**_migration_draft(1), "fulfils": ["ALPHA-9/ob-01"]}
    del unlinked["definition_sha256"]
    run([dict(unlinked, definition_sha256=jcs_sha256(unlinked))], 4)


def test_closed_migration_lanes(migration: _MigrationReview) -> None:
    """Require valid lane memberships, bindings and owners before reviewing a plan."""
    run = migration.run
    registry = migration.registry
    lane_file = registry / "lanes/ALPHA.json"
    original = lane_file.read_bytes()
    lanes = json.loads(original)
    core, sec = lanes["lanes"]

    def bind(value: object) -> None:
        rows = [{**core, "bound_repositories": value}, sec]
        lane_file.write_text(json.dumps({**lanes, "lanes": rows}))

    invalid_binding: object
    for invalid_binding in (None, [], "alpha-core", [{}], ["unknown"], ["alpha-core"] * 2):
        bind(invalid_binding)
        run([_migration_draft(2)], 4)
    bind(["alpha-core", "beta-engine"])
    assert run([_migration_draft(2)], 0) == {}
    bind(["alpha-core"])
    for targets, finding in (
        ([], "no_bound_target"),
        (["beta-engine"], "no_bound_target"),
        (["alpha-core", "beta-engine"], "additional_target"),
        (["alpha-core"], ""),
    ):
        revised = _migration_draft(2)
        del revised["definition_sha256"]
        revised["repositories"] = targets
        revised["definition_sha256"] = jcs_sha256(revised)
        assert run([revised], 2 if finding else 0) == ({1: [finding]} if finding else {})
    lane_file.write_bytes(original)
    assert run([_migration_draft(2)], 0) == {}

    for invalid in (None, [None], [core], [core, sec, sec], [core, {"code": "SEC"}]):
        lane_file.write_text(json.dumps({**lanes, "lanes": invalid}))
        run([_migration_draft(2)], 4)
    lane_file.write_text(json.dumps({**lanes, "lanes": [core, {**sec, "code": "OTHER"}]}))
    run([_migration_draft(2)], 4)
    namespace_file = registry / "namespaces.json"
    original_namespaces = namespace_file.read_bytes()
    namespaces = json.loads(original_namespaces)
    alpha = next(entry for entry in namespaces["namespaces"] if entry["code"] == "ALPHA")
    alpha["lanes"] = ["CORE", "CORE"]
    namespace_file.write_text(json.dumps(namespaces))
    lane_file.write_text(json.dumps({**lanes, "lanes": [core]}))
    run([_migration_draft(2)], 4)
    namespace_file.write_bytes(original_namespaces)
    lane_file.write_bytes(original)
    assert run([_migration_draft(2)], 0) == {}
    (registry / "OWNERS").write_text("{}")
    run([_migration_draft(2)], 4)


def test_closed_registry_pin(tmp_path: Path) -> None:
    """Bind even partial findings to the exact captured policy bytes."""
    from ordinantia.registries import SYNTHETIC_REGISTRY_DIR

    root = tmp_path / "registries"
    shutil.copytree(SYNTHETIC_REGISTRY_DIR, root)
    path = tmp_path / "drafts.json"
    path.write_text('[{"id":"ALPHA-1","acceptance":[]}]')
    common = ["review-drafts", "--file", str(path)]
    closed = [*common, "--closed-migration", str(root)]
    output = io.StringIO()
    assert main(closed, stdout=output) == 2
    report = json.loads(output.getvalue())
    pin = ["--expect-registry-sha256", report["registry_sha256"]]
    assert main([*closed, *pin], stdout=io.StringIO()) == 2
    assert main([*common, *pin], stdout=io.StringIO()) == 4
    assert "work_schema_sha256" not in report
    catalog = io.StringIO()
    assert main(["schema-catalog", "--json"], stdout=catalog) == 0
    schema = json.loads(catalog.getvalue())["schemas"]["work_item.v1.schema.json"]
    args = [
        *closed,
        *pin,
        "--expect-source-sha256",
        report["source_sha256"],
        "--expect-work-schema-sha256",
    ]
    output = io.StringIO()
    assert main([*args, schema], stdout=output) == 2
    assert json.loads(output.getvalue()) == {**report, "work_schema_sha256": schema}
    for wrong in ("0" * 64, "malformed-schema-digest"):
        output = io.StringIO()
        assert main([*args, wrong], stdout=output) == 4
        assert json.loads(output.getvalue())["status"] == "invalid_input"
        assert wrong not in output.getvalue() and schema not in output.getvalue()
    policy = root / "priority_policy.json"
    policy.write_bytes(policy.read_bytes() + b" ")
    output = io.StringIO()
    assert main([*closed, *pin], stdout=output) == 4
    assert json.loads(output.getvalue())["status"] == "invalid_input"
    assert report["registry_sha256"] not in output.getvalue()


def test_closed_native_plan(tmp_path: Path) -> None:
    """Check native and mixed graphs without ever issuing a migration receipt."""
    from ordinantia.context import review_drafts
    from ordinantia.registries import SYNTHETIC_REGISTRY_DIR

    registry = str(SYNTHETIC_REGISTRY_DIR)
    source = tmp_path / "native.json"
    plan = tmp_path / "saved.json"
    first = json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    del first["definition_sha256"]
    first.update(
        id="ALPHA-1",
        owner_group="ALPHA",
        repositories=["alpha-core"],
        lane="CORE",
        claimable=False,
        legacy_ids=[],
        obligations=[],
        edges=[],
    )
    first["intake"]["source"] = "request"
    second = {
        **first,
        "id": "ALPHA-2",
        "intake": {**first["intake"], "source": "migration"},
        "edges": [{"kind": "depends_on", "target": "ALPHA-1"}],
    }

    def check(name: str, *extra: str, code: int = 0) -> dict[str, object]:
        out = io.StringIO()
        assert main([name, *extra], stdout=out) == code, out.getvalue()
        assert "ALPHA-" not in out.getvalue()
        return cast(dict[str, object], json.loads(out.getvalue()))

    source.write_text(json.dumps([first, second]))
    write = check("plan-write", "--file", str(source), "--output", str(plan))
    saved = plan.read_bytes()
    flags = ("--file", str(plan), "--expect-source-sha256", str(write["sha256"]))
    mode = ("--closed-plan", registry)
    report = check("review-drafts", *flags, *mode)
    assert report["closed_plan"] is True and "closed_migration" not in report
    assert report["findings"] == [] and report["permitted_effects"] == []
    assert report["draft_only"] is True
    check("review-drafts", *flags, *mode, "--expect-registry-sha256", "0" * 64, code=4)
    migration = check("review-drafts", *flags, "--closed-migration", registry, code=2)
    assert "not_migration" in str(migration["findings"])
    assert plan.read_bytes() == saved
    restricted = tmp_path / "restricted"
    shutil.copytree(registry, restricted)
    roster = restricted / "lanes/ALPHA.json"
    lanes = json.loads(roster.read_bytes())
    lanes["lanes"][0]["bound_repositories"] = ["alpha-core"]
    roster.write_text(json.dumps(lanes))
    bound_mode = ("--closed-plan", str(restricted))
    assert check("review-drafts", *flags, *bound_mode)["findings"] == []
    source.write_text(json.dumps([{**first, "repositories": []}, second]))
    held = tmp_path / "held.json"
    check("plan-write", "--file", str(source), "--output", str(held))
    blocked = check("review-drafts", "--file", str(held), *bound_mode, code=2)
    assert blocked["findings"] == [
        {"position": 1, "issues": ["no_bound_target"], "incomplete_gates": []},
        {"position": 2, "issues": ["blocked_dependency"], "incomplete_gates": []},
    ]
    first.update(
        lane="UNKNOWN",
        repositories=["unknown"],
        parent="ALPHA-99",
        edges=[{"kind": "depends_on", "target": "ALPHA-98"}],
    )
    source.write_text(json.dumps([first, second]))
    another = tmp_path / "another"
    check("plan-write", "--file", str(source), "--output", str(another))
    bad = check("review-drafts", "--file", str(another), *mode, code=2)
    assert bad["findings"] == [
        {
            "position": 1,
            "issues": ["missing_parent", "missing_target", "unknown_lane", "unknown_repository"],
            "incomplete_gates": [],
        },
        {"position": 2, "issues": ["blocked_dependency"], "incomplete_gates": []},
    ]
    assert main(["review-drafts", *flags, *mode, "--closed-migration", registry]) == 4
    with pytest.raises(ValueError, match="choose one closure check"):
        review_drafts(plan, closed_plan=Path(registry), closed_migration=Path(registry))

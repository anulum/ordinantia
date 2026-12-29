# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for suppression-marker gate, pragma ledger and __main__ entrypoints
"""Exercise the suppression-marker gate, pragma ledger and command-line entry points."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

from check_suppression_markers import (
    LEDGER_REL_PATH,
    LEDGER_SCHEMA_VERSION,
    validate_suppression_markers,
)
from check_suppression_markers import main as markers_main
from ordinantia import __version__, cli
from tests.hang_guard import HANG_GUARD_SECONDS

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_ledger(root: Path, entries: list[object]) -> None:
    ledger = root / LEDGER_REL_PATH
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(
        json.dumps({"schema_version": LEDGER_SCHEMA_VERSION, "entries": entries}, indent=2) + "\n",
        encoding="utf-8",
    )


def test_real_repository_has_zero_suppression_markers() -> None:
    """The live ORDINANTIA tree passes the suppression-marker gate with zero exclusions."""
    issues, justified = validate_suppression_markers(REPO_ROOT)
    assert issues == ()
    assert justified == 0

    out_json = io.StringIO()
    assert markers_main(["--root", str(REPO_ROOT), "--json"], stdout=out_json) == 0
    payload = json.loads(out_json.getvalue())
    assert payload["status"] == "pass"
    assert payload["justified_pragma_count"] == 0

    out_txt = io.StringIO()
    assert markers_main(["--root", str(REPO_ROOT)], stdout=out_txt) == 0
    assert "pass (justified_exclusions=0)" in out_txt.getvalue()
    assert markers_main(["--help"], stdout=io.StringIO()) == 0
    assert markers_main(["--unknown-flag"], stdout=io.StringIO()) == 4


def test_suppression_marker_gate_enforces_ledger_and_rejects_forbidden_markers(
    tmp_path: Path,
) -> None:
    """Reject missing/broken ledgers, forbidden markers, unledgered and stale exclusions."""
    # Missing ledger
    issues, count = validate_suppression_markers(tmp_path)
    assert [i.code for i in issues] == ["missing_pragma_ledger"]
    assert count == 0

    # Invalid JSON ledger
    ledger_path = tmp_path / LEDGER_REL_PATH
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text("{not-json", encoding="utf-8")
    issues, _ = validate_suppression_markers(tmp_path)
    assert [i.code for i in issues] == ["invalid_pragma_ledger_json"]

    # Wrong schema version
    ledger_path.write_text(json.dumps({"schema_version": "wrong", "entries": []}), encoding="utf-8")
    issues, _ = validate_suppression_markers(tmp_path)
    assert [i.code for i in issues] == ["invalid_pragma_ledger_schema"]

    # Non-list entries
    ledger_path.write_text(
        json.dumps({"schema_version": LEDGER_SCHEMA_VERSION, "entries": {}}),
        encoding="utf-8",
    )
    issues, _ = validate_suppression_markers(tmp_path)
    assert [i.code for i in issues] == ["invalid_pragma_ledger_entries"]

    # Malformed ledger items (non-dict and empty reason) + stale valid entry
    _write_ledger(
        tmp_path,
        [
            "not-a-dict",
            {"path": "src/a.py", "match_substring": "if TYPE_CHECKING:", "reason": "  "},
            {
                "path": "src/missing.py",
                "match_substring": "if TYPE_CHECKING:",
                "reason": "type-only",
            },
        ],
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "__pycache__").mkdir()
    # Ignored cache file containing a synthetic forbidden comment
    tok_lint_supp = "#" + " no" + "qa: E501"
    (tmp_path / "src" / "__pycache__" / "ignored.py").write_text(
        f"x = 1  {tok_lint_supp}\n",
        encoding="utf-8",
    )
    issues, _ = validate_suppression_markers(tmp_path)
    codes = {i.code for i in issues}
    assert {"invalid_ledger_entry", "stale_ledger_entry"} <= codes

    # Ledgered justified coverage exclusion passes; unledgered exclusion & forbidden markers fail
    tok_pragma = "#" + " prag" + "ma: no cover"
    tok_type_ign = "#" + " type: ig" + "nore[arg-type]"
    tok_skip = "pytest." + "skip('nope')"
    _write_ledger(
        tmp_path,
        [
            {
                "path": "src/clean.py",
                "match_substring": "if TYPE_CHECKING:",
                "reason": "static typing branch unreachable at runtime",
            }
        ],
    )
    (tmp_path / "src" / "clean.py").write_text(
        f"if TYPE_CHECKING:  {tok_pragma}\n    pass\n",
        encoding="utf-8",
    )
    issues_ok, count_ok = validate_suppression_markers(tmp_path)
    assert issues_ok == ()
    assert count_ok == 1

    (tmp_path / "src" / "bad.py").write_text(
        f"x = 1  {tok_lint_supp}\n"
        f"y = 2  {tok_type_ign}\n"
        f"z = {tok_skip}\n"
        f"if False:  {tok_pragma}\n    pass\n",
        encoding="utf-8",
    )
    issues_bad, _ = validate_suppression_markers(tmp_path)
    bad_codes = [i.code for i in issues_bad]
    assert bad_codes.count("forbidden_suppression_marker") == 3
    assert bad_codes.count("unledgered_coverage_exclusion") == 1
    out_ref = io.StringIO()
    assert markers_main(["--root", str(tmp_path), "--json"], stdout=out_ref) == 2
    assert json.loads(out_ref.getvalue())["status"] == "refused"


def _run_entrypoint(*arguments: str) -> str:
    """Run a local command in a fresh interpreter and return its successful output."""
    scoped = ("CI", "GITHUB_ACTIONS", "PYTHONPATH")
    original = tuple(os.environ.get(name) for name in scoped)
    env = os.environ.copy()
    # The local provenance check and preflight run without a CI base revision.
    env.pop("CI", None)
    env.pop("GITHUB_ACTIONS", None)
    env["PYTHONPATH"] = os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tools")))
    result = subprocess.run(
        [sys.executable, "-B", "-P", *arguments],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert result.returncode == 0, (arguments, result.stdout, result.stderr)
    assert result.stderr == ""
    assert tuple(os.environ.get(name) for name in scoped) == original
    return result.stdout


def test_all_tool_and_cli_main_entrypoints(tmp_path: Path) -> None:
    """Check the exit status and output of the seven repository gates and the offline CLI."""
    msg_file = tmp_path / "commit_msg.txt"
    msg_file.write_text(
        "feat(core): exercise main entrypoint\n\n"
        "Body line explaining why.\n\n"
        "Seat: 02932bb4\n"
        "Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)\n",
        encoding="utf-8",
    )
    root = ("--root", str(REPO_ROOT))
    tool_invocations = (
        ("tools/check_api_breaks.py", (*root, "--base", "HEAD"), "api_breaks: pass"),
        ("tools/check_commit_message.py", (str(msg_file),), "commit_message: pass"),
        ("tools/check_repository_metadata.py", root, "repository_metadata: pass"),
        ("tools/check_source_provenance.py", root, "source_provenance: pass"),
        ("tools/check_workflow_policy.py", root, "workflow_policy: pass"),
        (
            "tools/check_suppression_markers.py",
            root,
            "suppression_markers: pass (justified_exclusions=0)",
        ),
        ("tools/preflight.py", root, "preflight: pass"),
    )
    for rel_script, argv, expected in tool_invocations:
        output = _run_entrypoint(str(REPO_ROOT / rel_script), *argv)
        assert output == expected + "\n"

    status_args = ("status", *root, "--json")
    direct = io.StringIO()
    assert cli.main(status_args, stdout=direct) == 0
    status = _run_entrypoint("-m", "ordinantia.cli", *status_args)
    assert status == direct.getvalue()
    assert json.loads(status) == {
        "command": "status",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "root": str(REPO_ROOT),
        "status": "ok",
    }

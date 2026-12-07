# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for Tier 0 v2 repository gates
"""Exercise metadata, provenance, workflow, commit-message and preflight gates at 100% coverage."""

from __future__ import annotations

import io
import json
import shutil
from pathlib import Path

from check_commit_message import AUTHORSHIP
from check_commit_message import main as commit_main
from check_repository_metadata import main as meta_main
from check_repository_metadata import validate_repository_metadata
from check_source_provenance import main as prov_main
from check_source_provenance import validate_source_provenance
from check_workflow_policy import main as wf_main
from check_workflow_policy import validate_workflow_policy
from preflight import main as preflight_main

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(
        REPO_ROOT,
        dest,
        ignore=shutil.ignore_patterns(".git", ".venv", ".tool-cache", "__pycache__", ".*_cache"),
    )
    return dest


def test_all_gates_pass_on_live_ordinantia_checkout() -> None:
    """Every Tier 0 v2 local gate passes on the repository checkout."""
    assert validate_repository_metadata(REPO_ROOT) == ()
    assert validate_source_provenance(REPO_ROOT) == ()
    assert validate_workflow_policy(REPO_ROOT) == ()

    for fn in (meta_main, prov_main, wf_main, preflight_main):
        out_json = io.StringIO()
        assert fn(["--root", str(REPO_ROOT), "--json"], stdout=out_json) == 0
        assert json.loads(out_json.getvalue())["status"] == "pass"
        out_txt = io.StringIO()
        assert fn(["--root", str(REPO_ROOT)], stdout=out_txt) == 0
        assert "pass" in out_txt.getvalue()
        assert fn(["--help"]) == 0
        assert fn(["--bad-flag"]) == 4


def test_metadata_gate_catches_each_drift_mode(tmp_path: Path) -> None:
    """Metadata gate refuses missing files, forbidden files, bad JSON/TOML and drift."""
    repo = _copy_repo(tmp_path)
    (repo / "AGENTS.md").write_text("# forbidden\n", encoding="utf-8")
    (repo / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (repo / "CITATION.cff").write_text("license: MIT\nversion: 9.9.9\n", encoding="utf-8")
    (repo / "codemeta.json").write_text(
        json.dumps(
            {"license": "MIT", "version": "9.9.9", "codeRepository": "https://example.invalid"}
        ),
        encoding="utf-8",
    )
    (repo / ".zenodo.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
    (repo / "repository-domain.json").write_text("[1, 2]", encoding="utf-8")
    (repo / "schemas/repository-domain.schema.json").write_text('{"x": NaN}', encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "other"\nlicense = "MIT"\n',
        encoding="utf-8",
    )
    (repo / "MAINTAINERS.md").unlink()
    codes = {i.code for i in validate_repository_metadata(repo)}
    assert {
        "missing_required_path",
        "forbidden_path_present",
        "wrong_project_name",
        "missing_version",
        "wrong_licence",
        "missing_requires_python",
        "missing_license_files",
        "wrong_licence_text",
        "wrong_repository_url",
        "invalid_json",
        "json_not_object",
        "invalid_schema",
    } <= codes

    # Also test invalid TOML, missing [project], version mismatch and descriptor mismatch
    repo2 = _copy_repo(tmp_path / "r2")
    (repo2 / "pyproject.toml").write_text("not valid = [toml", encoding="utf-8")
    assert any(i.code == "invalid_toml" for i in validate_repository_metadata(repo2))

    (repo2 / "pyproject.toml").write_text("[tool.ruff]\nline-length = 100\n", encoding="utf-8")
    assert any(i.code == "missing_project_table" for i in validate_repository_metadata(repo2))

    repo3 = _copy_repo(tmp_path / "r3")
    dom = json.loads((repo3 / "repository-domain.json").read_text(encoding="utf-8"))
    dom["owner_group"] = "WRONG"
    (repo3 / "repository-domain.json").write_text(json.dumps(dom), encoding="utf-8")
    (repo3 / "CITATION.cff").write_text(
        "license: AGPL-3.0-or-later\nversion: 9.9.9\n", encoding="utf-8"
    )
    (repo3 / ".zenodo.json").write_text(
        json.dumps({"license": "AGPL-3.0-or-later", "version": "9.9.9"}), encoding="utf-8"
    )
    codes3 = {i.code for i in validate_repository_metadata(repo3)}
    assert "descriptor_mismatch" in codes3
    assert "version_mismatch" in codes3
    assert meta_main(["--root", str(repo3)], stdout=io.StringIO()) == 2
    assert preflight_main(["--root", str(repo3)], stdout=io.StringIO()) == 2


def test_source_provenance_gate_catches_missing_headers_and_leaks(tmp_path: Path) -> None:
    """Provenance gate flags bad headers, binary non-UTF8 text and forbidden public text."""
    repo = _copy_repo(tmp_path)
    (repo / "src/ordinantia/bad.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "docs/bad.md").write_text("# No header\nSee .coordination/secret\n", encoding="utf-8")
    (repo / "docs/binary.txt").write_bytes(b"\xff\xfe\x00")
    codes = {i.code for i in validate_source_provenance(repo)}
    assert {
        "missing_hash_header",
        "missing_html_header",
        "forbidden_public_text",
        "unreadable_text",
    } <= codes
    assert prov_main(["--root", str(repo)], stdout=io.StringIO()) == 2


def test_workflow_policy_gate_catches_missing_extra_write_timeout_and_unpinned(
    tmp_path: Path,
) -> None:
    """Workflow gate refuses bad dirs, write permissions, timeouts and unpinned uses."""
    empty = tmp_path / "no_wf"
    empty.mkdir()
    assert validate_workflow_policy(empty)[0].code == "missing_workflow_dir"

    repo = _copy_repo(tmp_path)
    (repo / ".github/workflows/sbom.yml").unlink()
    (repo / ".github/workflows/release.yml").write_text("name: bad\n", encoding="utf-8")
    (repo / ".github/workflows/ci.yml").write_text(
        (
            "permissions:\n  contents: write\njobs:\n  j:\n"
            "    timeout-minutes: 99\n    steps:\n      - uses: actions/checkout@v4\n"
        ),
        encoding="utf-8",
    )
    codes = {i.code for i in validate_workflow_policy(repo)}
    assert {
        "missing_required_workflow",
        "unapproved_workflow",
        "permissions_not_read_only",
        "timeout_unbounded",
        "unpinned_action",
    } <= codes
    assert wf_main(["--root", str(repo)], stdout=io.StringIO()) == 2


def test_commit_message_gate_validates_conventional_subject_and_uwg_trailers(
    tmp_path: Path,
) -> None:
    """Commit message gate enforces Conventional Commits, vendor ban and locked trailer order."""
    ok = tmp_path / "ok.txt"
    ok.write_text(
        f"feat(cli): add offline status\n\nWork-Item: AGENTIC-1\n"
        f"Hooks-Verified: pre-commit sha256:0123456789abcdef\nSeat: 02932bb4\n{AUTHORSHIP}\n",
        encoding="utf-8",
    )
    assert commit_main([str(ok)], stdout=io.StringIO()) == 0
    assert commit_main([], stdout=io.StringIO()) == 4
    assert commit_main([str(tmp_path / "missing.txt")], stdout=io.StringIO()) == 3

    bad1 = tmp_path / "bad1.txt"
    bad1.write_text("not conventional and " + "x" * 60 + "\nclaude\n", encoding="utf-8")
    out1 = io.StringIO()
    assert commit_main([str(bad1)], stdout=out1) == 2
    assert "Conventional Commits" in out1.getvalue()
    assert "72 characters" in out1.getvalue()
    assert "vendors or models" in out1.getvalue()

    bad2 = tmp_path / "bad2.txt"
    bad2.write_text(
        (
            "fix: bad trailers\n\nWork-Item: bad\nHooks-Verified: nope\n\n"
            f"Seat: 02932bb4\n{AUTHORSHIP}\n"
        ),
        encoding="utf-8",
    )
    out2 = io.StringIO()
    assert commit_main([str(bad2)], stdout=out2) == 2
    assert "malformed Work-Item" in out2.getvalue()
    assert "malformed or repeated Hooks-Verified" in out2.getvalue()
    assert "locked UWG v0.4 order" in out2.getvalue()


def test_metadata_gate_handles_absent_manifest_files(tmp_path: Path) -> None:
    """Metadata gate still completes cleanly when pyproject, LICENSE and CITATION are absent."""
    empty = tmp_path / "empty"
    empty.mkdir()
    codes = {i.code for i in validate_repository_metadata(empty)}
    assert "missing_required_path" in codes

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for repository gates
"""Exercise metadata, provenance, workflow, commit-message and preflight gates at 100% coverage."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tomllib
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from coverage import Coverage, CoverageData
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from check_api_breaks import check_api_breaks
from check_api_breaks import main as api_main
from check_commit_message import AUTHORSHIP
from check_commit_message import main as commit_main
from check_repository_metadata import main as meta_main
from check_repository_metadata import validate_repository_metadata
from check_source_provenance import (
    current_spdx_end_year,
    validate_source_provenance,
)
from check_source_provenance import main as prov_main
from check_workflow_policy import main as wf_main
from check_workflow_policy import validate_workflow_policy
from normalize_wheel import normalize
from ordinantia import __version__
from preflight import main as preflight_main
from preflight import run_preflight
from tests.hang_guard import HANG_GUARD_SECONDS

REPO_ROOT = Path(__file__).resolve().parents[1]


def _copy_repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(
        REPO_ROOT,
        dest,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", ".tool-cache", "__pycache__", ".*_cache", ".hypothesis"
        ),
    )
    return dest


def test_provenance_reads_only_what_git_can_publish(tmp_path: Path) -> None:
    """A private note is left out while Git ignores it, and refused once it is tracked."""
    note = tmp_path / "docs/internal/TODO.md"
    note.parent.mkdir(parents=True)
    note.write_text("See /home/anulum for the open rows.\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("/docs/internal/\n", encoding="utf-8")
    found = [
        ("docs/internal/TODO.md", "missing_html_header"),
        ("docs/internal/TODO.md", "forbidden_public_text"),
    ]

    # Without Git nothing says that the note is private.
    assert [(i.path, i.code) for i in validate_source_provenance(tmp_path, env={})] == found

    subprocess.run(["git", "-C", str(tmp_path), "init", "-q", "-b", "main"], check=True)
    assert validate_source_provenance(tmp_path, env={}) == ()

    subprocess.run(["git", "-C", str(tmp_path), "add", "-f", "docs/internal/TODO.md"], check=True)
    assert [(i.path, i.code) for i in validate_source_provenance(tmp_path, env={})] == found


def test_scorecard_follows_pushes_to_main_alone() -> None:
    """The action fails on a push to another branch, such as one of Dependabot."""
    workflow = REPO_ROOT / ".github/workflows/scorecard.yml"
    policy = yaml.safe_load(workflow.read_text())
    assert policy["on"]["push"] == {"branches": ["main"]}
    assert policy["on"]["pull_request"] == {}


def test_security_audit_installs_tools_and_blocks_on_every_lock() -> None:
    """Keep all dependency inventories and independent scanners blocking on each change."""
    workflow = REPO_ROOT / ".github/workflows/security-audit.yml"
    policy = yaml.safe_load(workflow.read_text())
    assert policy["on"]["push"] == policy["on"]["pull_request"] == {}
    job = policy["jobs"]["audit"]
    assert not job.get("continue-on-error") and "if" not in job
    steps = job["steps"]
    assert all(not step.get("continue-on-error") for step in steps)
    install = next(step for step in steps if step.get("id") == "tools")
    assert "--require-hashes -r requirements-dev.txt" in install["run"]
    assert "sha256sum --check --strict" in install["run"]
    scans = steps[steps.index(install) + 1 :]
    assert "if" not in scans[0]
    assert (
        scans[0]["run"].strip()
        == "osv-scanner scan --lockfile=pylock.toml --lockfile=requirements-dev.txt "
        "--lockfile=.github/web-checks/package-lock.json"
    )
    assert {step["run"].strip() for step in scans[1:]} == {
        "bandit -r src tools -q",
        "osemgrep scan --experimental --metrics off --config p/default "
        "--config p/python --config p/security-audit --error --jobs 2 src tools",
        "actionlint",
        "zizmor --offline .github/workflows",
    }
    for check in scans[1:]:
        assert check["if"] == "${{ !cancelled() && steps.tools.outcome == 'success' }}"


def test_runtime_lock_covers_project_dependencies_and_matches_development_hashes() -> None:
    """Keep the scanner input aligned with the runtime and verified test artefacts."""
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]
    lock = tomllib.loads((REPO_ROOT / "pylock.toml").read_text())
    assert lock["requires-python"] == project["requires-python"]
    versions = {canonicalize_name(p["name"]): p["version"] for p in lock["packages"]}
    for raw in project["dependencies"]:
        req = Requirement(raw)
        name = canonicalize_name(req.name)
        assert name in versions, f"Missing runtime dependency {name}"
        assert versions[name] in req.specifier

    dev = (REPO_ROOT / "requirements-dev.txt").read_text()
    pins = {
        fields[0]: set(fields[1:])
        for line in dev.replace("\\\n", " ").splitlines()
        if (fields := line.split()) and "==" in fields[0]
    }
    for package in lock["packages"]:
        pin = f"{package['name']}=={package['version']}"
        assert pin in pins, f"Missing development pin {pin}"
        artefacts = [*package.get("wheels", [])]
        if "sdist" in package:
            artefacts.append(package["sdist"])
        assert artefacts
        for artefact in artefacts:
            digest = artefact["hashes"]["sha256"]
            assert f"--hash=sha256:{digest}" in pins[pin], pin


def test_all_gates_pass_on_live_ordinantia_checkout() -> None:
    """Check the public gate functions and run each CI mode in a separate process."""
    assert validate_repository_metadata(REPO_ROOT) == ()
    assert validate_source_provenance(REPO_ROOT, env={}) == ()
    assert validate_workflow_policy(REPO_ROOT) == ()

    root = ("--root", str(REPO_ROOT))
    base = ("--base", "HEAD")
    for fn, options in (
        (meta_main, root),
        (prov_main, (*root, *base)),
        (wf_main, root),
        (preflight_main, (*root, *base)),
    ):
        out_json = io.StringIO()
        assert fn([*options, "--json"], stdout=out_json) == 0
        assert json.loads(out_json.getvalue())["status"] == "pass"
        out_txt = io.StringIO()
        assert fn(list(options), stdout=out_txt) == 0
        assert "pass" in out_txt.getvalue()
        assert fn(["--help"]) == 0
        assert fn(["--bad-flag"]) == 4

    keys = ("CI", "GITHUB_ACTIONS", "PYTHONPATH")
    original = tuple(os.environ.get(name) for name in keys)
    local = os.environ.copy()
    local.pop("CI", None)
    local.pop("GITHUB_ACTIONS", None)
    local["PYTHONPATH"] = os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tools")))
    cases: tuple[tuple[dict[str, str], tuple[str, ...], int], ...] = (
        ({}, (), 0),
        ({"CI": "true"}, (), 2),
        ({"CI": "true"}, base, 0),
        ({"GITHUB_ACTIONS": "true"}, (), 2),
        ({"GITHUB_ACTIONS": "true"}, base, 0),
    )
    for flags, args, expected in cases:
        child = subprocess.run(
            [sys.executable, "-B", "-P", "tools/preflight.py", *root, *args, "--json"],
            cwd=REPO_ROOT,
            env={**local, **flags},
            capture_output=True,
            text=True,
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
        assert tuple(os.environ.get(name) for name in keys) == original
        assert child.returncode == expected, (flags, args, child.stdout, child.stderr)
        assert child.stderr == ""
        missing = [{"path": ".", "code": "missing_ci_base_ref"}] if expected else []
        assert json.loads(child.stdout) == {
            "gate": "preflight",
            "scope": "public_repository",
            "status": "refused" if expected else "pass",
            "justified_pragma_count": 0,
            "checks": {
                "repository_metadata": [],
                "source_provenance": missing,
                "workflow_policy": [],
                "suppression_markers": [],
            },
        }

    ci_wf = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert 'tools/preflight.py --root . --base "$BASE_SHA"' in ci_wf


@pytest.mark.parametrize("folder", ["other", "schema-probe", "lib/python3.13/site-packages"])
def test_coverage_counts_a_copy_of_the_package_as_its_source(tmp_path: Path, folder: str) -> None:
    """A copy that is installed or started by a test is no further file to cover."""
    source = REPO_ROOT / "src/ordinantia/records.py"
    copy = tmp_path / folder / "ordinantia/records.py"
    copy.parent.mkdir(parents=True)
    shutil.copyfile(source, copy)
    part = CoverageData(str(tmp_path / "part"))
    part.add_arcs({str(copy): [(-1, 10), (10, -1)]})
    part.write()
    combined = Coverage(str(tmp_path / "all"), config_file=str(REPO_ROOT / "pyproject.toml"))
    combined.combine([str(tmp_path / "part")])
    assert combined.get_data().measured_files() == {str(source)}


def test_metadata_gate_orders_stores_and_skips_only_excluded_subtrees(tmp_path: Path) -> None:
    """Keep nested stores visible and distinguish directory names from file suffixes."""
    repo = _copy_repo(tmp_path)
    for rel in ("z/work.git", "a/uwg_runtime", "a/.venv", "a/build", "data.db", "builds"):
        (repo / rel).mkdir(parents=True)
    for rel in (
        "z/work.git/db.sqlite",
        "a/uwg_runtime/a.DB",
        "a/.venv/test.db",
        "a/build/test.db",
        "builds/keep.sqlite-wal",
        "a.db",
        "a/notes",
    ):
        (repo / rel).touch()
    issues = validate_repository_metadata(repo)
    assert [issue.path for issue in issues] == [
        "a/uwg_runtime",
        "a/uwg_runtime/a.DB",
        "a.db",
        "builds/keep.sqlite-wal",
        "z/work.git",
        "z/work.git/db.sqlite",
    ]
    assert all(issue.code == "forbidden_workgraph_store" for issue in issues)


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
    (repo / "uwg.sqlite").write_bytes(b"SQLite format 3\x00")
    (repo / "work.git").mkdir()
    (repo / "work.git/HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    codes = {i.code for i in validate_repository_metadata(repo)}
    assert {
        "missing_required_path",
        "forbidden_path_present",
        "forbidden_workgraph_store",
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


def test_inventory_binds_the_exact_descriptor_bytes(tmp_path: Path) -> None:
    """Changing only line endings invalidates the digest until the inventory is updated."""
    repo = _copy_repo(tmp_path)
    path = repo / "repository-domain.json"
    inventory = repo / "capability-inventory.json"
    original = path.read_bytes()
    document = json.loads(inventory.read_bytes())
    assert document["source_metadata"] == {
        "path": path.name,
        "sha256": hashlib.sha256(original).hexdigest(),
    }
    changed = original.replace(b"\n", b"\r\n")
    assert original != changed and json.loads(changed) == json.loads(original)
    path.write_bytes(changed)
    out = io.StringIO()
    assert meta_main(["--root", str(repo), "--json"], stdout=out) == 2
    expected = [{"path": inventory.name, "code": "inventory_digest_mismatch"}]
    assert json.loads(out.getvalue()) == {
        "gate": "repository_metadata",
        "status": "refused",
        "reasons": expected,
    }
    status, report = run_preflight(repo)
    assert status == 2
    checks = report["checks"]
    assert isinstance(checks, dict) and checks["repository_metadata"] == expected
    document["source_metadata"]["sha256"] = hashlib.sha256(changed).hexdigest()
    inventory.write_text(json.dumps(document), encoding="utf-8")
    assert validate_repository_metadata(repo) == ()


def test_inventory_checks_the_source_path_before_the_digest(tmp_path: Path) -> None:
    """A file with identical bytes elsewhere is not the public descriptor."""
    repo = _copy_repo(tmp_path)
    path = repo / "capability-inventory.json"
    copy = tmp_path / "other.json"
    shutil.copyfile(repo / "repository-domain.json", copy)
    document = json.loads(path.read_bytes())
    document["source_metadata"]["path"] = "../other.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert [(i.path, i.code) for i in validate_repository_metadata(repo)] == [
        (path.name, "inventory_source_mismatch")
    ]


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"[]", "json_not_object"),
        (b'{"source_metadata":{"sha256":"a","sha256":"b"}}', "invalid_json"),
        (b'{"source_metadata":NaN}', "invalid_json"),
        (b"\xff", "invalid_json"),
        (b"{}", "inventory_source_mismatch"),
        (b'{"source_metadata":[]}', "inventory_source_mismatch"),
        (b'{"source_metadata":{"path":"repository-domain.json"}}', "inventory_digest_mismatch"),
    ],
)
def test_inventory_requires_an_unambiguous_source(tmp_path: Path, raw: bytes, code: str) -> None:
    """Report a malformed inventory against the inventory itself."""
    repo = _copy_repo(tmp_path)
    path = repo / "capability-inventory.json"
    path.write_bytes(raw)
    assert [(i.path, i.code) for i in validate_repository_metadata(repo)] == [(path.name, code)]


@pytest.mark.parametrize("name", ["capability-inventory.json", "repository-domain.json"])
def test_inventory_pair_requires_regular_files(tmp_path: Path, name: str) -> None:
    """A missing file or a redirect to a copy fails even if its contents are identical."""
    repo = _copy_repo(tmp_path)
    path = repo / name
    other = path.rename(tmp_path / name)
    issues = {(i.path, i.code) for i in validate_repository_metadata(repo)}
    assert (name, "missing_required_path") in issues
    path.symlink_to(other)
    assert [(i.path, i.code) for i in validate_repository_metadata(repo)] == [
        (name, "invalid_json")
    ]


@pytest.mark.parametrize("field", ["repository_name", "lifecycle", "claims", "evidence_maturity"])
def test_inventory_agrees_on_the_shared_fields(tmp_path: Path, field: str) -> None:
    """A current digest alone cannot vouch for a different repository or maturity."""
    repo = _copy_repo(tmp_path)
    path = repo / "capability-inventory.json"
    document = json.loads(path.read_bytes())
    document[field] = "different"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert [(i.path, i.code) for i in validate_repository_metadata(repo)] == [
        (path.name, "inventory_descriptor_mismatch")
    ]


@pytest.mark.parametrize("change", ["additional", "missing"])
def test_descriptor_has_exactly_the_fields_of_its_schema(tmp_path: Path, change: str) -> None:
    """A field that the schema does not name, or a missing one, is refused."""
    repo = _copy_repo(tmp_path)
    assert validate_repository_metadata(repo) == ()
    path = repo / "repository-domain.json"
    descriptor = json.loads(path.read_text(encoding="utf-8"))
    if change == "additional":
        descriptor["validation_profile"] = {"standard_sha256": "0" * 64}
    else:
        del descriptor["capabilities"]
    path.write_text(json.dumps(descriptor), encoding="utf-8")
    assert [(i.path, i.code) for i in validate_repository_metadata(repo)] == [
        ("repository-domain.json", "descriptor_mismatch")
    ]


@pytest.mark.parametrize(
    "carrier", [".zenodo.json", "CITATION.cff", "codemeta.json", "src/ordinantia/__init__.py"]
)
def test_metadata_gate_names_a_carrier_with_another_version(tmp_path: Path, carrier: str) -> None:
    """Every file that states the version states the one of the package metadata."""
    repo = _copy_repo(tmp_path)
    path = repo / carrier
    text = path.read_text(encoding="utf-8")
    assert text.count(__version__) == 1
    path.write_text(text.replace(__version__, f"{__version__}1"), encoding="utf-8")
    mismatched = [
        issue.path
        for issue in validate_repository_metadata(repo)
        if issue.code == "version_mismatch"
    ]
    assert mismatched == [carrier]


def test_metadata_gate_refuses_a_fragment_missing_from_the_release_notes(tmp_path: Path) -> None:
    """The release tool skips a fragment of an unknown type without a message."""
    repo = _copy_repo(tmp_path)
    for name in ("one.fix.md", "two.md", "three.bugfix.1.md", "four.removal.md"):
        (repo / "changelog.d" / name).write_text("A change.\n", encoding="utf-8")
    refused = [
        issue.path
        for issue in validate_repository_metadata(repo)
        if issue.code == "unknown_fragment_type"
    ]
    assert refused == [
        "changelog.d/one.fix.md",
        "changelog.d/three.bugfix.1.md",
        "changelog.d/two.md",
    ]


def test_source_provenance_gate_catches_missing_headers_and_leaks(
    tmp_path: Path,
) -> None:
    """Provenance gate flags bad headers, bad sidecars, binary text and forbidden public text."""
    repo = tmp_path / "source tree"
    (repo / "src/ordinantia").mkdir(parents=True)
    (repo / "docs").mkdir()
    (repo / ".gitignore").write_text("/docs/ignored.md\n", encoding="utf-8")
    (repo / "docs/ignored.md").write_text("Ignored note.\n", encoding="utf-8")
    git = ("git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=t@example.invalid")
    git_env = {"HOME": str(tmp_path), "PATH": os.environ["PATH"]}
    subprocess.run([*git, "init", "-q"], env=git_env, check=True, timeout=HANG_GUARD_SECONDS)
    subprocess.run(
        [*git, "add", "--", ".gitignore"], env=git_env, check=True, timeout=HANG_GUARD_SECONDS
    )
    subprocess.run(
        [*git, "commit", "-qm", "initial rules"],
        env=git_env,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert validate_source_provenance(repo, env={}) == ()
    year = current_spdx_end_year()
    (repo / "src/ordinantia/bad.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "docs/bad.md").write_text("# No header\nSee .coordination/secret\n", encoding="utf-8")
    sample_html_hdr = (
        "<!--\n" + "SPDX-" + "License-Identifier: AGPL-3.0-or-later\nCommercial license available\n"
        f"© Concepts 1996–{year} Miroslav Šotek. All rights reserved.\n"
        f"© Code 2020–{year} Miroslav Šotek. All rights reserved.\n"
        "ORCID: 0009-0009-3560-0851\nContact: www.anulum.li | protoscience@anulum.li\n"
        "ORDINANTIA — provenance test\n-->\n"
    )
    (repo / "docs/preview.md").write_text(
        sample_html_hdr + "<!-- uwg-internal-preview: do-not-publish -->\n",
        encoding="utf-8",
    )
    (repo / "docs/forbidden_name.md").write_text(
        sample_html_hdr + "SCPN-CONTROL-INFINITY\n",
        encoding="utf-8",
    )
    (repo / "docs/forbidden_ai.md").write_text(
        sample_html_hdr + "An AI-generated note.\n",
        encoding="utf-8",
    )
    (repo / "codemeta.json.license").write_text("bad sidecar\n", encoding="utf-8")
    (repo / "docs/binary.txt").write_bytes(b"\xff\xfe\x00")
    subprocess.run(
        [*git, "add", "--", "docs/bad.md"], env=git_env, check=True, timeout=HANG_GUARD_SECONDS
    )
    prov_issues = validate_source_provenance(repo, env={})
    assert len(prov_issues) == 8
    assert {(issue.path, issue.code) for issue in prov_issues} == {
        ("src/ordinantia/bad.py", "missing_hash_header"),
        ("codemeta.json.license", "missing_license_header"),
        ("docs/bad.md", "missing_html_header"),
        ("docs/bad.md", "forbidden_public_text"),
        ("docs/preview.md", "forbidden_public_text"),
        ("docs/forbidden_name.md", "forbidden_public_text"),
        ("docs/forbidden_ai.md", "forbidden_public_text"),
        ("docs/binary.txt", "unreadable_text"),
    }
    output = io.StringIO()
    assert prov_main(["--root", str(repo), "--base", "HEAD"], stdout=output) == 2
    assert output.getvalue() == "source_provenance: refused\n"

    original = (os.environ.get("CI"), os.environ.get("GITHUB_ACTIONS"))
    local = os.environ.copy()
    local.pop("CI", None)
    local.pop("GITHUB_ACTIONS", None)
    local["PYTHONPATH"] = str(REPO_ROOT / "tools")
    child = subprocess.run(
        [
            sys.executable,
            "-B",
            "-P",
            "tools/check_source_provenance.py",
            "--root",
            str(repo),
            "--json",
        ],
        cwd=REPO_ROOT,
        env=local,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert (os.environ.get("CI"), os.environ.get("GITHUB_ACTIONS")) == original
    assert child.returncode == 2 and child.stderr == ""
    assert json.loads(child.stdout) == {
        "gate": "source_provenance",
        "status": "refused",
        "reasons": [{"path": issue.path, "code": issue.code} for issue in prov_issues],
    }

    # Image metadata hygiene gate: skip only pixel data; fail closed on cap/structure/unknown errors
    img_repo = tmp_path / "img_meta"
    (img_repo / "docs/assets").mkdir(parents=True)
    for control in (
        "README.md",
        "pyproject.toml",
        "codemeta.json.license",
        "LICENSE",
        "src/ordinantia/py.typed",
    ):
        destination = img_repo / control
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / control, destination)
    png_sig = b"\x89PNG\r\n\x1a\n"

    def _png_chunk(kind: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        )

    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat_clean = _png_chunk(b"IDAT", b"kimi-pixel-payload-openai")
    iend = _png_chunk(b"IEND", b"")

    def _make_png(*chunks: bytes, trailer: bytes = b"") -> bytes:
        return png_sig + ihdr + b"".join(chunks) + idat_clean + iend + trailer

    def _jpg_seg(marker: int, body: bytes) -> bytes:
        return b"\xff" + bytes([marker]) + struct.pack(">H", len(body) + 2) + body

    def _make_webp(chunks: list[tuple[bytes, bytes]]) -> bytes:
        body = b"WEBP" + b"".join(
            c + struct.pack("<I", len(d)) + d + (b"\x00" if len(d) & 1 else b"") for c, d in chunks
        )
        return b"RIFF" + struct.pack("<I", len(body)) + body

    c2pa = b"jumb....c2pa.claim claim_generator: ChatGPT/OpenAI ImageGen c2pa-rs"
    # R1-R3 + Q1, Q3, Q8 PNG forbidden & fail-closed probes
    (img_repo / "docs/assets/r1_text.png").write_bytes(
        _make_png(_png_chunk(b"tEXt", b"Source\x00OpenAI ImageGen concept"))
    )
    (img_repo / "docs/assets/r2_ztxt.png").write_bytes(
        _make_png(_png_chunk(b"zTXt", b"Software\x00\x00" + zlib.compress(b"Adobe Photoshop 2026")))
    )
    (img_repo / "docs/assets/r3_itxt_comp.png").write_bytes(
        _make_png(
            _png_chunk(
                b"iTXt",
                b"Source\x00\x01\x00\x00\x00"
                + zlib.compress(b"OpenAI ImageGen concept illustration"),
            )
        )
    )
    (img_repo / "docs/assets/bad_iccp.png").write_bytes(
        _make_png(_png_chunk(b"iCCP", b"sRGB\x00\x00" + zlib.compress(b"Hewlett-Packard sRGB")))
    )
    (img_repo / "docs/assets/q1_cabx.png").write_bytes(_make_png(_png_chunk(b"caBX", c2pa)))
    (img_repo / "docs/assets/q3_cap_ztxt.png").write_bytes(
        _make_png(
            _png_chunk(
                b"zTXt",
                b"Comment\x00\x00" + zlib.compress(b" " * (5 * 1024 * 1024) + b"Adobe Photoshop"),
            )
        )
    )
    (img_repo / "docs/assets/q8_prvt.png").write_bytes(
        _make_png(_png_chunk(b"prVt", b"Midjourney v7"))
    )
    # PNG fail-closed structural errors
    (img_repo / "docs/assets/png_trunc_hdr.png").write_bytes(png_sig + b"\x00\x00\x00")
    (img_repo / "docs/assets/png_trunc_body.png").write_bytes(png_sig + b"\x00\x00\x00\x20tEXtabcd")
    (img_repo / "docs/assets/png_no_iend.png").write_bytes(png_sig + ihdr + idat_clean)
    (img_repo / "docs/assets/png_after_iend.png").write_bytes(_make_png(trailer=b"trailing"))
    (img_repo / "docs/assets/png_bad_ztxt_fmt.png").write_bytes(
        _make_png(_png_chunk(b"zTXt", b"x"))
    )
    (img_repo / "docs/assets/png_bad_ztxt_zlib.png").write_bytes(
        _make_png(_png_chunk(b"zTXt", b"Notes\x00\x00not-valid-zlib"))
    )
    (img_repo / "docs/assets/png_bad_itxt_fmt.png").write_bytes(
        _make_png(_png_chunk(b"iTXt", b"short-itxt"))
    )
    (img_repo / "docs/assets/png_bad_itxt_zlib.png").write_bytes(
        _make_png(_png_chunk(b"iTXt", b"Notes\x00\x01\x00\x00\x00not-valid-zlib"))
    )
    # Clean PNG control: uncompressed iTXt + IDAT carrying forbidden words (ignored) + IEND
    (img_repo / "docs/assets/clean_ok.png").write_bytes(
        _make_png(_png_chunk(b"iTXt", b"Author\x00\x00\x00\x00\x00ANULUM"))
    )

    # Q4, Q5, Q6 JPEG forbidden & fail-closed probes + clean SOS-scan control
    sos_hdr = _jpg_seg(0xDA, b"\x01\x01\x00\x00\x3f\x00")
    sos_clean_scan = sos_hdr + b"openai\xff\x00\xff\xd0kimi"
    (img_repo / "docs/assets/q4_app11.jpg").write_bytes(
        b"\xff\xd8" + _jpg_seg(0xEB, c2pa) + sos_clean_scan + b"\xff\xd9"
    )
    (img_repo / "docs/assets/q5_post_sos.jpg").write_bytes(
        b"\xff\xd8" + sos_clean_scan + _jpg_seg(0xFE, b"Made with Midjourney") + b"\xff\xd9"
    )
    (img_repo / "docs/assets/q6_post_eoi.jpg").write_bytes(
        b"\xff\xd8" + sos_clean_scan + b"\xff\xd9<x:xmpmeta>Adobe Photoshop</x:xmpmeta>"
    )
    (img_repo / "docs/assets/jpg_non_ff.jpg").write_bytes(b"\xff\xd8\x00\x01")
    (img_repo / "docs/assets/jpg_trail_ff.jpg").write_bytes(b"\xff\xd8\xff\xff")
    (img_repo / "docs/assets/jpg_bad_marker.jpg").write_bytes(b"\xff\xd8\xff\x00")
    (img_repo / "docs/assets/jpg_short_len.jpg").write_bytes(b"\xff\xd8\xff\xe0\x00\x01")
    (img_repo / "docs/assets/jpg_trunc_sos.jpg").write_bytes(b"\xff\xd8" + sos_hdr + b"\x12\xff")
    (img_repo / "docs/assets/jpg_no_eoi.jpg").write_bytes(b"\xff\xd8" + _jpg_seg(0xFE, b"ANULUM"))
    (img_repo / "docs/assets/jpg_unterm_sos.jpg").write_bytes(b"\xff\xd8" + sos_hdr + b"\x12\x34")
    # Clean JPEG control: TEM (0x01) + SOS scan carrying stuffed/RST0/'openai' pixels + EOI
    (img_repo / "docs/assets/clean_ok.jpg").write_bytes(
        b"\xff\xd8\xff\x01" + _jpg_seg(0xFE, b"ANULUM") + sos_clean_scan + b"\xff\xd9"
    )

    # Q2, Q7 WebP forbidden & fail-closed probes + clean VP8L control + unknown signature
    vp8l_clean = (b"VP8L", b"\x2f\x00kimi!")
    (img_repo / "docs/assets/q2_c2pa.webp").write_bytes(_make_webp([vp8l_clean, (b"C2PA", c2pa)]))
    (img_repo / "docs/assets/q7_xmp.webp").write_bytes(
        _make_webp([vp8l_clean, (b"XMP ", b"<xmp>CreatorTool: GIMP 2.10</xmp>")])
    )
    (img_repo / "docs/assets/webp_bad_size.webp").write_bytes(b"RIFF\x99\x00\x00\x00WEBP")
    (img_repo / "docs/assets/webp_trunc_hdr.webp").write_bytes(
        b"RIFF" + struct.pack("<I", 8) + b"WEBPabcd"
    )
    (img_repo / "docs/assets/webp_trunc_body.webp").write_bytes(
        b"RIFF" + struct.pack("<I", 12) + b"WEBPEXIF" + struct.pack("<I", 99)
    )
    (img_repo / "docs/assets/clean_ok.webp").write_bytes(_make_webp([vp8l_clean]))
    (img_repo / "docs/assets/unknown_sig.gif").write_bytes(b"GIF89a-unparsed-format")

    # Animated WebP ANMF frame sub-chunk scanning (N1)
    def _make_anmf(subchunks: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes]:
        payload = b"\x00" * 16 + b"".join(
            c + struct.pack("<I", len(d)) + d + (b"\x00" if len(d) & 1 else b"")
            for c, d in subchunks
        )
        return (b"ANMF", payload)

    (img_repo / "docs/assets/anmf_clean.webp").write_bytes(_make_webp([_make_anmf([vp8l_clean])]))
    (img_repo / "docs/assets/anmf_c2pa.webp").write_bytes(
        _make_webp([_make_anmf([vp8l_clean, (b"C2PA", c2pa)])])
    )
    (img_repo / "docs/assets/anmf_short.webp").write_bytes(_make_webp([(b"ANMF", b"\x00" * 8)]))
    (img_repo / "docs/assets/anmf_nested.webp").write_bytes(
        _make_webp([_make_anmf([_make_anmf([vp8l_clean])])])
    )
    (img_repo / "docs/assets/anmf_trunc_sub.webp").write_bytes(
        _make_webp([(b"ANMF", b"\x00" * 16 + b"BAD")])
    )

    # XMP sidecar and SVG XML metadata provenance checks
    (img_repo / "docs/assets/xmp_source_tag.xmp").write_bytes(
        b'<rdf xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:source>sha256:abc</dc:source></rdf>'
    )
    (img_repo / "docs/assets/xmp_orig_illus.xmp").write_bytes(
        b"<xmpmeta><subject>Original illustration</subject></xmpmeta>"
    )
    (img_repo / "docs/assets/xmp_ai_phrase.xmp").write_bytes(
        b"<xmpmeta><desc>AI-generated artwork</desc></xmpmeta>"
    )
    (img_repo / "docs/assets/xmp_doctype.xmp").write_bytes(b"<!DOCTYPE x><xmpmeta/>")
    (img_repo / "docs/assets/xmp_malformed.xmp").write_bytes(b"<xmpmeta><unclosed></xmpmeta>")
    (img_repo / "docs/assets/xmp_clean.xmp").write_bytes(
        b"<xmpmeta><creator>Miroslav Sotek (ANULUM)</creator></xmpmeta>"
    )
    (img_repo / "docs/assets/svg_vendor.svg").write_bytes(
        b'<svg xmlns="http://www.w3.org/2000/svg"><metadata>Inkscape 1.3</metadata></svg>'
    )
    (img_repo / "docs/assets/svg_ai_phrase.svg").write_bytes(
        b'<svg xmlns="http://www.w3.org/2000/svg"><desc>AI generated diagram</desc></svg>'
    )
    (img_repo / "docs/assets/svg_entity.svg").write_bytes(b'<!ENTITY x "y"><svg/>')
    (img_repo / "docs/assets/svg_malformed.svg").write_bytes(b"<svg><g></svg>")
    (img_repo / "docs/assets/svg_clean.svg").write_bytes(
        b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>'
    )
    # Wave 3 XML X2/X3 hardening: UTF-16 BOM, non-UTF-8, non-UTF-8 decl, char refs, comments
    (img_repo / "docs/assets/svg_utf16_bom.svg").write_bytes(
        "<?xml version='1.0'?><svg><desc>Inkscape</desc></svg>".encode("utf-16")
    )
    (img_repo / "docs/assets/svg_bad_utf8.svg").write_bytes(b"<svg>\x80</svg>")
    (img_repo / "docs/assets/svg_latin1_decl.svg").write_bytes(
        b'<?xml version="1.0" encoding="ISO-8859-1"?><svg/>'
    )
    (img_repo / "docs/assets/svg_charref_vendor.svg").write_bytes(
        b'<svg xmlns="http://www.w3.org/2000/svg"><desc>&#73;nkscape 1.3</desc></svg>'
    )
    (img_repo / "docs/assets/svg_attr_charref.svg").write_bytes(
        b'<svg xmlns="http://www.w3.org/2000/svg" data-tool="&#71;IMP"/>'
    )
    (img_repo / "docs/assets/svg_comment_vendor.svg").write_bytes(
        b'<svg xmlns="http://www.w3.org/2000/svg"><!-- Created with Inkscape --><rect/></svg>'
    )
    (img_repo / "docs/assets/xmp_charref_illus.xmp").write_bytes(
        b"<xmpmeta><subject>Original &#105;llustration</subject></xmpmeta>"
    )
    (img_repo / "docs/assets/xmp_attr_source.xmp").write_bytes(
        b'<rdf xmlns:dc="http://purl.org/dc/elements/1.1/"><Description dc:source="abc"/></rdf>'
    )
    (img_repo / "docs/assets/svg_utf8_decl_clean.svg").write_bytes(
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<svg xmlns="http://www.w3.org/2000/svg">'
        b"<!-- safe comment --><?pi note?><g><rect/></g>tail text</svg>"
    )

    (img_repo / "docs/assets/svg_split.svg").write_bytes(
        b"<svg><desc>Ink<!-- split -->scape 1.3</desc></svg>"
    )
    img_issues = validate_source_provenance(img_repo, env={})
    flagged = {(i.path, i.code) for i in img_issues}
    expected_flagged = {
        "docs/assets/r1_text.png",
        "docs/assets/r2_ztxt.png",
        "docs/assets/r3_itxt_comp.png",
        "docs/assets/bad_iccp.png",
        "docs/assets/q1_cabx.png",
        "docs/assets/q3_cap_ztxt.png",
        "docs/assets/q8_prvt.png",
        "docs/assets/png_trunc_hdr.png",
        "docs/assets/png_trunc_body.png",
        "docs/assets/png_no_iend.png",
        "docs/assets/png_after_iend.png",
        "docs/assets/png_bad_ztxt_fmt.png",
        "docs/assets/png_bad_ztxt_zlib.png",
        "docs/assets/png_bad_itxt_fmt.png",
        "docs/assets/png_bad_itxt_zlib.png",
        "docs/assets/q4_app11.jpg",
        "docs/assets/q5_post_sos.jpg",
        "docs/assets/q6_post_eoi.jpg",
        "docs/assets/jpg_non_ff.jpg",
        "docs/assets/jpg_trail_ff.jpg",
        "docs/assets/jpg_bad_marker.jpg",
        "docs/assets/jpg_short_len.jpg",
        "docs/assets/jpg_trunc_sos.jpg",
        "docs/assets/jpg_no_eoi.jpg",
        "docs/assets/jpg_unterm_sos.jpg",
        "docs/assets/q2_c2pa.webp",
        "docs/assets/q7_xmp.webp",
        "docs/assets/webp_bad_size.webp",
        "docs/assets/webp_trunc_hdr.webp",
        "docs/assets/webp_trunc_body.webp",
        "docs/assets/unknown_sig.gif",
        "docs/assets/anmf_c2pa.webp",
        "docs/assets/anmf_short.webp",
        "docs/assets/anmf_nested.webp",
        "docs/assets/anmf_trunc_sub.webp",
        "docs/assets/xmp_source_tag.xmp",
        "docs/assets/xmp_orig_illus.xmp",
        "docs/assets/xmp_ai_phrase.xmp",
        "docs/assets/xmp_doctype.xmp",
        "docs/assets/xmp_malformed.xmp",
        "docs/assets/svg_vendor.svg",
        "docs/assets/svg_ai_phrase.svg",
        "docs/assets/svg_entity.svg",
        "docs/assets/svg_malformed.svg",
        "docs/assets/svg_utf16_bom.svg",
        "docs/assets/svg_bad_utf8.svg",
        "docs/assets/svg_latin1_decl.svg",
        "docs/assets/svg_charref_vendor.svg",
        "docs/assets/svg_split.svg",
        "docs/assets/svg_attr_charref.svg",
        "docs/assets/svg_comment_vendor.svg",
        "docs/assets/xmp_charref_illus.xmp",
        "docs/assets/xmp_attr_source.xmp",
    }
    for rel_img in expected_flagged:
        assert (rel_img, "forbidden_image_metadata") in flagged, f"missed {rel_img}"
    assert not any(
        i.path
        in {
            "docs/assets/clean_ok.png",
            "docs/assets/clean_ok.jpg",
            "docs/assets/clean_ok.webp",
            "docs/assets/anmf_clean.webp",
            "docs/assets/xmp_clean.xmp",
            "docs/assets/svg_clean.svg",
            "docs/assets/svg_utf8_decl_clean.svg",
        }
        for i in img_issues
    )


def test_source_provenance_diff_aware_2026_to_2027_boundary(
    tmp_path: Path,
) -> None:
    """Unchanged 2026 files pass in 2027 while touched/CI-diffed/renamed files require 2027."""
    end_2026 = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    start_2027 = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)
    assert current_spdx_end_year(end_2026) == 2026
    assert current_spdx_end_year(start_2027) == 2027

    repo = tmp_path / "year boundary"
    repo.mkdir()

    def git(*args: str) -> str:
        """Run Git in this fixture with no inherited index or worktree settings."""
        result = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.invalid",
                *args,
            ],
            env={"HOME": str(tmp_path), "PATH": os.environ["PATH"]},
            capture_output=True,
            text=True,
            check=True,
            timeout=HANG_GUARD_SECONDS,
        )
        return result.stdout.strip()

    # Preserve the five historical inputs as the checked files advance.
    historical = (
        "README.md",
        "src/ordinantia/__init__.py",
        "src/ordinantia/jcs.py",
        "tools/preflight.py",
        "codemeta.json.license",
    )
    for name in historical:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = (REPO_ROOT / name).read_text(encoding="utf-8").splitlines(keepends=True)
        header = re.sub(r"((?:1996|2020)[–-])[0-9]{4}", r"\g<1>2026", "".join(lines[:9]))
        path.write_text(header + "".join(lines[9:]), encoding="utf-8")
    shutil.copyfile(REPO_ROOT / ".editorconfig", repo / ".editorconfig")
    git("init", "-q")
    git("add", "--", *historical, ".editorconfig")
    git("commit", "-qm", "baseline")

    # A first CI push has no parent. Every tracked path is new on that push.
    initial = validate_source_provenance(
        repo, now_utc=start_2027, base_ref="HEAD", env={"CI": "true"}
    )
    assert {(i.path, i.code) for i in initial} == {
        (name, "stale_header_year") for name in historical
    }

    # All untouched 2026 tracked files pass on 2027-01-01T00:00:00Z
    assert validate_source_provenance(repo, now_utc=start_2027, env={}) == ()

    # Future 2027 header is rejected on 2026-12-31T23:59:59Z; mismatched Concepts/Code rejected
    py_path = repo / "src/ordinantia/__init__.py"
    py_orig = py_path.read_text(encoding="utf-8")
    py_2027 = py_orig.replace("1996–2026", "1996–2027").replace("2020–2026", "2020–2027")
    py_path.write_text(py_2027, encoding="utf-8")
    assert any(
        i.path == "src/ordinantia/__init__.py" and i.code == "missing_hash_header"
        for i in validate_source_provenance(repo, now_utc=end_2026, env={})
    )
    py_path.write_text(py_orig.replace("1996–2026", "1996–2027"), encoding="utf-8")
    assert any(
        i.path == "src/ordinantia/__init__.py" and i.code == "missing_hash_header"
        for i in validate_source_provenance(repo, now_utc=start_2027, env={})
    )
    py_path.write_text(py_orig, encoding="utf-8")

    # Sidecar with mismatched SPDX-FileCopyrightText year rejected
    lic_path = repo / "codemeta.json.license"
    lic_orig = lic_path.read_text(encoding="utf-8")
    lic_path.write_text(lic_orig.replace("1996-2026", "1996-2027"), encoding="utf-8")
    assert any(
        i.path == "codemeta.json.license" and i.code == "missing_license_header"
        for i in validate_source_provenance(repo, now_utc=start_2027, env={})
    )
    lic_path.write_text(lic_orig, encoding="utf-8")

    # Modifying tracked 2026 .py, .md and .license in 2027 triggers stale_header_year via git
    md_path = repo / "README.md"
    md_orig = md_path.read_text(encoding="utf-8")
    py_path.write_text(py_orig + "\n", encoding="utf-8")
    md_path.write_text(md_orig + "\n", encoding="utf-8")
    lic_path.write_text(lic_orig + "\n", encoding="utf-8")
    stale = {(i.path, i.code) for i in validate_source_provenance(repo, now_utc=start_2027, env={})}
    assert stale == {
        ("src/ordinantia/__init__.py", "stale_header_year"),
        ("README.md", "stale_header_year"),
        ("codemeta.json.license", "stale_header_year"),
    }

    # Updating ONLY those touched files to 2027 passes while all untouched 2026 files stay valid
    py_path.write_text(py_2027 + "\n", encoding="utf-8")
    md_path.write_text(
        md_orig.replace("1996–2026", "1996–2027").replace("2020–2026", "2020–2027") + "\n",
        encoding="utf-8",
    )
    lic_path.write_text(
        lic_orig.replace("1996–2026", "1996–2027")
        .replace("2020–2026", "2020–2027")
        .replace("1996-2026", "1996-2027")
        .replace("2020-2026", "2020-2027"),
        encoding="utf-8",
    )
    assert validate_source_provenance(repo, now_utc=start_2027, env={}) == ()
    explicit = validate_source_provenance(
        repo, now_utc=start_2027, touched_paths={"src/ordinantia/jcs.py"}
    )
    assert [(i.path, i.code) for i in explicit] == [("src/ordinantia/jcs.py", "stale_header_year")]

    git("restore", "--", "src/ordinantia/__init__.py", "README.md", "codemeta.json.license")
    assert not git("status", "--porcelain")
    base_sha = git("rev-parse", "HEAD")

    # B1: In CI without --base, fail closed (never pass silently!)
    assert [
        i.code for i in validate_source_provenance(repo, now_utc=start_2027, env={"CI": "true"})
    ] == ["missing_ci_base_ref"]
    assert [
        i.code
        for i in validate_source_provenance(
            repo, now_utc=start_2027, env={"GITHUB_ACTIONS": "true"}
        )
    ] == ["missing_ci_base_ref"]

    # B1: Committed file with 2026 header on clean checkout caught via --base <parent> in 2027
    committed = repo / "tools/probe_committed.py"
    committed_2026 = py_orig
    committed.write_text(committed_2026, encoding="utf-8")
    missing_path = (".editorconfig", "missing_required_path")
    assert missing_path not in {(i.path, i.code) for i in validate_repository_metadata(repo)}
    git("rm", "-q", ".editorconfig")
    git("add", "--", "tools/probe_committed.py")
    git("commit", "-qm", "add committed 2026 probe")
    assert missing_path in {(i.path, i.code) for i in validate_repository_metadata(repo)}
    ci_issues = validate_source_provenance(
        repo, now_utc=start_2027, base_ref=base_sha, env={"CI": "true"}
    )
    assert any(
        i.path == "tools/probe_committed.py" and i.code == "stale_header_year" for i in ci_issues
    )
    # Updating committed file to 2027 passes against base_sha in 2027
    committed.write_text(py_2027, encoding="utf-8")
    git("add", "--", "tools/probe_committed.py")
    git("commit", "-qm", "bump probe to 2027")
    assert (
        validate_source_provenance(repo, now_utc=start_2027, base_ref=base_sha, env={"CI": "true"})
        == ()
    )
    # Non-git directory with explicit base_ref fails closed
    non_git = tmp_path / "non_git_base"
    non_git.mkdir()
    assert [i.code for i in validate_source_provenance(non_git, base_ref="HEAD~1", env={})] == [
        "git_diff_failed"
    ]

    # B2: Files inside a newly created untracked directory are caught via --untracked-files=all
    probe_pkg = repo / "tools/probe_pkg"
    probe_pkg.mkdir()
    (probe_pkg / "probe_mod.py").write_text(py_orig, encoding="utf-8")
    pkg_issues = validate_source_provenance(repo, now_utc=start_2027, env={})
    assert any(
        i.path == "tools/probe_pkg/probe_mod.py" and i.code == "stale_header_year"
        for i in pkg_issues
    )
    (probe_pkg / "probe_mod.py").unlink()
    probe_pkg.rmdir()

    # Compare the destinations while staged and again in committed history.
    before_move = git("rev-parse", "HEAD")
    copied, moved = "tools/copied.py", "src/ordinantia/moved_mod.py"
    source = repo / "tools/preflight.py"
    original = source.read_bytes()
    shutil.copyfile(source, repo / copied)
    git("add", "--", copied)
    git("mv", "--", "src/ordinantia/__init__.py", moved)
    destinations = {(name, "stale_header_year") for name in (moved, copied)}
    staged = validate_source_provenance(repo, now_utc=start_2027, env={})
    assert {(i.path, i.code) for i in staged} == destinations
    git("commit", "-qm", "copy and rename")
    assert not git("status", "--porcelain")
    in_ci = {"GITHUB_ACTIONS": "true"}
    published = validate_source_provenance(
        repo, now_utc=start_2027, base_ref=before_move, env=in_ci
    )
    assert {(i.path, i.code) for i in published} == destinations
    for name in (copied, moved):
        path = repo / name
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        header = (
            "".join(lines[:7]).replace("1996–2026", "1996–2027").replace("2020–2026", "2020–2027")
        )
        path.write_text(header + "".join(lines[7:]), encoding="utf-8")
    git("add", "--", copied, moved)
    git("commit", "-qm", "update destination headers")
    assert (
        validate_source_provenance(repo, now_utc=start_2027, base_ref=before_move, env=in_ci) == ()
    )
    assert source.read_bytes() == original

    # B4: Git failures & option-injection hardening (--base starting with '-') fail closed
    probe_out = tmp_path / "injected_output.txt"
    assert [
        i.code
        for i in validate_source_provenance(
            repo, now_utc=start_2027, base_ref=f"--output={probe_out}", env={}
        )
    ] == ["invalid_base_ref"]
    assert not probe_out.exists()
    pref_code, pref_payload = run_preflight(REPO_ROOT, base_ref=f"--output={probe_out}")
    assert pref_code == 2
    assert pref_payload["status"] == "refused"
    assert not probe_out.exists()
    first = (os.environ.get("CI"), os.environ.get("GITHUB_ACTIONS"), os.environ.get("PATH"))
    hosted = {
        **os.environ,
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "tools"), str(REPO_ROOT / "src"))),
    }
    for args, expected in (((), 2), (("--base", "HEAD"), 0)):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-P",
                "tools/preflight.py",
                "--root",
                str(REPO_ROOT),
                "--json",
                *args,
            ],
            cwd=REPO_ROOT,
            env=hosted,
            capture_output=True,
            text=True,
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.returncode == expected, (result.stdout, result.stderr)
        assert result.stderr == ""
        report = json.loads(result.stdout)
        assert report["status"] == ("refused" if expected else "pass")
        missing = [{"path": ".", "code": "missing_ci_base_ref"}] if expected else []
        assert report["checks"]["source_provenance"] == missing

    assert [
        i.code
        for i in validate_source_provenance(
            repo, now_utc=start_2027, base_ref="nonexistent-rev-deadbeef", env={}
        )
    ] == ["git_diff_failed"]

    unrelated = git("commit-tree", "HEAD^{tree}", "-m", "unrelated root")
    assert [
        i.code
        for i in validate_source_provenance(repo, now_utc=start_2027, base_ref=unrelated, env={})
    ] == ["git_diff_failed"]

    broken = tmp_path / "broken_git"
    broken.mkdir()
    (broken / ".git").write_text("gitdir: /nonexistent/broken/gitdir\n", encoding="utf-8")
    assert [i.code for i in validate_source_provenance(broken, env={})] == ["git_status_failed"]

    # Give the public function its explicit time input in a process without Git on PATH.
    code = """
import json
import sys
from datetime import datetime
from pathlib import Path
from check_source_provenance import validate_source_provenance
issues = validate_source_provenance(
    Path(sys.argv[1]), now_utc=datetime.fromisoformat(sys.argv[2]), base_ref="HEAD", env={}
)
print(json.dumps([(issue.path, issue.code) for issue in issues]))
"""
    check = subprocess.run(
        [sys.executable, "-B", "-P", "-c", code, str(repo), start_2027.isoformat()],
        cwd=REPO_ROOT,
        env={**os.environ, "PATH": "", "PYTHONPATH": str(REPO_ROOT / "tools")},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert check.returncode == 0 and check.stderr == ""
    assert json.loads(check.stdout) == []
    assert first == (os.environ.get("CI"), os.environ.get("GITHUB_ACTIONS"), os.environ.get("PATH"))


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


def _workflow_codes(repo: Path, uses: str, timeout: str) -> set[str]:
    """Judge one workflow with a pinned first step, a second action and a time limit."""
    (repo / ".github/workflows/ci.yml").write_text(
        "permissions:\n  contents: read\njobs:\n  j:\n"
        f"    timeout-minutes: {timeout}\n    steps:\n"
        f"      - uses: actions/checkout@{'a' * 40}\n      - name: second\n        uses: {uses}\n",
        encoding="utf-8",
    )
    return {i.code for i in validate_workflow_policy(repo) if i.path.endswith("/ci.yml")}


def test_workflow_policy_reads_values_in_front_of_a_comment(tmp_path: Path) -> None:
    """A comment neither spoils a pinned action nor hides an open one."""
    repo = _copy_repo(tmp_path)
    pinned = f"actions/setup-node@{'b' * 40}"
    assert _workflow_codes(repo, f"{pinned}  # v7.2.0", "30 # the longest one allowed") == set()
    for action in ("actions/setup-node@v7  # v7.2.0", f'"{pinned}"', "", "# none"):
        assert _workflow_codes(repo, action, "10") == {"unpinned_action"}
    for limit in ("99  # long", "0", "31", "${{ inputs.limit }}", ""):
        assert _workflow_codes(repo, pinned, limit) == {"timeout_unbounded"}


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


def test_api_breaks_gate_enforces_griffe_compatibility_and_changelog_declarations(
    tmp_path: Path,
) -> None:
    """Griffe API gate catches undeclared breaks, honours Unreleased Changed/Removed, fails safe."""
    repo = tmp_path / "api_repo"
    (repo / "src" / "demo").mkdir(parents=True)
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True
    )

    # Initial commit without src/ to exercise base_source_export_failed
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "root without src"], check=True)
    no_src_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    # Commit with src/demo and CHANGELOG.md
    (repo / "src" / "demo" / "__init__.py").write_text(
        '"""Demo package."""\n\n'
        "def stable(x: int) -> int:\n    return x\n\n"
        "def legacy(x: int) -> int:\n    return x\n",
        encoding="utf-8",
    )
    changelog_base = (
        "# Changelog\n\nIntro note.\n\n## [Unreleased]\n\n"
        "### Added\n\n- Keep `legacy` mentioned only in Added.\n\n"
        "## [0.1.0]\n\n### Removed\n\n- Historical `demo.legacy` note.\n"
    )
    (repo / "CHANGELOG.md").write_text(changelog_base, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add demo package"], check=True)
    base_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    # 1. Clean comparison (no breaks) -> exit 0 in text and JSON
    assert check_api_breaks(repo, base=base_sha, package="demo") == (0, ())
    out_txt = io.StringIO()
    assert (
        api_main(["--root", str(repo), "--package", "demo", "--base", base_sha], stdout=out_txt)
        == 0
    )
    assert "api_breaks: pass" in out_txt.getvalue()
    out_json = io.StringIO()
    assert (
        api_main(
            ["--root", str(repo), "--package", "demo", "--base", base_sha, "--json"],
            stdout=out_json,
        )
        == 0
    )
    assert json.loads(out_json.getvalue())["status"] == "pass"

    # A Git tree may contain links, which must never become files in the API snapshot.
    target = (
        subprocess.check_output(
            ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
            input=b"__init__.py",
        )
        .decode()
        .strip()
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "update-index",
            "--add",
            "--cacheinfo",
            f"120000,{target},src/demo/alias.py",
        ],
        check=True,
    )
    tree = subprocess.check_output(["git", "-C", str(repo), "write-tree"], text=True).strip()
    linked = subprocess.check_output(
        ["git", "-C", str(repo), "commit-tree", tree, "-p", base_sha, "-m", "add source link"],
        text=True,
    ).strip()
    assert check_api_breaks(repo, base=linked, package="demo") == (
        2,
        ("base_source_export_failed",),
    )
    subprocess.run(["git", "-C", str(repo), "restore", "--staged", "src/demo/alias.py"], check=True)

    # A source root must be a directory and all names must be portable.
    def tree_with(item: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(repo), "mktree"], input=item, text=True
        ).strip()

    bad_name = tree_with(f"100644 blob {target}\tbad:name.py\n")
    for tree_entry in (f"100644 blob {target}", f"040000 tree {bad_name}"):
        bad_root = tree_with(f"{tree_entry}\tsrc\n")
        bad_src = subprocess.check_output(
            ["git", "-C", str(repo), "commit-tree", bad_root, "-m", "invalid source root"],
            text=True,
        ).strip()
        assert check_api_breaks(repo, base=bad_src, package="demo") == (
            2,
            ("base_source_export_failed",),
        )

    # 2. All-zero base resolves via merge-base against default_branch
    assert check_api_breaks(repo, base="0" * 40, package="demo", default_branch="main") == (0, ())
    assert check_api_breaks(
        repo, base="0" * 40, package="demo", default_branch="nonexistent-branch"
    ) == (2, ("invalid_base_revision",))

    # 3. Remove public function `legacy` without declaring under Unreleased Changed/Removed -> 1
    (repo / "src" / "demo" / "__init__.py").write_text(
        '"""Demo package."""\n\ndef stable(x: int) -> int:\n    return x\n',
        encoding="utf-8",
    )
    assert check_api_breaks(repo, base=base_sha, package="demo") == (1, ("demo.legacy",))
    out_brk = io.StringIO()
    assert (
        api_main(["--root", str(repo), "--package", "demo", "--base", base_sha], stdout=out_brk)
        == 1
    )
    assert "api_breaks: breaking" in out_brk.getvalue()
    assert "demo.legacy" in out_brk.getvalue()

    # 4. Declare `demo.legacy` under ## [Unreleased] -> ### Removed (and `legacy` under Changed)
    (repo / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Removed\n\n- Dropped demo.legacy.\n",
        encoding="utf-8",
    )
    assert check_api_breaks(repo, base=base_sha, package="demo") == (0, ())
    (repo / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Changed\n\n- Replaced `legacy`.\n",
        encoding="utf-8",
    )
    assert check_api_breaks(repo, base=base_sha, package="demo") == (0, ())

    # 5. Fail-closed refusal branches -> exit 2
    assert check_api_breaks(repo, base="--evil", package="demo") == (2, ("invalid_base_revision",))
    assert check_api_breaks(repo, base="deadbeef0000", package="demo") == (
        2,
        ("invalid_base_revision",),
    )
    assert check_api_breaks(repo, base=no_src_sha, package="demo") == (
        2,
        ("base_source_export_failed",),
    )
    assert check_api_breaks(repo, base=base_sha, package="nonexistent_pkg") == (
        2,
        ("griffe_load_failed",),
    )
    out_ref = io.StringIO()
    assert (
        api_main(
            ["--root", str(repo), "--package", "demo", "--base=--evil", "--json"],
            stdout=out_ref,
        )
        == 2
    )
    assert json.loads(out_ref.getvalue())["status"] == "refused"

    (repo / "CHANGELOG.md").unlink()
    assert check_api_breaks(repo, base=base_sha, package="demo") == (2, ("missing_changelog",))
    (repo / "CHANGELOG.md").write_text(changelog_base, encoding="utf-8")

    # 6. Read the baseline without an external Git binary.
    expected = (1, ("demo.legacy",))
    assert check_api_breaks(repo, base="HEAD", package="demo") == expected
    original_path = os.environ.get("PATH")
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-P",
            "tools/check_api_breaks.py",
            "--root",
            str(repo),
            "--package",
            "demo",
            "--base",
            "HEAD",
            "--json",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, "PATH": "", "PYTHONPATH": str(REPO_ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert os.environ.get("PATH") == original_path
    assert result.returncode == expected[0], result.stderr
    assert result.stderr == ""
    assert json.loads(result.stdout) == {
        "gate": "api_breaks",
        "status": "breaking",
        "details": list(expected[1]),
    }

    assert api_main(["--help"], stdout=io.StringIO()) == 0
    assert api_main(["--unknown-flag"], stdout=io.StringIO()) == 4


def test_a_changed_interface_is_declared_in_a_removal_fragment(tmp_path: Path) -> None:
    """The interface gate reads the removal fragments, and no other fragment and no header."""
    repo = tmp_path / "repo"
    source, fragments = repo / "src/demo/__init__.py", repo / "changelog.d"
    source.parent.mkdir(parents=True)
    fragments.mkdir()
    source.write_text('"""Demo."""\n\ndef load(x: int) -> int:\n    return x\n', encoding="utf-8")
    (repo / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n", encoding="utf-8")
    who = ["-c", "user.name=Test", "-c", "user.email=t@example.invalid"]
    for command in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "base"]):
        subprocess.run(["git", "-C", str(repo), *who, *command], check=True)
    changed = '"""Demo."""\n\ndef load(x: int, y: int) -> int:\n    return x + y\n'
    source.write_text(changed, encoding="utf-8")
    undeclared = (1, ("demo.load",))
    assert check_api_breaks(repo, base="HEAD", package="demo") == undeclared
    (fragments / "second.bugfix.md").write_text("`demo.load` adds two.\n", encoding="utf-8")
    declaration = fragments / "second.removal.md"
    declaration.write_text("<!--\ndemo.load\n-->\nAn argument is new.\n", encoding="utf-8")
    assert check_api_breaks(repo, base="HEAD", package="demo") == undeclared
    declaration.write_text("<!--\nheader\n-->\n`demo.load` needs `y`.\n", encoding="utf-8")
    assert check_api_breaks(repo, base="HEAD", package="demo") == (0, ())


def test_owner_brand_marks_reuse_override_and_kit_digests() -> None:
    """Pin REUSE override licence, licence text and Brand Kit v2 digests for all three logos."""
    expected_digests = {
        "docs/assets/anulum_logo.png": (
            "04fa97403103849e304dc7a7b306ac89d0b33f11686903a7a6aa165c553243b0"
        ),
        "docs/assets/anulum_logo_company.jpg": (
            "9da6307f95e6873a8cfd832711198585f3c941643ba34e294ecdee75c969ac98"
        ),
        "docs/assets/fortis_studio_logo.jpg": (
            "2ca030309b1c4a8dafcf0cf9de57d2b44fa6ff7725aa915ddb1bdd4718dc9b06"
        ),
    }
    for rel, expected_sha in expected_digests.items():
        actual_sha = hashlib.sha256((REPO_ROOT / rel).read_bytes()).hexdigest()
        assert actual_sha == expected_sha, rel

    reuse_doc = tomllib.loads((REPO_ROOT / "REUSE.toml").read_text(encoding="utf-8"))
    annotations = reuse_doc["annotations"]
    brand_ann = [
        ann
        for ann in annotations
        if ann.get("SPDX-License-Identifier") == "LicenseRef-Owner-Supplied-Emblem"
    ]
    assert len(brand_ann) == 1
    assert brand_ann[0]["precedence"] == "override"
    assert set(brand_ann[0]["path"]) == set(expected_digests)

    emblem_text = (REPO_ROOT / "LICENSES/LicenseRef-Owner-Supplied-Emblem.txt").read_text(
        encoding="utf-8"
    )
    for rel in expected_digests:
        assert rel in emblem_text, rel


def test_public_coverage_delivery_scope() -> None:
    """Only a successful public main push can export the full Python coverage report."""
    ci = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text())
    steps = ci["jobs"]["validation"]["steps"]
    validation, export, publish, verify = steps[-4:]
    assert "--cov=ordinantia --cov=tools --cov-branch --cov-fail-under=100" in validation["run"]
    assert (
        export["run"]
        == '"$RUNNER_TEMP/ordinantia-validation/bin/python" -m coverage xml -o coverage.xml'
    )
    assert (
        export["if"]
        == publish["if"]
        == verify["if"]
        == (
            "github.event_name == 'push' && github.repository == 'anulum/ordinantia' && "
            "github.event.repository.visibility == 'public' && github.ref == 'refs/heads/main' && "
            "matrix.python-version == '3.12'"
        )
    )
    assert publish["uses"].startswith("codecov/codecov-action@")
    assert publish["with"]["slug"] == "anulum/ordinantia"
    assert publish["with"]["override_commit"] == "${{ github.sha }}"
    assert (
        "https://api.codecov.io/api/v2/gh/anulum/repos/ordinantia/commits/$GITHUB_SHA/"
        in verify["run"]
    )
    assert "secrets." not in verify["run"]
    assert publish["with"]["files"] == "./coverage.xml"
    assert publish["with"]["disable_search"] is True
    assert publish["with"]["fail_ci_if_error"] is True
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    destination = "https://codecov.io/gh/anulum/ordinantia"
    assert readme.count(f'<a href="{destination}">') == 1
    assert f'src="{destination}/branch/main/graph/badge.svg"' in readme
    assert "Public coverage reporting is pending hosted validation." not in readme


def test_public_coverage_receipt(tmp_path: Path) -> None:
    """Exercise the exact workflow parser against valid, misplaced and incomplete reports."""
    ci = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text())
    script = ci["jobs"]["validation"]["steps"][-1]["run"]
    parser = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    sha = "a" * 40
    report = tmp_path / "report.json"
    valid = dict(
        commitid=sha, branch="main", state="complete", totals=dict(lines=23, coverage=97.5)
    )
    for change in (
        {},
        dict(commitid="b" * 40),
        dict(state="pending"),
        dict(branch="other"),
        dict(totals=None),
        dict(totals=dict(lines=0, coverage=100)),
        dict(totals=dict(lines=1, coverage=True)),
        dict(totals=dict(lines=23, coverage=101)),
    ):
        report.write_text(json.dumps({**valid, **change}), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", "-", str(report), sha], input=parser, text=True, check=False
        )
        assert result.returncode == int(bool(change))


def test_locked_release_build_and_dependency_review() -> None:
    """Check the release pipeline against the reviewed action and toolchain."""
    workflows = REPO_ROOT / ".github/workflows"
    review = (workflows / "dependency-review.yml").read_text()
    assert "actions/dependency-review-action@bbc44d14a204704ccc493733616cd1e93a0321ec" in review
    ci = yaml.safe_load((workflows / "ci.yml").read_text())
    build = ci["jobs"]["validation"]["steps"][-4]["run"]
    assert build.index("umask 0022") < build.index("git archive") < build.index("uv build")
    assert 'uv build --no-build-isolation --python "$tools/bin/python"' in build
    assert "python tools/normalize_wheel.py" in build
    assert "item.external_attr" in build and "0o644" in build
    (backend,) = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["build-system"][
        "requires"
    ]
    assert backend.startswith("setuptools==")
    assert backend in (REPO_ROOT / "requirements-dev.in").read_text().splitlines()
    assert backend + " " in (REPO_ROOT / "requirements-dev.txt").read_text()


def test_release_permissions_preserve_contents(tmp_path: Path) -> None:
    """Canonicalise pure files only and preserve every byte covered by RECORD."""
    wheel = tmp_path / "build output" / "package.whl"
    wheel.parent.mkdir()
    outputs = set()
    for mode in (0o600, 0o644, 0o664, 0o755):
        with zipfile.ZipFile(wheel, "w") as archive:
            entry = zipfile.ZipInfo("module.py", (2024, 6, 1, 10, 0, 2))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100000 | mode) << 16
            archive.writestr(entry, b"content")
            record = zipfile.ZipInfo("example.dist-info/RECORD", (2024, 6, 1, 10, 0, 4))
            record.external_attr = 0o100664 << 16
            archive.writestr(record, b"record")
        original = wheel.read_bytes()
        command = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "tools/normalize_wheel.py"), str(wheel)],
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert command.stdout == b""
        if mode == 0o755:
            assert command.returncode == 1
            assert command.stderr.rstrip().endswith(
                b"ValueError: unexpected wheel member mode for module.py"
            )
            assert wheel.read_bytes() == original
            with pytest.raises(ValueError, match="unexpected wheel member mode"):
                normalize(wheel)
            assert wheel.read_bytes() == original
            continue
        assert command.returncode == 0
        assert command.stderr == b""
        with zipfile.ZipFile(wheel) as result:
            assert result.namelist() == ["module.py", "example.dist-info/RECORD"]
            module, metadata = result.infolist()
            assert module.date_time == (2024, 6, 1, 10, 0, 2)
            assert metadata.date_time == (2024, 6, 1, 10, 0, 4)
            assert module.compress_type == zipfile.ZIP_DEFLATED
            assert metadata.compress_type == zipfile.ZIP_STORED
            assert [result.read(i) for i in result.infolist()] == [b"content", b"record"]
            assert all(i.external_attr >> 16 == 0o100644 for i in result.infolist())
        outputs.add(wheel.read_bytes())
    assert len(outputs) == 1


def test_ci_base_for_replacement_root_and_ordinary_pushes(tmp_path: Path) -> None:
    """Only a genuine root push can replace a nonempty event base with HEAD."""
    workflow = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    selector = workflow[workflow.index("BASE_SHA=") : workflow.index('tools="$RUNNER_TEMP')]
    script = "PR_BASE_SHA=$1; PUSH_BEFORE_SHA=$2\n" + selector + 'echo "$BASE_SHA"'

    def base(before: str, pr: str = "") -> str:
        return subprocess.check_output(
            ["bash", "-eu", "-c", script, "base", pr, before], cwd=tmp_path, text=True
        ).strip()

    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    commit = [
        "git",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "--allow-empty",
        "-qm",
    ]
    subprocess.run([*commit, "root"], cwd=tmp_path, check=True)
    assert base("a" * 40) == base("0" * 40) == "HEAD"
    assert base("a" * 40, "b" * 40) == "b" * 40
    subprocess.run([*commit, "next"], cwd=tmp_path, check=True)
    assert base("a" * 40) == "a" * 40
    assert base("") == base("0" * 40) == "HEAD~1"

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for D09 r3 59-standard scanner, E1–E3 enforcement, P10 README & OD-5 aggregate
"""Verify D09 r3 scanner, E1–E3 rules, Checker r8 P10 README round-trip, badges & R2 citations."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import subprocess
from pathlib import Path
from typing import cast

import pytest

from ordinantia.cli import main
from ordinantia.dry_run import EphemeralSigningKey
from ordinantia.generators import (
    BASELINE_LICENCE_STATEMENT,
    DSSE_PAYLOAD_TYPE_IN_TOTO,
    HYBRID_RESERVATION_SENTENCE,
    PENDING_REGENERATION_MARKER,
    build_inhouse_ai_statement,
    compute_effective_profile_lock,
    generate_compliance_md,
    generate_conformance_attestation,
    generate_discoverability_metadata,
    generate_ecosystem_profile_aggregate,
    generate_practices_md,
    generate_public_agents_md,
    render_readme_standards_section,
)
from ordinantia.scanner import resolve_git_head_row_artifacts, scan_repository_evidence
from ordinantia.schema_validation import validate_instance
from ordinantia.standard_packs import sealed_owner_decision_dates
from ordinantia.validator import validate_work_bundle

_SHA_EVID = "e" * 64
_SHA_EVID_2 = "d" * 64
_SHA_TOOL = "f" * 64
_SHA_CHK = "c" * 64
_SHA_MAP = "b" * 64
_SHA_ART_1 = "1" * 64
_SHA_ART_2 = "2" * 64

_P10_RESERVATION_RE = re.compile(
    r"^(#{1,6})\s+[^\n]*(?:text[- ]and[- ]data[- ]mining|\bTDM\b|scraping)[^\n]*$",
    re.IGNORECASE | re.MULTILINE,
)


def _checker_r8_readme_end_order(readme: str) -> bool:
    """Exact mirror of Checker r8 P10 ``readme_end_order``."""
    found: dict[str, re.Match[str]] = {}
    for key in ("standards:start", "standards:end", "logo-block:start", "logo-block:end"):
        hits = list(re.finditer(rf"<!--\s*{re.escape(key)}\s*-->", readme))
        if len(hits) != 1:
            return False
        found[key] = hits[0]
    s0, s1, l0, l1 = (
        found[k] for k in ("standards:start", "standards:end", "logo-block:start", "logo-block:end")
    )
    if not s0.end() <= s1.start() < s1.end() <= l0.start() < l0.end() <= l1.start():
        return False
    if not re.search(r"^## Standards\s*$", readme[s0.end() : s1.start()], re.MULTILINE):
        return False
    if readme[s1.end() : l0.start()].strip():
        return False
    tail = readme[l1.end() :].lstrip("\n\r\t ")
    first = _P10_RESERVATION_RE.match(tail)
    if not first:
        return False
    level = len(first.group(1))
    return not re.search(rf"^#{{1,{level}}}\s", tail[first.end() :], re.MULTILINE)


def _init_git_repo(repo: Path) -> None:
    """Initialise a local Git repository and commit all files under ``repo``."""
    env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "HOME": str(repo.parent),
    }
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True, env=env)


def _sample_profile(
    *,
    repository: str = "alpha-core",
    licence: str = "AGPL-3.0-or-later",
    hybrid_ref: str | None = None,
    deployable: bool = False,
    reg_text: str | None = None,
    reg_sha: str | None = None,
    k2_attested: bool = False,
) -> dict[str, object]:
    prof: dict[str, object] = {
        "repository": repository,
        "release_version": "0.1.0",
        "licence": licence,
        "scope_domains": ["general"],
        "deployable_and_sellable": deployable,
        "production_k2_release_attested": k2_attested,
        "pending_signoff_count": 32,
        "topics": ["Python", "verification", "python", " "],
        "repository_url": f"https://example.org/{repository}",
        "standards": [
            {
                "standard_id": "reuse-3.3-spdx",
                "title": "FSFE REUSE Specification 3.3 and SPDX 2.3/3.0 Expressions",
                "edition_or_version": "3.3",
                "status": "conformance-tested",
                "checker_rows": ["F38"],
                "evidence_artifacts": [{"path": "reuse lint report", "sha256": _SHA_TOOL}],
                "evidence_sha256": _SHA_TOOL,
            },
            {
                "standard_id": "pep-561-typed-packages",
                "title": "PEP 561 Distributing and Packaging Type Information",
                "edition_or_version": "PEP 561",
                "status": "implements",
                "checker_rows": ["C01", "F04"],
                "evidence_artifacts": [
                    {"path": "pyproject.toml", "sha256": _SHA_ART_1},
                    {"path": "src/alpha/py.typed", "sha256": _SHA_ART_2},
                ],
                "evidence_sha256": _SHA_EVID,
            },
            {
                "standard_id": "openssf-best-practices",
                "title": "OpenSSF Best Practices Badge Criteria",
                "edition_or_version": "current",
                "status": "aligned",
                "checker_rows": ["F01", "P03"],
            },
            {
                "standard_id": "codemeta-citation-cff",
                "title": "CodeMeta 3.0 and CITATION.cff 1.2 Software Citation Metadata",
                "edition_or_version": "3.0/1.2",
                "status": "aligned",
                "checker_rows": ["F02"],
            },
            {
                "standard_id": "iso-29110-9001-33001",
                "title": "ISO/IEC 29110 Entry Profile",
                "edition_or_version": "current",
                "status": "planned",
                "applicability_signed_off": True,
            },
        ],
    }
    if hybrid_ref is not None:
        prof["hybrid_owner_decision_ref"] = hybrid_ref
    if reg_text is not None:
        prof["regulatory_determination_text"] = reg_text
    if reg_sha is not None:
        prof["regulatory_determination_sha256"] = reg_sha
    return prof


def test_r41_59_standard_scanner_e1_e2_e3_git_artifacts_and_blockers(
    tmp_path: Path,
) -> None:
    """Scanner enforces E1 per-standard Git artefacts, E2 framework cap, E3 sign-off and R41–43."""
    repo = tmp_path / "sample-repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "src" / "sample").mkdir(parents=True)
    (repo / "docs").mkdir()
    (repo / "assets").mkdir()
    (repo / "fonts").mkdir()

    (repo / "REUSE.toml").write_text(
        '[[annotations]]\npath = "assets/*.png"\n'
        'SPDX-License-Identifier = "CC-BY-4.0"\n'
        '[[annotations]]\npath = ["fonts/*.woff2", ""]\n'
        'SPDX-License-Identifier = "OFL-1.1"\n',
        encoding="utf-8",
    )
    (repo / "NOTICE.md").write_text("Notice.\n", encoding="utf-8")
    (repo / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    (repo / "CITATION.cff").write_text("cff-version: 1.2.0\n", encoding="utf-8")
    (repo / ".zenodo.json").write_text('{"title": "Sample"}\n', encoding="utf-8")
    (repo / "codemeta.json").write_text("{}\n", encoding="utf-8")
    (repo / ".editorconfig").write_text("root = true\n", encoding="utf-8")
    (repo / "docs" / "llms.txt").write_text("# Overview\n", encoding="utf-8")
    (repo / "src" / "sample" / "py.typed").write_text("", encoding="utf-8")
    (repo / ".github" / "workflows" / "sbom.yml").write_text(
        "# SPDX-" + "License-Identifier: AGPL-3.0-or-later\nname: sbom\n# cyclonedx osv-scanner\n",
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "plain.yml").write_text(
        "# SPDX-" + "License-Identifier: AGPL-3.0-or-later\nname: plain\n",
        encoding="utf-8",
    )
    (repo / ".pre-commit-config.yaml").write_text(
        "repos:\n  - id: commit-msg\n",
        encoding="utf-8",
    )
    (repo / "pyproject.toml").write_text(
        "[project]\nname = 'sample'\n[tool.mypy]\nstrict = true\n",
        encoding="utf-8",
    )
    (repo / "assets" / "logo.png").write_bytes(b"png")
    (repo / "fonts" / "ui.woff2").write_bytes(b"font")
    (repo / "icon.png").write_bytes(b"png")
    (repo / "icon.png.license").write_text(
        "SPDX-" + "License-Identifier: CC-BY-4.0\n", encoding="utf-8"
    )
    (repo / "weights.safetensors").write_bytes(b"safe")

    _init_git_repo(repo)
    (repo / ".git" / "ignored.pkl").write_bytes(b"ignored-internal")

    # Direct Git HEAD resolver checks (real repo + missing repo fail-empty)
    f07_arts = resolve_git_head_row_artifacts(repo / ".git", ("F07", "F34", "UNKNOWN"))
    assert [a["path"] for a in f07_arts] == [".editorconfig", ".github/workflows/sbom.yml"]
    assert resolve_git_head_row_artifacts(tmp_path / "missing.git", ("F34",)) == []

    # 1. Pure candidate scan omits unsigned default planned rows (E3) and never self-promotes
    clean = scan_repository_evidence(repo)
    assert clean["mode"] == "candidate_emitter_only"
    assert clean["catalog_size"] == 59
    assert clean["blocking_findings"] == []
    assert clean["triage_items"] == []
    cands = cast(list[dict[str, object]], clean["candidates"])
    assert cands and all(c["status"] == "aligned" for c in cands)
    assert int(cast(int, clean["pending_signoff_count"])) > 20

    # 2. Signed-off scan with checker r8 rows + Git HEAD per-standard artefacts (E1),
    #    framework cap (E2), and group sign-off (E3)
    full_dom = scan_repository_evidence(
        None,
        repository_name="quantum-web-flagship",
        scope_domains={"general", "quantum-computing", "web-publishing"},
        deployable_and_sellable=True,
        include_watch=True,
        checker_row_statuses={
            "F38": "y",
            "F34": "y",
            "F02": "y",
            "F03": "gap",
            "F07": "y",
            "F17": "y",
            "F18": "y",
            "F01": "y",
            "P03": "y",
            "C01": "y",
            "F04": "y",
            "F19": "gap",
        },
        checker_evidence_sha256=_SHA_CHK,
        git_dir=repo / ".git",
        row_artifacts={
            "nist-ssdf-sp-800-218": [
                {"path": "docs/ssdf-mapping.json", "sha256": _SHA_ART_1},
            ]
        },
        tool_verifications={
            "reuse-3.3-spdx": _SHA_TOOL,
            "owasp-asvs-masvs-agentic": _SHA_EVID_2,
        },
        verified_test_evidence={
            "openssf-best-practices": {"status": "certified", "evidence_sha256": _SHA_EVID}
        },
        practice_mappings={
            "openssf-best-practices": {"mapping_sha256": _SHA_MAP, "badge_level": "silver"},
            "nist-ssdf-sp-800-218": {"mapping_sha256": _SHA_MAP},
        },
        signed_off_standards={"conventional-commits-1.0", "cen-clc-tr-18202-2025"},
    )
    assert full_dom["provenance_root_sha256"] == _SHA_CHK
    f_map = {
        str(c["standard_id"]): c for c in cast(list[dict[str, object]], full_dom["candidates"])
    }
    assert f_map["reuse-3.3-spdx"]["status"] == "conformance-tested"
    assert f_map["reuse-3.3-spdx"]["evidence_sha256"] == _SHA_TOOL
    assert f_map["editorconfig"]["status"] == "implements"
    assert f_map["editorconfig"]["evidence_sha256"] != _SHA_CHK
    assert f_map["iso-26324-doi"]["status"] == "implements"
    assert f_map["iso-26324-doi"]["evidence_sha256"] != f_map["editorconfig"]["evidence_sha256"]
    assert f_map["pep-561-typed-packages"]["status"] == "implements"
    assert f_map["codemeta-citation-cff"]["status"] == "aligned"
    assert f_map["conventional-commits-1.0"]["status"] == "planned"
    assert f_map["conventional-commits-1.0"]["applicability_signed_off"] is True
    assert "cen-clc-tr-18202-2025" in f_map
    assert "codata-2022" not in f_map  # E3: unsigned default planned row omitted!
    # E2: openssf & nist-ssdf promoted with mappings; owasp without mapping capped at aligned!
    assert f_map["openssf-best-practices"]["status"] == "certified"
    assert f_map["openssf-best-practices"]["achieved_badge_level"] == "silver"
    assert f_map["nist-ssdf-sp-800-218"]["status"] == "implements"
    assert f_map["owasp-asvs-masvs-agentic"]["status"] == "aligned"
    assert f_map["owasp-asvs-masvs-agentic"]["evidence_sha256"] is None

    # E2: framework standard with all checker rows 'y' but no practice_mappings caps at aligned
    fw_capped = scan_repository_evidence(
        None,
        checker_row_statuses={"F01": "y", "P03": "y"},
        checker_evidence_sha256=_SHA_CHK,
        applicability_signed_off=True,
    )
    fw_map = {
        str(c["standard_id"]): c for c in cast(list[dict[str, object]], fw_capped["candidates"])
    }
    assert fw_map["openssf-best-practices"]["status"] == "aligned"
    assert fw_map["openssf-best-practices"]["evidence_sha256"] is None

    # Unnamed repo_root=None defaults cleanly to 'unknown'
    assert scan_repository_evidence(None)["repository"] == "unknown"

    # 3. Fail-closed validation of malformed digests, missing per-standard artefacts & E2 mappings
    with pytest.raises(ValueError, match="checker_evidence_sha256"):
        scan_repository_evidence(None, checker_row_statuses={"F38": "y"})
    with pytest.raises(ValueError, match="tool verification"):
        scan_repository_evidence(None, tool_verifications={"reuse-3.3-spdx": "short"})
    with pytest.raises(ValueError, match="R41"):
        scan_repository_evidence(
            repo,
            verified_test_evidence={
                "reuse-3.3-spdx": {"status": "implements", "evidence_sha256": "short"}
            },
        )
    with pytest.raises(ValueError, match="E1/R41"):
        scan_repository_evidence(
            None,
            checker_row_statuses={"F34": "y"},
            checker_evidence_sha256=_SHA_CHK,
        )
    with pytest.raises(ValueError, match="VAL-30/E2"):
        scan_repository_evidence(
            None,
            verified_test_evidence={
                "nist-ssdf-sp-800-218": {"status": "implements", "evidence_sha256": _SHA_EVID}
            },
            practice_mappings={"nist-ssdf-sp-800-218": {"mapping_sha256": "short"}},
        )
    with pytest.raises(ValueError, match="badge_level"):
        scan_repository_evidence(
            None,
            verified_test_evidence={
                "openssf-best-practices": {"status": "implements", "evidence_sha256": _SHA_EVID}
            },
            practice_mappings={
                "openssf-best-practices": {"mapping_sha256": _SHA_MAP, "badge_level": "platinum"}
            },
        )

    # 4. CLI scan-evidence pass
    out_ok = io.StringIO()
    assert main(["scan-evidence", "--root", str(repo), "--json"], stdout=out_ok) == 0
    assert json.loads(out_ok.getvalue())["status"] == "pass"

    # 5. R42 pickle, R43 unlicensed media, R41-PROCESSOR undeclared processor, R41-TRIAGE binary
    (repo / "model.pkl").write_bytes(b"pickle")
    (repo / "unlicensed.ttf").write_bytes(b"font")
    (repo / "blob.bin").write_bytes(b"binary")
    (repo / "requirements.txt").write_text("sentry-sdk>=2.0\n", encoding="utf-8")
    (repo / "REUSE.toml").unlink()
    bad = scan_repository_evidence(repo)
    rules = {f["rule"] for f in cast(list[dict[str, str]], bad["blocking_findings"])}
    assert rules == {"R42", "R43", "R41-PROCESSOR"}
    assert len(cast(list[object], bad["triage_items"])) == 1

    declared_res = scan_repository_evidence(repo, declared_processors={"sentry-sdk"})
    declared_rules = {
        f["rule"] for f in cast(list[dict[str, str]], declared_res["blocking_findings"])
    }
    assert declared_rules == {"R42", "R43"}

    out_bad = io.StringIO()
    assert main(["scan-evidence", "--root", str(repo), "--json"], stdout=out_bad) == 2
    assert json.loads(out_bad.getvalue())["status"] == "refused"


def test_generators_e1_e2_e3_p10_readme_badges_r2_citations_and_od5_aggregate(
    tmp_path: Path,
) -> None:
    """Verify CEO/RIGOR E1–E3, RIGOR R1/R2/N1 and CEO F1–F3 across all D09 r3 generators."""
    coord = tmp_path / "coord"
    (coord / "handovers" / "ALPHA").mkdir(parents=True)
    dec = coord / "handovers" / "ALPHA" / "OWNER_DECISION_20261207T001546Z_Apache-2.0.md"
    dec.write_text("# Apache-2.0 exception\n", encoding="utf-8")
    dec_sha = hashlib.sha256(dec.read_bytes()).hexdigest()
    citation = f"Decision record: sha256:{dec_sha}"

    dateless = coord / "handovers" / "ALPHA" / "OWNER_DECISION_undated.md"
    dateless.write_text("# No date recorded here\n", encoding="utf-8")
    dateless_sha = hashlib.sha256(dateless.read_bytes()).hexdigest()
    (coord / "handovers" / "ALPHA" / "OWNER_DECISION_dir.md").mkdir()
    assert sealed_owner_decision_dates(coord) == {dec_sha: "2026-12-07"}
    assert sealed_owner_decision_dates(tmp_path / "missing_coord") == {}
    flat_coord = tmp_path / "flat_coord"
    (flat_coord / "SUB").mkdir(parents=True)
    flat_dec = flat_coord / "SUB" / "OWNER_DECISION_2026-12-07_flat.md"
    flat_dec.write_text("# Flat\n", encoding="utf-8")
    assert len(sealed_owner_decision_dates(flat_coord)) == 1

    # 1. Baseline COMPLIANCE.md (per-standard E1 evidence cells + E2 framework aligned note)
    base_prof = _sample_profile(deployable=False)
    comp_base = generate_compliance_md(
        base_prof,
        existing_text=f"{PENDING_REGENERATION_MARKER}\n# Old hand-written\n",
    )
    assert PENDING_REGENERATION_MARKER not in comp_base
    assert "Replaced pending-regeneration hand-written marker." in comp_base
    assert BASELINE_LICENCE_STATEMENT in comp_base
    assert "not yet applicable" in comp_base
    assert "rows `F38`" in comp_base
    assert "rows `C01, F04`" in comp_base
    assert "(practice mapping pending)" in comp_base
    assert "(partial)" in comp_base
    assert "REUSE 3.3 provenance headers" in comp_base
    assert "cryptographically signed release attestations" not in comp_base

    # Exercise public_ci_run_url, plain evidence_sha256, and mapped framework badge formatting
    rich_prof: dict[str, object] = {
        **base_prof,
        "standards": [
            {
                "standard_id": "editorconfig",
                "title": "EditorConfig",
                "status": "implements",
                "public_ci_run_url": "https://example.org/runs/1",
            },
            {
                "standard_id": "iso-26324-doi",
                "title": "ISO 26324 DOI",
                "status": "implements",
                "evidence_sha256": _SHA_EVID,
            },
            {
                "standard_id": "openssf-best-practices",
                "title": "OpenSSF Best Practices",
                "status": "implements",
                "evidence_artifacts": [{"path": "docs/openssf.json", "sha256": _SHA_ART_1}],
                "evidence_sha256": _SHA_ART_1,
                "practice_mapping_sha256": _SHA_MAP,
                "achieved_badge_level": "passing",
            },
            {
                "standard_id": "nist-ssdf-sp-800-218",
                "title": "NIST SSDF",
                "status": "implements",
                "evidence_sha256": _SHA_ART_2,
                "practice_mapping_sha256": _SHA_MAP,
            },
            {
                "standard_id": "cyclonedx-1.6-purl-cle",
                "title": "CycloneDX",
                "status": "implements",
                "checker_rows": ["F07"],
                "evidence_artifacts": [
                    {"path": ".github/workflows/sbom.yml", "sha256": _SHA_EVID_2}
                ],
                "evidence_sha256": _SHA_EVID_2,
            },
            {
                "standard_id": "osv-schema",
                "title": "OSV Schema",
                "status": "implements",
                "checker_rows": ["F09"],
                "evidence_artifacts": [
                    {"path": ".github/workflows/sbom.yml", "sha256": _SHA_EVID_2}
                ],
                "evidence_sha256": _SHA_EVID_2,
            },
        ],
    }
    comp_rich = generate_compliance_md(rich_prof)
    assert "https://example.org/runs/1" in comp_rich
    assert "badge `passing`" in comp_rich
    assert f"mapping `sha256:{_SHA_MAP[:16]}…`" in comp_rich

    # 2. RIGOR R2: non-baseline Apache-2.0 repo omits AGPL baseline and uses Owner citation form
    apache_prof = _sample_profile(
        repository="RIGOR-FOUNDRY",
        licence="Apache-2.0",
        hybrid_ref=citation,
        deployable=True,
    )
    reuse_txt = 'SPDX-License-Identifier = "Apache-2.0"\nSPDX-License-Identifier = "MIT"\n'
    comp_apache = generate_compliance_md(
        apache_prof,
        coord_root=coord,
        reuse_toml_text=reuse_txt,
    )
    assert "AGPL-3.0-or-later (baseline)" not in comp_apache
    assert (
        "Apache-2.0, by decision of the rights holder (2026-12-07). "
        f"Decision record: sha256:{dec_sha}" in comp_apache
    )
    assert HYBRID_RESERVATION_SENTENCE in comp_apache
    assert "Apache-2.0, MIT" in comp_apache
    assert "pending determination" in comp_apache

    with pytest.raises(ValueError, match="sealed decision date missing"):
        generate_compliance_md(
            _sample_profile(
                licence="Apache-2.0",
                hybrid_ref=f"Decision record: sha256:{dateless_sha}",
            ),
            sealed_decision_digests=frozenset({dateless_sha}),
        )

    r21_prof = _sample_profile(
        deployable=True,
        reg_text="CRA manufacturer role determined",
        reg_sha=dec_sha,
    )
    comp_det = generate_compliance_md(
        r21_prof,
        sealed_decision_dates={dec_sha: "2026-12-07"},
        reuse_toml_text="# no spdx lines\n",
    )
    assert (
        "CRA manufacturer role determined, by decision of the rights holder (2026-12-07). "
        f"Decision record: sha256:{dec_sha}" in comp_det
    )

    # 3. Evidence-gated AI statement (0, 1, 2 controls, K2 attested, plural)
    stmt_bare = build_inhouse_ai_statement(
        [
            {
                "standard_id": "iso-29110-9001-33001",
                "status": "planned",
                "applicability_signed_off": True,
            }
        ],
        plural=False,
    )
    assert "Verified engineering controls" not in stmt_bare
    stmt_one = build_inhouse_ai_statement(
        [
            {
                "standard_id": "reuse-3.3-spdx",
                "status": "conformance-tested",
                "evidence_sha256": _SHA_TOOL,
            }
        ],
        plural=False,
    )
    assert "Verified engineering controls include REUSE 3.3 provenance headers." in stmt_one
    stmt_k2 = build_inhouse_ai_statement(
        [
            {"standard_id": "reuse-3.3-spdx", "status": "implements", "evidence_sha256": _SHA_EVID},
            {"standard_id": "slsa-v1.0", "status": "implements", "evidence_sha256": _SHA_EVID_2},
        ],
        plural=True,
        production_k2_release_attested=True,
    )
    assert stmt_k2.startswith("These repositories are developed")
    assert "cryptographically signed release attestations" in stmt_k2

    # 4. PRACTICES.md and public AGENTS.md
    prac = generate_practices_md(base_prof)
    agents = generate_public_agents_md(base_prof)
    lock_sha = compute_effective_profile_lock(base_prof)
    assert f"effective_profile_lock=sha256:{lock_sha}" in prac
    assert "NIST SP 800-218" in prac
    assert "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS" in agents
    assert "cryptographically signed release attestations" not in agents

    # 5. RIGOR R1: Checker r8 P10 marker round-trip, badge survival & first-time insertion
    p10_ready = (
        "# Example\n\n"
        "## Licence\n\nApache-2.0.\n\n"
        "<!-- standards:start -->\n"
        "## Standards\n\n"
        "Old generated text.\n\n"
        "[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/1/badge)]"
        "(https://www.bestpractices.dev/projects/1)\n"
        "<!-- standards:end -->\n\n"
        "<!-- logo-block:start -->\n"
        '<p align="center"><img src="logo.svg" alt="Logo"></p>\n'
        "<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n\n"
        "Reserved.\n"
    )
    assert _checker_r8_readme_end_order(p10_ready)
    rendered = render_readme_standards_section(p10_ready, base_prof)
    assert _checker_r8_readme_end_order(rendered)
    assert "bestpractices.dev/projects/1/badge" in rendered
    assert rendered.count("<!-- standards:start -->") == 1
    assert rendered.count("<!-- standards:end -->") == 1

    first_readme = (
        "# Fresh\n\n"
        "## Licence\n\nAGPL-3.0-or-later.\n\n"
        "<!-- logo-block:start -->\n"
        '<p align="center"><img src="logo.svg" alt="Logo"></p>\n'
        "<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n\n"
        "Reserved.\n"
    )
    first_out = render_readme_standards_section(first_readme, base_prof)
    assert _checker_r8_readme_end_order(first_out)

    for bad_readme in (
        "# Missing logo block\n\n## TDM Reservation\n\nReserved.\n",
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n## Appendix\n",
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n"
        "## TDM Reservation\n\nReserved.\n\n## Extra Footer\n",
        "<!-- standards:start -->\n## Standards\n\n"
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n## TDM Reservation\n",
        "## Standards\n\nUnmarkered.\n\n"
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n## TDM Reservation\n",
    ):
        with pytest.raises(ValueError, match="OD-1/R35/P10"):
            render_readme_standards_section(bad_readme, base_prof)

    # 6. Conformance attestation (DSSE + in-toto Statement v1 + schema-valid predicate)
    signer = EphemeralSigningKey.generate_ephemeral("ephemeral-d09-test")
    dsse = generate_conformance_attestation(
        base_prof,
        signer=signer,
        generated_at_utc="2026-12-07T04:00:00Z",
    )
    assert dsse["payloadType"] == DSSE_PAYLOAD_TYPE_IN_TOTO
    decoded = json.loads(base64.b64decode(cast(str, dsse["payload"])).decode("utf-8"))
    assert validate_instance("conformance_predicate.v1", decoded["predicate"]) == ()
    with pytest.raises(ValueError):
        generate_conformance_attestation(
            base_prof,
            signer=signer,
            generated_at_utc="not-a-timestamp",
        )

    # 7. Validation failures: invalid status, R41 missing evidence, E1 omnibus reuse,
    #    E2 framework without mapping / openssf without badge, E3 unsigned planned, VAL-30 leak
    for bad_rows in (
        [{"standard_id": "s1", "title": "Good", "status": "gold"}],
        [{"standard_id": "s1", "title": "Good", "status": "implements"}],
        [{"standard_id": "s1", "title": "Tracks ALPHA-9 internally", "status": "aligned"}],
        [{"standard_id": "codata-2022", "title": "CODATA", "status": "planned"}],
        [
            {
                "standard_id": "nist-ssdf-sp-800-218",
                "title": "NIST SSDF",
                "status": "implements",
                "evidence_sha256": _SHA_EVID,
            }
        ],
        [
            {
                "standard_id": "openssf-best-practices",
                "title": "OpenSSF",
                "status": "implements",
                "evidence_sha256": _SHA_EVID,
                "practice_mapping_sha256": _SHA_MAP,
            }
        ],
        [
            {
                "standard_id": "editorconfig",
                "title": "EditorConfig",
                "status": "implements",
                "evidence_sha256": _SHA_CHK,
            },
            {
                "standard_id": "iso-26324-doi",
                "title": "ISO DOI",
                "status": "implements",
                "evidence_sha256": _SHA_CHK,
            },
        ],
    ):
        with pytest.raises(ValueError):
            generate_compliance_md({**base_prof, "standards": bad_rows})

    # 8. Discoverability (R37) and OD-5 Ecosystem Profile Aggregate (E1–E3 + R2)
    disc = generate_discoverability_metadata(base_prof)
    assert disc["topics"] == ["python", "verification"]
    agg = generate_ecosystem_profile_aggregate(
        [base_prof, apache_prof],
        coord_root=coord,
        provenance_root_label="Checker r8b flagships TSV",
        provenance_root_sha256=_SHA_CHK,
    )
    md_agg = str(agg["markdown"])
    assert len(cast(list[object], agg["repositories"])) == 2
    assert f"Provenance Root (Checker r8b flagships TSV):** `sha256:{_SHA_CHK}`" in md_agg
    assert "Applicability and EffectiveProfileLock Methodology" in md_agg
    assert "### `RIGOR-FOUNDRY`" in md_agg
    assert "`reuse-3.3-spdx`" in md_agg
    assert "by decision of the rights holder (2026-12-07)" in md_agg
    assert "These repositories are developed" in md_agg
    assert "cryptographically signed release attestations" not in md_agg
    # Aggregate without provenance_root_sha256 omits Provenance Root bullet cleanly
    agg_no_root = generate_ecosystem_profile_aggregate([base_prof])
    assert "Provenance Root" not in str(agg_no_root["markdown"])

    # 9. VAL-30 lock digest & badge overclaim guard
    clean_pub: dict[str, object] = {
        "public_surfaces": [
            {
                "surface": "COMPLIANCE.md",
                "content": comp_base
                + "\n![REUSE](https://api.reuse.software/badge/github.com/org/repo)\n"
                + "![Build](https://example.org/plain-build.svg)\n",
                "expected_lock_sha256": lock_sha,
            },
            {
                "surface": "draft_note.md",
                "is_public": False,
                "content": "ALPHA-9 internal draft note",
            },
        ]
    }
    assert validate_work_bundle(clean_pub) == ()
    bad_pub: dict[str, object] = {
        "public_surfaces": [
            {
                "surface": "COMPLIANCE.md",
                "content": "# Hand-edited without lock header\n"
                "![ISO 27001 Certified](https://img.shields.io/badge/ISO_27001-Certified-green)\n",
                "expected_lock_sha256": lock_sha,
            }
        ]
    }
    findings = validate_work_bundle(bad_pub)
    details = [f.detail for f in findings]
    assert any("EffectiveProfileLock mismatch" in d for d in details)
    assert any("self-asserted standard conformance badge" in d for d in details)

    # 10. CLI generate-surfaces subcommand
    prof_file = tmp_path / "profile.json"
    prof_file.write_text(json.dumps(base_prof), encoding="utf-8")
    out_dir = tmp_path / "generated"
    out_gen = io.StringIO()
    assert (
        main(
            [
                "generate-surfaces",
                "--profile",
                str(prof_file),
                "--output-dir",
                str(out_dir),
                "--json",
            ],
            stdout=out_gen,
        )
        == 0
    )
    assert json.loads(out_gen.getvalue())["effective_profile_lock_sha256"] == lock_sha
    assert (out_dir / "COMPLIANCE.md").is_file()
    assert (out_dir / "PRACTICES.md").is_file()
    assert (out_dir / "AGENTS.md").is_file()
    assert (out_dir / "discoverability.json").is_file()

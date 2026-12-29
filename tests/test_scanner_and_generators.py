# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for D09 r4 59-standard scanner, publication gate, E1–E3, P10 README & OD-5
"""Verify D09 r4 scanner, publication gate, E1–E3 rules, P10 README round-trip & R2 citations."""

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
    AGGREGATE_HEADER_RE,
    APPROVED_DEVELOPMENT_STATEMENT,
    APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT,
    BASELINE_LICENCE_STATEMENT,
    DEFAULT_ECOSYSTEM_STANDARDS_URL,
    DSSE_PAYLOAD_TYPE_IN_TOTO,
    HYBRID_RESERVATION_SENTENCE,
    INTERNAL_PREVIEW_MARKER,
    INTERNAL_PREVIEW_NOTICE,
    LOCK_HEADER_RE,
    LOGO_END_MARKER,
    LOGO_START_MARKER,
    PENDING_REGENERATION_MARKER,
    SUPPORTED_P12_LOCALES,
    PublicationGateError,
    build_inhouse_ai_statement,
    check_publication_completeness,
    compute_ecosystem_aggregate_digest,
    compute_effective_profile_lock,
    generate_compliance_md,
    generate_conformance_attestation,
    generate_discoverability_metadata,
    generate_ecosystem_profile_aggregate,
    generate_p12_profile_aggregate,
    generate_practices_md,
    generate_public_agents_md,
    render_p12_profile_readme_section,
    render_readme_standards_section,
    validate_p12_public_output,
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
    with pytest.raises(FileNotFoundError):
        sealed_owner_decision_dates(tmp_path / "missing_coord")
    flat_coord = tmp_path / "flat_coord"
    (flat_coord / "SUB").mkdir(parents=True)
    flat_dec = flat_coord / "SUB" / "OWNER_DECISION_2026-12-07_flat.md"
    flat_dec.write_text("# Flat\n", encoding="utf-8")
    assert len(sealed_owner_decision_dates(flat_coord)) == 1

    # 1. Baseline COMPLIANCE.md internal preview (per-standard E1 cells + E2 aligned note)
    base_prof = _sample_profile(deployable=False)
    comp_base = generate_compliance_md(
        base_prof,
        existing_text=f"{PENDING_REGENERATION_MARKER}\n# Old hand-written\n",
        internal_preview=True,
    )
    assert PENDING_REGENERATION_MARKER not in comp_base
    assert INTERNAL_PREVIEW_MARKER in comp_base
    assert INTERNAL_PREVIEW_NOTICE in comp_base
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
    comp_rich = generate_compliance_md(rich_prof, internal_preview=True)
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
        internal_preview=True,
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
            internal_preview=True,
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
        internal_preview=True,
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

    # 4. PRACTICES.md and public AGENTS.md internal previews
    prac = generate_practices_md(base_prof, internal_preview=True)
    agents = generate_public_agents_md(base_prof, internal_preview=True)
    lock_sha = compute_effective_profile_lock(base_prof)
    for document in (prac, agents):
        assert f"effective_profile_lock=sha256:{lock_sha}" in document
        header = LOCK_HEADER_RE.fullmatch(document.splitlines()[0])
        assert header is not None and header.group(1) == lock_sha
        assert LOCK_HEADER_RE.findall(document) == [lock_sha]
    assert INTERNAL_PREVIEW_MARKER in prac
    assert INTERNAL_PREVIEW_MARKER in agents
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
    rendered = render_readme_standards_section(p10_ready, base_prof, internal_preview=True)
    assert _checker_r8_readme_end_order(rendered)
    assert rendered.count(LOGO_START_MARKER) == rendered.count(LOGO_END_MARKER) == 1
    assert (
        rendered[rendered.index(LOGO_START_MARKER) :]
        == p10_ready[p10_ready.index(LOGO_START_MARKER) :]
    )
    assert INTERNAL_PREVIEW_MARKER in rendered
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
    first_out = render_readme_standards_section(first_readme, base_prof, internal_preview=True)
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
            render_readme_standards_section(bad_readme, base_prof, internal_preview=True)

    # 6. Conformance attestation internal preview (DSSE + in-toto Statement v1 + schema-valid)
    signer = EphemeralSigningKey.generate_ephemeral("ephemeral-d09-test")
    dsse = generate_conformance_attestation(
        base_prof,
        signer=signer,
        generated_at_utc="2026-12-07T04:00:00Z",
        internal_preview=True,
    )
    assert dsse["payloadType"] == DSSE_PAYLOAD_TYPE_IN_TOTO
    assert dsse["internal_preview"] is True
    decoded = json.loads(base64.b64decode(cast(str, dsse["payload"])).decode("utf-8"))
    assert validate_instance("conformance_predicate.v1", decoded["predicate"]) == ()
    with pytest.raises(ValueError):
        generate_conformance_attestation(
            base_prof,
            signer=signer,
            generated_at_utc="not-a-timestamp",
            internal_preview=True,
        )
    unversioned = {key: value for key, value in base_prof.items() if key != "release_version"}
    with pytest.raises(ValueError, match="release_version"):
        generate_conformance_attestation(
            unversioned,
            signer=signer,
            generated_at_utc="2026-12-07T04:00:00Z",
            internal_preview=True,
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
            generate_compliance_md({**base_prof, "standards": bad_rows}, internal_preview=True)

    # 8. Discoverability (R37) and OD-5 Ecosystem Profile Aggregate internal previews (E1–E3 + R2)
    disc = generate_discoverability_metadata(base_prof, internal_preview=True)
    assert disc["topics"] == ["python", "verification"]
    assert disc["internal_preview"] is True
    assert disc["publishable"] is False
    agg = generate_ecosystem_profile_aggregate(
        [base_prof, apache_prof],
        coord_root=coord,
        provenance_root_label="Checker r8b flagships TSV",
        provenance_root_sha256=_SHA_CHK,
        internal_preview=True,
    )
    md_agg = str(agg["markdown"])
    assert agg["internal_preview"] is True
    assert agg["publishable"] is False
    assert INTERNAL_PREVIEW_MARKER in md_agg
    assert len(cast(list[object], agg["repositories"])) == 2
    assert f"Provenance Root (Checker r8b flagships TSV):** `sha256:{_SHA_CHK}`" in md_agg
    assert "Applicability and EffectiveProfileLock Methodology" in md_agg
    assert "### `RIGOR-FOUNDRY`" in md_agg
    assert "`reuse-3.3-spdx`" in md_agg
    assert "by decision of the rights holder (2026-12-07)" in md_agg
    assert "These repositories are developed" in md_agg
    assert "cryptographically signed release attestations" not in md_agg
    # Aggregate without provenance_root_sha256 omits Provenance Root bullet cleanly
    agg_no_root = generate_ecosystem_profile_aggregate([base_prof], internal_preview=True)
    assert "Provenance Root" not in str(agg_no_root["markdown"])

    # 9. VAL-30 rejects internal preview on public_surfaces, checks lock digest & badge overclaim
    preview_pub_findings = validate_work_bundle(
        {
            "public_surfaces": [
                {
                    "surface": "COMPLIANCE.md",
                    "content": comp_base,
                    "expected_lock_sha256": lock_sha,
                }
            ]
        }
    )
    assert any(
        "internal preview surface cannot be published publicly" in f.detail
        for f in preview_pub_findings
    )
    clean_pub: dict[str, object] = {
        "public_surfaces": [
            {
                "surface": "COMPLIANCE.md",
                "content": comp_base.replace(INTERNAL_PREVIEW_MARKER, "")
                + "\n![REUSE](https://api.reuse.software/badge/github.com/org/repo)\n"
                + "![Build](https://example.org/plain-build.svg)\n",
                "expected_lock_sha256": lock_sha,
            },
            {
                "surface": "draft_note.md",
                "is_public": False,
                "content": f"{INTERNAL_PREVIEW_MARKER}\nALPHA-9 internal draft note",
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

    # 10. CLI generate-surfaces refuses incomplete profile by default and emits internal preview
    prof_file = tmp_path / "profile.json"
    prof_file.write_text(json.dumps(base_prof), encoding="utf-8")
    blocked_dir = tmp_path / "blocked_public"
    out_blocked = io.StringIO()
    assert (
        main(
            [
                "generate-surfaces",
                "--profile",
                str(prof_file),
                "--output-dir",
                str(blocked_dir),
                "--json",
            ],
            stdout=out_blocked,
        )
        == 2
    )
    blocked_doc = json.loads(out_blocked.getvalue())
    assert blocked_doc["status"] == "refused"
    assert blocked_doc["gate"] == "publication_completeness"
    assert blocked_doc["reasons"]
    assert not blocked_dir.exists()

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
                "--internal-preview",
                "--json",
            ],
            stdout=out_gen,
        )
        == 0
    )
    gen_doc = json.loads(out_gen.getvalue())
    assert gen_doc["effective_profile_lock_sha256"] == lock_sha
    assert gen_doc["publication_mode"] == "internal_preview"
    assert INTERNAL_PREVIEW_MARKER in (out_dir / "COMPLIANCE.md").read_text(encoding="utf-8")
    assert INTERNAL_PREVIEW_MARKER in (out_dir / "PRACTICES.md").read_text(encoding="utf-8")
    assert INTERNAL_PREVIEW_MARKER in (out_dir / "AGENTS.md").read_text(encoding="utf-8")
    assert (
        json.loads((out_dir / "discoverability.json").read_text(encoding="utf-8"))["publishable"]
        is False
    )


_PRACTICE_IDS = """
F01 F02 F03 F04 F05 F06 F07 F08 F09 F10 F11 F12 F13 F14 F15 F16 F17 F18 F19 F20
F21 F22 F23 F24 F25 F26 F27 F28 F29 F30 F31 F32 F34 F35 F36 F37 F38
P01 P02 P03 P04 P05 P06 P07 P08 P09 P10 P11 P12 P13 P14
C01 C02 C03 C04 C05 C06 C07 C08 C09 C10 C11 C12 C13 C14 C15 C16 C17 C18 C19 C20
C21 C22 C23 C24 C25 C26 C27 C28 C29 C30 C31 C32 C33 C34 C35 C36 C37 C38 C39 C40
C41 C42 C43 C44 C45 C46 C47 C48 C49 C50
R01 R02 R03 R04 R05 R06 R07 R08 R09 R10 R11 R12 R13 R14 R15 R16 R17 R18 R19 R20
R21 R22 R23 R24 R25 T01 T02 T03 T04 T05 T06 T07
"""


def _complete_profile(
    *,
    repository: str = "omega-complete",
    deployable: bool = False,
    reg_text: str | None = None,
    reg_sha: str | None = None,
) -> dict[str, object]:
    prof: dict[str, object] = {
        "repository": repository,
        "release_version": "1.0.0",
        "licence": "AGPL-3.0-or-later",
        "scope_domains": ["general"],
        "deployable_and_sellable": deployable,
        "production_k2_release_attested": False,
        "pending_signoff_count": 0,
        "na_applicability_signed_off": True,
        "owner_cells_settled": True,
        "checker_row_statuses": {
            **dict.fromkeys(_PRACTICE_IDS.split(), "n/a"),
            "C01": "y",
            "F01": "y",
            "F04": "y",
            "F07": "y",
            "F09": "y",
            "F38": "y",
            "P03": "y",
        },
        "topics": ["verification"],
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
                "evidence_artifacts": [{"path": "pyproject.toml", "sha256": _SHA_ART_1}],
                "evidence_sha256": _SHA_ART_1,
            },
            {
                "standard_id": "openssf-best-practices",
                "title": "OpenSSF Best Practices Badge Criteria",
                "edition_or_version": "current",
                "status": "certified",
                "checker_rows": ["F01", "P03"],
                "evidence_artifacts": [{"path": "docs/openssf.json", "sha256": _SHA_ART_2}],
                "evidence_sha256": _SHA_ART_2,
                "practice_mapping_sha256": _SHA_MAP,
                "achieved_badge_level": "passing",
            },
        ],
    }
    if reg_text is not None:
        prof["regulatory_determination_text"] = reg_text
    if reg_sha is not None:
        prof["regulatory_determination_sha256"] = reg_sha
    return prof


def test_publication_requires_the_exact_practice_set() -> None:
    """Refuse every single omission, extra row and same-size substitution."""
    profile = _complete_profile()
    all_rows = dict.fromkeys(_PRACTICE_IDS.split(), "y")
    assert len(all_rows) == 133
    for missing in all_rows:
        remaining = all_rows.copy()
        del remaining[missing]
        with pytest.raises(PublicationGateError, match="missing practice rows"):
            generate_practices_md({**profile, "checker_row_statuses": remaining})
    for unknown in ("F33", "C51", "T08", "f01"):
        extra = {**all_rows, unknown: "y"}
        with pytest.raises(PublicationGateError, match="unknown practice rows"):
            generate_compliance_md({**profile, "checker_row_statuses": extra})
        del extra["F01"]
        with pytest.raises(PublicationGateError, match="missing practice rows"):
            generate_compliance_md({**profile, "checker_row_statuses": extra})
    partial = {**profile, "checker_row_statuses": {"F01": "y", "F38": "y"}}
    with pytest.raises(PublicationGateError):
        generate_ecosystem_profile_aggregate([partial])
    assert INTERNAL_PREVIEW_MARKER in generate_practices_md(partial, internal_preview=True)
    partial["repository"] = "partial"
    partial["repository_url"] = "https://example.org/partial"
    result = generate_p12_profile_aggregate([profile, partial], total_public_repositories=2)
    aggregate = cast(dict[str, object], result["aggregate"])
    assert aggregate["adopted_public_repositories"] == 1
    assert aggregate["excluded_incomplete_public_repositories"] == 1
    assert "example.org/partial" not in str(result["markdown"])


def test_d09_r4_publication_completeness_gate_and_approved_statement(tmp_path: Path) -> None:
    """Public emission refuses every incomplete vector and succeeds only on complete profiles."""
    complete = _complete_profile()
    assert check_publication_completeness(complete) == ()
    # Complete profile with all 'y' rows (no 'n/a') passes without na_applicability_signed_off
    complete_all_y = {k: v for k, v in complete.items() if k != "na_applicability_signed_off"}
    complete_all_y["checker_row_statuses"] = dict.fromkeys(_PRACTICE_IDS.split(), "y")
    assert check_publication_completeness(complete_all_y) == ()

    without_na_signoff = {k: v for k, v in complete.items() if k != "na_applicability_signed_off"}
    without_pending = {k: v for k, v in complete.items() if k != "pending_signoff_count"}
    without_owner_settled = {k: v for k, v in complete.items() if k != "owner_cells_settled"}

    # Every incompleteness vector must be refused by check_publication_completeness
    incomplete_cases: list[tuple[dict[str, object], str]] = [
        ({**complete, "checker_row_statuses": {}}, "missing or empty checker_row_statuses"),
        (
            {**complete, "checker_row_statuses": {"F01": "y", "F08": "gap"}},
            "practice row 'F08' is not complete",
        ),
        (
            {**complete, "checker_row_statuses": {"F01": "y", "R02": "owner"}},
            "practice row 'R02' is not complete",
        ),
        (
            {**complete, "checker_row_statuses": {"F01": "y", "F19": "planned"}},
            "practice row 'F19' is not complete",
        ),
        (without_na_signoff, "na_applicability_signed_off must be true"),
        (
            {**complete, "na_applicability_signed_off": None},
            "na_applicability_signed_off must be true",
        ),
        (
            {
                **complete,
                "checker_row_statuses": {"F01": "y", "R25": "n/a"},
                "na_applicability_signed_off": False,
            },
            "na_applicability_signed_off must be true",
        ),
        (without_pending, "pending_signoff_count must be present and 0"),
        (
            {**complete, "pending_signoff_count": None},
            "pending_signoff_count must be present and 0",
        ),
        ({**complete, "pending_signoff_count": 1}, "pending_signoff_count must be present and 0"),
        (
            {**complete, "pending_signoff_count": True},
            "pending_signoff_count must be present and 0",
        ),
        (
            {**complete, "pending_applicability_signoff": [{"standard_id": "x"}]},
            "pending_signoff_count must be present and 0",
        ),
        (without_owner_settled, "owner_cells_settled must be true"),
        ({**complete, "owner_cells_settled": None}, "owner_cells_settled must be true"),
        ({**complete, "owner_cells_settled": False}, "owner_cells_settled must be true"),
        ({**complete, "unsettled_owner_cells": ["R02"]}, "unsettled owner-only cells"),
        (
            {**complete, "deployable_and_sellable": True},
            "pending regulatory determination",
        ),
        (
            {**complete, "blocking_findings": [{"rule": "R42"}]},
            "blocking_findings or triage_items",
        ),
        (
            {**complete, "triage_items": [{"rule": "R41-TRIAGE"}]},
            "blocking_findings or triage_items",
        ),
        ({**complete, "standards": []}, "standards list must not be empty"),
        ({**complete, "standards": ["not-a-mapping"]}, "standards[0] must be a mapping"),
        (
            {
                **complete,
                "standards": [
                    {
                        "standard_id": "iso-29110-9001-33001",
                        "title": "ISO 29110",
                        "status": "planned",
                        "applicability_signed_off": True,
                    }
                ],
            },
            "has status 'planned'",
        ),
        (
            {
                **complete,
                "standards": [
                    {
                        "standard_id": "codemeta-citation-cff",
                        "title": "CodeMeta",
                        "status": "aligned",
                    }
                ],
            },
            "is only 'aligned'",
        ),
        (
            {
                **complete,
                "standards": [
                    {
                        "standard_id": "editorconfig",
                        "title": "EditorConfig",
                        "status": "gap",
                    }
                ],
            },
            "has incomplete status 'gap'",
        ),
    ]
    for bad_prof, expected_msg in incomplete_cases:
        reasons = check_publication_completeness(bad_prof)
        assert any(expected_msg in r for r in reasons), f"expected {expected_msg!r} in {reasons!r}"

    # Every public generator refuses an incomplete profile by default (internal_preview=False)
    incomplete = {**complete, "checker_row_statuses": {"F01": "y", "F08": "gap"}}
    signer = EphemeralSigningKey.generate_ephemeral("ephemeral-d09-r4-test")
    p10_readme = (
        "# Omega\n\n"
        "<!-- logo-block:start -->\n"
        '<p align="center"><img src="logo.svg" alt="Logo"></p>\n'
        "<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n\n"
        "Reserved.\n"
    )
    with pytest.raises(PublicationGateError):
        generate_compliance_md(incomplete)
    with pytest.raises(PublicationGateError):
        generate_practices_md(incomplete)
    with pytest.raises(PublicationGateError):
        render_readme_standards_section(p10_readme, incomplete)
    with pytest.raises(PublicationGateError):
        generate_public_agents_md(incomplete)
    with pytest.raises(PublicationGateError):
        generate_conformance_attestation(
            incomplete, signer=signer, generated_at_utc="2026-12-07T23:00:00Z"
        )
    with pytest.raises(PublicationGateError):
        generate_discoverability_metadata(incomplete)
    with pytest.raises(PublicationGateError):
        generate_ecosystem_profile_aggregate([incomplete])
    with pytest.raises(PublicationGateError, match="profiles list must not be empty"):
        generate_ecosystem_profile_aggregate([])

    # Complete repository succeeds in default public mode (zero preview markers, exact statement)
    dec_sha = _SHA_EVID
    complete_dep = _complete_profile(
        repository="omega-deployable",
        deployable=True,
        reg_text="CRA manufacturer role determined",
        reg_sha=dec_sha,
    )
    comp = generate_compliance_md(complete_dep, sealed_decision_dates={dec_sha: "2026-12-07"})
    prac = generate_practices_md(complete)
    agents = generate_public_agents_md(complete)
    readme_out = render_readme_standards_section(p10_readme, complete)
    dsse = generate_conformance_attestation(
        complete, signer=signer, generated_at_utc="2026-12-07T23:00:00Z"
    )
    disc = generate_discoverability_metadata(complete)
    agg = generate_ecosystem_profile_aggregate([complete])

    for text in (comp, prac, agents, readme_out, str(agg["markdown"])):
        assert INTERNAL_PREVIEW_MARKER not in text
    assert APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT in comp
    assert APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT in agents
    assert APPROVED_DEVELOPMENT_STATEMENT in str(agg["markdown"])
    assert _checker_r8_readme_end_order(readme_out)
    assert "internal_preview" not in dsse
    assert disc["internal_preview"] is False
    assert disc["publishable"] is True
    assert agg["internal_preview"] is False
    assert agg["publishable"] is True
    assert (
        validate_work_bundle(
            {
                "public_surfaces": [
                    {
                        "surface": "COMPLIANCE.md",
                        "content": comp,
                        "expected_lock_sha256": compute_effective_profile_lock(complete_dep),
                    }
                ]
            }
        )
        == ()
    )

    # CLI generate-surfaces succeeds in default public mode for a complete repository
    prof_file = tmp_path / "complete_profile.json"
    prof_file.write_text(json.dumps(complete), encoding="utf-8")
    pub_dir = tmp_path / "public_out"
    out_pub = io.StringIO()
    assert (
        main(
            [
                "generate-surfaces",
                "--profile",
                str(prof_file),
                "--output-dir",
                str(pub_dir),
                "--json",
            ],
            stdout=out_pub,
        )
        == 0
    )
    pub_doc = json.loads(out_pub.getvalue())
    assert pub_doc["status"] == "ok"
    assert pub_doc["publication_mode"] == "public"
    assert INTERNAL_PREVIEW_MARKER not in (pub_dir / "COMPLIANCE.md").read_text(encoding="utf-8")
    assert (
        json.loads((pub_dir / "discoverability.json").read_text(encoding="utf-8"))["publishable"]
        is True
    )


def _assert_p12_public_guards(profile: dict[str, object], readme: str, locale: str) -> None:
    """Check the aggregate and the locale-specific badge splice through public entry points."""
    first, *rest = cast(list[dict[str, object]], profile["standards"])

    def aggregate(label: str) -> dict[str, object]:
        # A custom scope is rendered verbatim as a domain heading.
        row = {**first, "scope_domain": label}
        source = {**profile, "standards": [row, *rest]}
        assert not check_publication_completeness(source)
        return generate_p12_profile_aggregate(
            [source], total_public_repositories=117, locale=locale
        )

    def with_badge(label: str) -> str:
        badge = f"![{label}](https://example.org/badge.svg)"
        marker = "<!-- standards:start -->"
        previous = readme.replace(marker, f"{marker}\n{badge}", 1)
        return render_p12_profile_readme_section(
            previous, [profile], total_public_repositories=117, locale=locale
        )

    clean = aggregate("published")
    assert clean["locale"] == locale
    assert clean["publishable"] is True
    assert "**published:**" in str(clean["markdown"])
    assert with_badge("published").count("![published](https://example.org/badge.svg)") == 1

    # An invalid aggregate stops at its first locale. An otherwise valid
    # aggregate reaches the second check with the badge in the requested locale.
    for label, reason in (
        ("planned", "'planned' status must never appear in P12 public output"),
        ("ALPHA-9", "forbidden internal ID or vendor token in P12 output"),
    ):
        expected = re.escape(f"VAL-30/P12: {reason}")
        with pytest.raises(ValueError, match=rf"^{expected}$"):
            aggregate(label)
        with pytest.raises(ValueError, match=rf"^{expected}$"):
            with_badge(label)


def test_p12_profile_aggregate_computed_scope_locales_val30_and_cli(tmp_path: Path) -> None:
    """Verify the profile aggregate: N-of-M scope, Conforms filter, 5 locales, VAL-30, CLI."""
    import ordinantia.generators as gen_mod

    alpha = _complete_profile(repository="alpha-quantum")
    alpha["repository_url"] = "https://github.com/anulum/alpha-quantum"
    alpha["checker_row_statuses"] = {
        **dict.fromkeys(_PRACTICE_IDS.split(), "n/a"),
        "C01": "y",
        "C02": "y",
        "C03": "y",
        "C05": "y",
        "F01": "y",
        "F04": "y",
        "F07": "y",
        "F09": "y",
        "F38": "y",
        "P03": "y",
        "R02": "y",
        "R04": "y",
        "R10": "y",
    }
    alpha["production_k2_release_attested"] = True
    alpha["standards"] = [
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
            "standard_id": "openssf-best-practices",
            "title": "OpenSSF Best Practices Badge Criteria",
            "edition_or_version": "current",
            "status": "certified",
            "checker_rows": ["F01", "P03"],
            "evidence_artifacts": [{"path": "docs/openssf.json", "sha256": _SHA_ART_2}],
            "evidence_sha256": _SHA_ART_2,
            "practice_mapping_sha256": _SHA_MAP,
            "achieved_badge_level": "passing",
        },
        {
            "standard_id": "pep-561-typed-packages",
            "title": "PEP 561 Distributing and Packaging Type Information",
            "edition_or_version": "PEP 561",
            "status": "implements",
            "checker_rows": ["C01", "F04"],
            "evidence_artifacts": [{"path": "pyproject.toml", "sha256": _SHA_ART_1}],
            "evidence_sha256": _SHA_ART_1,
        },
        {
            "standard_id": "ieee-p7131",
            "title": "IEEE P7131 Quantum Computing Performance Benchmarking",
            "edition_or_version": "draft",
            "status": "implements",
            "checker_rows": ["C02"],
            "evidence_artifacts": [{"path": "docs/qbench.json", "sha256": _SHA_EVID}],
            "evidence_sha256": _SHA_EVID,
        },
        {
            "standard_id": "endf-6",
            "title": "Evaluated Nuclear Data File Format (ENDF-6)",
            "edition_or_version": "6",
            "status": "conformance-tested",
            "checker_rows": ["C03"],
            "evidence_artifacts": [{"path": "docs/endf.json", "sha256": _SHA_EVID_2}],
            "evidence_sha256": _SHA_EVID_2,
        },
    ]

    beta = _complete_profile(repository="beta-core")
    beta["repository_url"] = "https://github.com/anulum/beta-core"
    beta["standards"] = [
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
            "standard_id": "endf-6",
            "title": "Evaluated Nuclear Data File Format (ENDF-6)",
            "edition_or_version": "6",
            "status": "implements",
            "checker_rows": ["F07"],
            "evidence_artifacts": [{"path": "docs/endf_beta.json", "sha256": _SHA_CHK}],
            "evidence_sha256": _SHA_CHK,
        },
    ]

    # Incomplete repository must never appear in P12 public claims or counts (only in M)
    incomplete = _sample_profile(repository="halfdone-secret-gap")
    incomplete["repository_url"] = "https://github.com/anulum/halfdone-secret-gap"

    res = generate_p12_profile_aggregate(
        [beta, incomplete, alpha],
        total_public_repositories=117,
        ecosystem_standards_url="https://anulum.li/standards/",
        locale="en",
    )
    agg_sha = str(res["aggregate_sha256"])
    agg_core = cast(dict[str, object], res["aggregate"])
    md_en = str(res["markdown"])
    by_locale = cast(dict[str, str], res["markdown_by_locale"])

    assert res["publishable"] is True
    assert res["internal_preview"] is False
    assert agg_sha == compute_ecosystem_aggregate_digest(agg_core)
    assert (
        res["generator_header"] == f"<!-- uwg-generated: ecosystem_aggregate=sha256:{agg_sha} -->"
    )
    assert agg_core["adopted_public_repositories"] == 2
    assert agg_core["total_public_repositories"] == 117
    assert agg_core["excluded_incomplete_public_repositories"] == 1
    assert (
        "2 of 117 public repositories have completed full practice and standards adoption." in md_en
    )
    assert "2 of 117 public repositories enforce strict static typing." in md_en
    assert "1 of 117 public repositories runs fuzz testing." in md_en
    assert (
        "1 of 117 public repositories publishes cryptographically signed release provenance"
        in md_en
    )
    assert "halfdone-secret-gap" not in md_en
    assert "planned" not in md_en.lower()
    assert INTERNAL_PREVIEW_MARKER not in md_en
    assert "[Ecosystem standards overview](https://anulum.li/standards/)" in md_en
    assert "https://github.com/anulum/alpha-quantum/blob/main/COMPLIANCE.md" in md_en
    assert "https://github.com/anulum/beta-core/blob/main/PRACTICES.md" in md_en

    # P4 & P12-INT-01..04: Verify em-dash ban, 5-locale R36 attribution, clean public titles,
    # Japanese neutral terminology (no 準拠), and Slovak z/zo vocalisation + singular grammar.
    assert "採用しているエンジニアリング実践と標準" in by_locale["ja"]
    assert "準拠" not in by_locale["ja"]
    assert "Spĺňa (certifikované alebo testované na zhodu)" in by_locale["sk"]
    assert "1 zo 117 verejných repozitárov spúšťa fuzzingové testy." in by_locale["sk"]
    assert "2 zo 117 verejných repozitárov dokončili úplnú adopciu" in by_locale["sk"]
    assert "(2 zo 117)" in by_locale["sk"]
    assert "1 von 117 öffentlichen Repositories führt Fuzzing-Tests aus." in by_locale["de"]
    assert "- `alpha-quantum`: [COMPLIANCE.md]" in md_en
    assert "Miroslav Šotek (ANULUM)" in md_en
    assert "owner's in-house" not in md_en
    assert "`reuse-3.3-spdx`" not in md_en
    assert "REUSE Specification 3.3" in md_en
    assert "Diese Repositories werden mit dem hauseigenen agentischen System" in by_locale["de"]
    assert "Tieto repozitáre sú vyvíjané pomocou interného agentického systému" in by_locale["sk"]
    assert "这些仓库使用 ANULUM 自主研发的智能体工程系统" in by_locale["zh"]
    assert "これらのリポジトリは、権利保有者 Miroslav Šotek (ANULUM)" in by_locale["ja"]
    for loc_non_en in ("de", "sk", "zh", "ja"):
        assert "These repositories are developed" not in by_locale[loc_non_en]
        assert "Verified engineering controls include" not in by_locale[loc_non_en]
        assert "Miroslav Šotek (ANULUM)" in by_locale[loc_non_en]
        assert "\u2014" not in by_locale[loc_non_en]
    assert "\u2014" not in md_en

    # P2: Pin the K2 attestation gate on signed-releases (all rows "y" without K2 -> absent!)
    alpha_no_k2 = {**alpha, "production_k2_release_attested": False}
    res_no_k2 = generate_p12_profile_aggregate(
        [alpha_no_k2], total_public_repositories=117, locale="en"
    )
    assert "signed release provenance" not in str(res_no_k2["markdown"])
    assert (
        "1 of 117 public repositories has completed full practice and standards adoption."
        in str(res_no_k2["markdown"])
    )
    assert "1 zo 117 verejných repozitárov dokončil úplnú adopciu" in str(
        cast(dict[str, str], res_no_k2["markdown_by_locale"])["sk"]
    )
    no_k2_pids = {
        str(p["practice_id"])
        for p in cast(
            list[dict[str, object]],
            cast(dict[str, object], res_no_k2["aggregate"])["practice_counts"],
        )
    }
    assert "signed-releases" not in no_k2_pids

    # Conforms lists ONLY certified & conformance-tested, never implements
    eco_stds = cast(dict[str, list[dict[str, object]]], agg_core["ecosystem_standards"])
    conforms_ids = {str(r["standard_id"]) for r in eco_stds["conforms"]}
    implements_ids = {str(r["standard_id"]) for r in eco_stds["implements"]}
    assert conforms_ids == {"openssf-best-practices", "reuse-3.3-spdx"}
    assert implements_ids == {"pep-561-typed-packages"}
    dom_stds = cast(dict[str, dict[str, list[dict[str, object]]]], agg_core["domain_highlights"])
    assert set(dom_stds) == {"nuclear-engineering", "quantum-computing"}
    assert [r["standard_id"] for r in dom_stds["nuclear-engineering"]["conforms"]] == ["endf-6"]
    assert [r["standard_id"] for r in dom_stds["nuclear-engineering"]["implements"]] == ["endf-6"]
    assert [r["standard_id"] for r in dom_stds["quantum-computing"]["implements"]] == ["ieee-p7131"]

    # All 5 locales carry the exact same ecosystem_aggregate digest and deterministic content
    assert tuple(sorted(by_locale)) == tuple(sorted(SUPPORTED_P12_LOCALES))
    for loc in SUPPORTED_P12_LOCALES:
        loc_md = by_locale[loc]
        m = AGGREGATE_HEADER_RE.search(loc_md)
        assert m is not None and m.group(1) == agg_sha
        assert "halfdone-secret-gap" not in loc_md
        assert "planned" not in loc_md.lower()
        assert "117" in loc_md

    # Exercise conforms-only / implements-only branch combinations in ecosystem & domain rendering
    eco_conforms_only = _complete_profile(repository="gamma-conforms")
    eco_conforms_only["repository_url"] = "https://github.com/anulum/gamma-conforms"
    eco_conforms_only["standards"] = [
        {
            "standard_id": "reuse-3.3-spdx",
            "title": "REUSE 3.3",
            "status": "conformance-tested",
            "evidence_sha256": _SHA_TOOL,
        },
        {
            "standard_id": "endf-6",
            "title": "ENDF-6",
            "status": "conformance-tested",
            "evidence_sha256": _SHA_EVID,
        },
    ]
    res_conf = generate_p12_profile_aggregate([eco_conforms_only], total_public_repositories=5)
    assert "**Conforms:**" in str(res_conf["markdown"])
    assert "**Implements:**" not in str(res_conf["markdown"])
    assert "1 z 5 verejných repozitárov dokončil úplnú adopciu" in str(
        cast(dict[str, str], res_conf["markdown_by_locale"])["sk"]
    )
    assert "(1 z 5)" in str(cast(dict[str, str], res_conf["markdown_by_locale"])["sk"])

    # Exercise Slovak z/zo preposition vocalisation across all magnitude tiers & sibilant ranges
    for num, expected_prep in (
        (0, "z"),
        (1, "z"),
        (2, "z"),
        (4, "zo"),
        (5, "z"),
        (6, "zo"),
        (7, "zo"),
        (10, "z"),
        (14, "zo"),
        (16, "zo"),
        (17, "zo"),
        (25, "z"),
        (42, "zo"),
        (50, "z"),
        (64, "zo"),
        (75, "zo"),
        (88, "z"),
        (100, "zo"),
        (117, "zo"),
        (199, "zo"),
        (250, "z"),
        (450, "zo"),
        (650, "zo"),
        (750, "zo"),
        (999, "z"),
        (1000, "z"),
        (1500, "z"),
        (7000, "zo"),
        (1_000_000, "z"),
        (7_000_000, "zo"),
    ):
        assert gen_mod._slovak_z_preposition(num) == expected_prep

    # Exercise build_inhouse_ai_statement locale validation and singular/plural across all 5 locales
    with pytest.raises(ValueError, match="unsupported statement locale"):
        build_inhouse_ai_statement([], locale="fr")
    for loc in SUPPORTED_P12_LOCALES:
        s_sing = build_inhouse_ai_statement(
            [
                {
                    "standard_id": "reuse-3.3-spdx",
                    "status": "implements",
                    "evidence_sha256": _SHA_EVID,
                }
            ],
            plural=False,
            locale=loc,
        )
        assert "Miroslav Šotek (ANULUM)" in s_sing
        assert "\u2014" not in s_sing

    eco_impl_only = _complete_profile(repository="delta-impl")
    eco_impl_only["repository_url"] = "https://github.com/anulum/delta-impl"
    eco_impl_only["standards"] = [
        {
            "standard_id": "pep-561-typed-packages",
            "title": "PEP 561",
            "status": "implements",
            "evidence_sha256": _SHA_ART_1,
        }
    ]
    res_impl = generate_p12_profile_aggregate(
        [eco_impl_only],
        public_repositories=["delta-impl", "other-pub-1", "other-pub-2"],
    )
    assert "**Conforms:**" not in str(res_impl["markdown"])
    assert "**Implements:**" in str(res_impl["markdown"])
    assert cast(dict[str, object], res_impl["aggregate"])["total_public_repositories"] == 3
    # Agreeing total_public_repositories with public_repositories succeeds
    res_impl_both = generate_p12_profile_aggregate(
        [eco_impl_only],
        public_repositories=["delta-impl", "other-pub-1"],
        total_public_repositories=2,
    )
    assert cast(dict[str, object], res_impl_both["aggregate"])["total_public_repositories"] == 2

    # 0-of-M fails closed in public mode and emits marked preview with internal_preview=True
    with pytest.raises(PublicationGateError, match="0 of 117 public repositories"):
        generate_p12_profile_aggregate([incomplete], total_public_repositories=117)
    prev_zero = generate_p12_profile_aggregate(
        [incomplete], total_public_repositories=117, internal_preview=True
    )
    assert prev_zero["publishable"] is False
    assert prev_zero["internal_preview"] is True
    assert INTERNAL_PREVIEW_MARKER in str(prev_zero["markdown"])
    assert "0 of 117 public repositories" in str(prev_zero["markdown"])
    assert "halfdone-secret-gap" not in str(prev_zero["markdown"])

    # P1: Missing M (no total_public_repositories and no public_repositories) is refused fail-closed
    with pytest.raises(ValueError, match="explicit total_public_repositories"):
        generate_p12_profile_aggregate([alpha, beta])
    with pytest.raises(ValueError, match="public_repositories must not be empty"):
        generate_p12_profile_aggregate([], public_repositories=[])
    with pytest.raises(ValueError, match="unique valid repository names"):
        generate_p12_profile_aggregate(
            [alpha], public_repositories=["alpha-quantum", "ALPHA-QUANTUM"]
        )
    with pytest.raises(ValueError, match="must equal len\\(public_repositories\\)"):
        generate_p12_profile_aggregate(
            [alpha],
            public_repositories=["alpha-quantum", "beta-core"],
            total_public_repositories=5,
        )
    with pytest.raises(ValueError, match="not listed in public_repositories"):
        generate_p12_profile_aggregate([alpha], public_repositories=["other-repo"])

    # Fail-closed validation on bad locale, bad URL, bad M, bad repo name, duplicate & non-public
    with pytest.raises(ValueError, match="unsupported P12 locale"):
        generate_p12_profile_aggregate([alpha], total_public_repositories=10, locale="fr")
    with pytest.raises(ValueError, match="ecosystem_standards_url"):
        generate_p12_profile_aggregate(
            [alpha],
            total_public_repositories=10,
            ecosystem_standards_url="http://insecure.example",
        )
    with pytest.raises(ValueError, match="total_public_repositories"):
        generate_p12_profile_aggregate([alpha, beta], total_public_repositories=1)
    with pytest.raises(ValueError, match="total_public_repositories"):
        generate_p12_profile_aggregate([alpha], total_public_repositories=True)
    with pytest.raises(ValueError, match="invalid repository name"):
        generate_p12_profile_aggregate(
            [{**alpha, "repository": "ALPHA-9"}], total_public_repositories=10
        )
    with pytest.raises(ValueError, match="duplicate repository profile"):
        generate_p12_profile_aggregate(
            [alpha, {**alpha, "repository": "ALPHA-QUANTUM"}], total_public_repositories=10
        )
    with pytest.raises(ValueError, match="non-public repository profile"):
        generate_p12_profile_aggregate(
            [{**alpha, "access": "private"}], total_public_repositories=10
        )
    with pytest.raises(ValueError, match="non-public repository profile"):
        generate_p12_profile_aggregate(
            [{**alpha, "is_public": False}], total_public_repositories=10
        )
    with pytest.raises(ValueError, match="repository_url"):
        generate_p12_profile_aggregate(
            [{**alpha, "repository_url": "http://bad.example/repo"}],
            total_public_repositories=10,
        )

    # Direct VAL-30 validate_p12_public_output failure branches
    with pytest.raises(ValueError, match="mismatched ecosystem_aggregate"):
        validate_p12_public_output("# No header", agg_core, expected_aggregate_sha256=agg_sha)
    with pytest.raises(ValueError, match="internal preview marker forbidden"):
        validate_p12_public_output(
            f"{res['generator_header']}\n{INTERNAL_PREVIEW_MARKER}",
            agg_core,
            expected_aggregate_sha256=agg_sha,
            internal_preview=False,
        )
    with pytest.raises(ValueError, match="forbidden internal ID or vendor token"):
        validate_p12_public_output(
            f"{res['generator_header']}\nLeaked ALPHA-9 item",
            agg_core,
            expected_aggregate_sha256=agg_sha,
        )
    with pytest.raises(ValueError, match="'planned' status must never appear"):
        validate_p12_public_output(
            f"{res['generator_header']}\nThis standard is planned.",
            agg_core,
            expected_aggregate_sha256=agg_sha,
        )
    with pytest.raises(ValueError, match="forbidden U\\+2014 em dash"):
        validate_p12_public_output(
            f"{res['generator_header']}\n- `alpha-quantum` \u2014 link\n",
            agg_core,
            expected_aggregate_sha256=agg_sha,
        )
    with pytest.raises(ValueError, match="untranslated English R36 boilerplate"):
        validate_p12_public_output(
            f"{res['generator_header']}\nThese repositories are developed...\n",
            agg_core,
            expected_aggregate_sha256=agg_sha,
            locale="de",
        )
    with pytest.raises(ValueError, match="raw registry standard_id slug"):
        validate_p12_public_output(
            f"{res['generator_header']}\n- `reuse-3.3-spdx` (2 of 117)\n",
            agg_core,
            expected_aggregate_sha256=agg_sha,
            locale="en",
        )
    bad_conforms_core = {
        **agg_core,
        "ecosystem_standards": {
            "conforms": [{"standard_id": "x", "statuses": ["implements"]}],
            "implements": [],
        },
    }
    with pytest.raises(ValueError, match="'Conforms' bucket"):
        validate_p12_public_output(md_en, bad_conforms_core, expected_aggregate_sha256=agg_sha)

    # VAL-30 validator integration: clean P12 passes; tampered digest or planned leak refused
    assert (
        validate_work_bundle(
            {
                "public_surfaces": [
                    {
                        "surface": "PROFILE_README.md",
                        "content": md_en,
                        "expected_aggregate_sha256": agg_sha,
                    }
                ]
            }
        )
        == ()
    )
    val30_bad = validate_work_bundle(
        {
            "public_surfaces": [
                {
                    "surface": "PROFILE_README.md",
                    "content": "# Hand-edited\n- `x` — `planned`\n",
                    "expected_aggregate_sha256": agg_sha,
                }
            ]
        }
    )
    val30_details = [f.detail for f in val30_bad]
    assert any("ecosystem_aggregate mismatch" in d for d in val30_details)
    assert any("planned status forbidden" in d for d in val30_details)

    # P10/P12 localized README end-order rendering across all 5 profile READMEs + badge survival
    tdm_by_locale = {
        "en": "## Text and data mining reservation",
        "de": "## Vorbehalt zum Text- und Data-Mining",
        "sk": "## Výhrada práv na vyťažovanie textov a údajov",
        "zh": "## 文本与数据挖掘权利保留",
        "ja": "## テキスト・データマイニングに関する権利留保",
    }
    assert set(tdm_by_locale) == set(SUPPORTED_P12_LOCALES)
    for loc, tdm_heading in tdm_by_locale.items():
        fresh_profile_readme = (
            f"# Profile ({loc})\n\n"
            "<!-- logo-block:start -->\n"
            '<p align="center"><img src="assets/anulum-logo-footer.jpg" alt="Anulum"></p>\n'
            "<!-- logo-block:end -->\n\n"
            f"{tdm_heading}\n\n"
            "Reserved.\n"
        )
        spliced = render_p12_profile_readme_section(
            fresh_profile_readme,
            [alpha, beta, incomplete],
            total_public_repositories=117,
            ecosystem_standards_url=DEFAULT_ECOSYSTEM_STANDARDS_URL,
            locale=loc,
        )
        assert f"ecosystem_aggregate=sha256:{agg_sha}" in spliced
        assert spliced.count("<!-- standards:start -->") == 1
        assert spliced.count("<!-- standards:end -->") == 1
        assert spliced.index("<!-- standards:end -->") < spliced.index("<!-- logo-block:start -->")
        assert spliced.index("<!-- logo-block:end -->") < spliced.index(tdm_heading)
        _assert_p12_public_guards(alpha, spliced, loc)

    # Re-render preserves existing badges inside <!-- standards:start -->...<!-- standards:end -->
    with_badge = (
        "# Profile\n\n"
        "<!-- standards:start -->\n"
        "## Followed practices and standards\n\n"
        "[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/1/badge)]"
        "(https://www.bestpractices.dev/projects/1)\n"
        "<!-- standards:end -->\n\n"
        "<!-- logo-block:start -->\n"
        '<p align="center"><img src="assets/anulum-logo-footer.jpg" alt="Anulum"></p>\n'
        "<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n\nReserved.\n"
    )
    rerendered = render_p12_profile_readme_section(
        with_badge, [alpha], total_public_repositories=117
    )
    assert "bestpractices.dev/projects/1/badge" in rerendered

    for bad_readme in (
        "# No logo block\n\n## Text and data mining reservation\n\nReserved.\n",
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n## Appendix\n",
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n\nReserved.\n\n## Trailing\n",
        "<!-- standards:start -->\n## Followed practices and standards\n\n"
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n",
        "## Followed practices and standards\n\nUnmarkered.\n\n"
        "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n"
        "## Text and data mining reservation\n",
    ):
        with pytest.raises(ValueError, match="OD-5/P12"):
            render_p12_profile_readme_section(bad_readme, [alpha], total_public_repositories=117)

    # CLI generate-profile-aggregate: manifest + profile, refusal on 0-of-M, bad manifest, bad args
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(
        json.dumps({"total_public_repositories": 117, "profiles": [alpha, incomplete]}),
        encoding="utf-8",
    )
    beta_file = tmp_path / "beta.json"
    beta_file.write_text(json.dumps(beta), encoding="utf-8")
    p12_out = tmp_path / "p12_out"
    cli_ok = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--manifest",
                str(manifest_file),
                "--profile",
                str(beta_file),
                "--output-dir",
                str(p12_out),
                "--locale",
                "sk",
                "--json",
            ],
            stdout=cli_ok,
        )
        == 0
    )
    cli_doc = json.loads(cli_ok.getvalue())
    assert cli_doc["status"] == "ok"
    assert cli_doc["ecosystem_aggregate_sha256"] == agg_sha
    assert cli_doc["adopted_public_repositories"] == 2
    assert cli_doc["total_public_repositories"] == 117
    assert (p12_out / "p12_aggregate.json").is_file()
    for loc in SUPPORTED_P12_LOCALES:
        assert (p12_out / f"P12_FOLLOWED_PRACTICES.{loc}.md").is_file()
    assert "Dodržiavané postupy a normy" in (p12_out / "P12_FOLLOWED_PRACTICES.md").read_text(
        encoding="utf-8"
    )

    inc_file = tmp_path / "incomplete.json"
    inc_file.write_text(json.dumps(incomplete), encoding="utf-8")
    cli_gate_err = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--profile",
                str(inc_file),
                "--total-public-repositories",
                "117",
                "--output-dir",
                str(tmp_path / "blocked_p12"),
                "--json",
            ],
            stdout=cli_gate_err,
        )
        == 2
    )
    assert json.loads(cli_gate_err.getvalue())["gate"] == "publication_completeness"

    bad_manifest = tmp_path / "bad_manifest.json"
    bad_manifest.write_text(json.dumps({"profiles": "not-a-list"}), encoding="utf-8")
    cli_bad_man = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--manifest",
                str(bad_manifest),
                "--output-dir",
                str(tmp_path / "bad_man_out"),
                "--json",
            ],
            stdout=cli_bad_man,
        )
        == 2
    )
    assert json.loads(cli_bad_man.getvalue())["status"] == "refused"

    cli_bad_loc = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--profile",
                str(beta_file),
                "--locale",
                "fr",
                "--output-dir",
                str(tmp_path / "bad_loc_out"),
                "--json",
            ],
            stdout=cli_bad_loc,
        )
        == 2
    )
    assert json.loads(cli_bad_loc.getvalue())["status"] == "refused"

    # Manifest without M (no total_public_repositories and no public_repositories) is refused (P1)
    minimal_manifest = tmp_path / "minimal_manifest.json"
    minimal_manifest.write_text(json.dumps({"profiles": [alpha]}), encoding="utf-8")
    cli_no_m = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--manifest",
                str(minimal_manifest),
                "--output-dir",
                str(tmp_path / "no_m_out"),
                "--json",
            ],
            stdout=cli_no_m,
        )
        == 2
    )
    assert json.loads(cli_no_m.getvalue())["status"] == "refused"

    # Manifest with public_repositories list computes M from the full public repository list
    pub_list_manifest = tmp_path / "pub_list_manifest.json"
    pub_list_manifest.write_text(
        json.dumps(
            {
                "public_repositories": ["alpha-quantum", "beta-core", "third-public"],
                "profiles": [alpha],
            }
        ),
        encoding="utf-8",
    )
    cli_pub_list = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--manifest",
                str(pub_list_manifest),
                "--output-dir",
                str(tmp_path / "pub_list_out"),
                "--json",
            ],
            stdout=cli_pub_list,
        )
        == 0
    )
    assert json.loads(cli_pub_list.getvalue())["total_public_repositories"] == 3

    bad_pub_manifest = tmp_path / "bad_pub_manifest.json"
    bad_pub_manifest.write_text(
        json.dumps({"public_repositories": "not-a-list", "profiles": [alpha]}),
        encoding="utf-8",
    )
    cli_bad_pub = io.StringIO()
    assert (
        main(
            [
                "generate-profile-aggregate",
                "--manifest",
                str(bad_pub_manifest),
                "--output-dir",
                str(tmp_path / "bad_pub_out"),
                "--json",
            ],
            stdout=cli_bad_pub,
        )
        == 2
    )
    assert json.loads(cli_bad_pub.getvalue())["status"] == "refused"


def test_committed_evidence_ignores_unverified_cache_and_missing_paths(tmp_path: Path) -> None:
    """Only regular tracked blobs can prove a practice, including non-ASCII paths."""
    repo = tmp_path / "evidence"
    (repo / "dáta").mkdir(parents=True)
    (repo / ".editorconfig").write_bytes(b"committed")
    (repo / "dáta/py.typed").write_bytes(b"typed")
    (repo / "REUSE.toml").write_bytes(b"unrequested")
    _init_git_repo(repo)
    (repo / ".editorconfig").write_bytes(b"working tree")
    cache = {".editorconfig": b"stale"}
    actual = resolve_git_head_row_artifacts(
        repo / ".git",
        ("F34", "F21", "C01"),
        head_files=[".editorconfig", "llms.txt", "dáta/py.typed"],
        blob_cache=cache,
    )
    assert actual == [
        {"path": ".editorconfig", "sha256": hashlib.sha256(b"committed").hexdigest()},
        {"path": "dáta/py.typed", "sha256": hashlib.sha256(b"typed").hexdigest()},
    ]
    assert cache[".editorconfig"] == b"committed"
    assert resolve_git_head_row_artifacts(repo / ".git", ("C01",)) == actual[1:]


def test_evidence_stays_on_one_commit_during_a_real_branch_update(tmp_path: Path) -> None:
    """Advance HEAD after inventory but before resolving the first row."""
    repo = tmp_path / "changes"
    repo.mkdir()
    (repo / ".editorconfig").write_bytes(b"initial")
    _init_git_repo(repo)
    (repo / ".editorconfig").write_bytes(b"next")
    subprocess.run(["git", "-C", str(repo), "add", ".editorconfig"], check=True)

    class AdvancingRow(str):
        """Advance on the first index insertion after the scanner captures HEAD."""

        advanced = False

        def __hash__(self) -> int:
            if self.advanced:
                return super().__hash__()
            self.advanced = True
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "advance",
                ],
                check=True,
            )
            return super().__hash__()

    initial = resolve_git_head_row_artifacts(repo / ".git", [AdvancingRow("F34")])
    assert initial[0]["sha256"] == hashlib.sha256(b"initial").hexdigest()
    assert resolve_git_head_row_artifacts(repo / ".git", ("F34",))[0]["sha256"] == (
        hashlib.sha256(b"next").hexdigest()
    )


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_packed_evidence_in_linked_worktrees(tmp_path: Path, object_format: str) -> None:
    """Read a packed regular file through a linked checkout and ignore link objects."""
    repo = tmp_path / "packed"
    worktree = tmp_path / "linked"
    subprocess.run(["git", "init", "-q", f"--object-format={object_format}", str(repo)], check=True)
    assert not resolve_git_head_row_artifacts(repo / ".git", ("F34",))
    git = ["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
    target = (
        subprocess.check_output([*git, "hash-object", "-w", "--stdin"], input=b".editorconfig")
        .decode()
        .strip()
    )
    (repo / ".editorconfig").write_bytes(b"unchanged")
    subprocess.run([*git, "add", ".editorconfig"], check=True)
    subprocess.run(
        [*git, "update-index", "--add", "--cacheinfo", f"120000,{target},llms.txt"], check=True
    )
    subprocess.run([*git, "commit", "-q", "-m", "evidence"], check=True)
    subprocess.run([*git, "gc", "--quiet"], check=True)
    subprocess.run([*git, "worktree", "add", "-q", "--detach", str(worktree)], check=True)
    for checkout in (repo, worktree):
        assert resolve_git_head_row_artifacts(checkout / ".git", ("F34", "F21")) == [
            {"path": ".editorconfig", "sha256": hashlib.sha256(b"unchanged").hexdigest()}
        ]


def test_promoted_evidence_binding() -> None:
    """Only passed practices can back a public claim, including after applicability sign-off."""
    profile = _complete_profile()
    first = cast(list[dict[str, object]], profile["standards"])[0]
    for refs in (["F33"], ["C02"], ["F38", "F38"], "F38", [None]):
        invalid = {**profile, "standards": [{**first, "checker_rows": refs}]}
        with pytest.raises(PublicationGateError, match="E1"):
            generate_compliance_md(invalid)
    for changes in (
        {"evidence_sha256": "bad"},
        {"evidence_sha256": None, "public_ci_run_url": " "},
        {"evidence_sha256": None, "public_ci_run_url": True},
        {"evidence_artifacts": "report"},
        {"evidence_artifacts": [None]},
        {"evidence_artifacts": [{"path": ""}]},
        {"evidence_artifacts": [{"path": "report", "sha256": "bad"}]},
    ):
        with pytest.raises(PublicationGateError, match="E1"):
            generate_practices_md({**profile, "standards": [{**first, **changes}]})


def test_nonadjacent_evidence_reuse() -> None:
    """Changing order or interposing another standard cannot hide a reused signature."""
    profile = _complete_profile()
    first = cast(list[dict[str, object]], profile["standards"])[0]
    first = {**first, "checker_rows": ["F38", "C01"]}
    second = {**first, "standard_id": "editorconfig", "checker_rows": ["F04"]}
    third = {**first, "standard_id": "iso-26324-doi", "checker_rows": ["C01", "F38"]}
    assert check_publication_completeness({**profile, "standards": [first, second]}) == ()
    without_paths = {**first, "evidence_artifacts": []}
    for pair in ([without_paths, second], [second, without_paths]):
        with pytest.raises(PublicationGateError, match="E1"):
            generate_practices_md({**profile, "standards": pair})
    for rows in ([first, second, third], [second, third, first], [first, third, second]):
        invalid = {**profile, "standards": rows}
        with pytest.raises(PublicationGateError, match="E1"):
            generate_practices_md(invalid)
        with pytest.raises(ValueError, match="E1"):
            generate_compliance_md(invalid, internal_preview=True)


def test_profile_authority_flags(tmp_path: Path) -> None:
    """Refuse non-boolean release assertions, ambiguous JSON and hidden repositories."""
    profile = _complete_profile()
    rows = cast(list[dict[str, object]], profile["standards"])
    rows.append(
        dict(
            standard_id="slsa-v1.0",
            title="SLSA",
            edition_or_version="1.0",
            status="implements",
            checker_rows=["F01"],
            evidence_artifacts=[dict(path="build.json", sha256="b" * 64)],
            evidence_sha256="b" * 64,
        )
    )
    flag = "production_k2_release_attested"
    phrase = "cryptographically signed release attestations"
    assert phrase not in generate_public_agents_md(profile)
    assert phrase in generate_public_agents_md({**profile, flag: True})
    value: object
    for key in (flag, "deployable_and_sellable", "is_public"):
        for value in ("false", "true", 0, 1, None, [], {}):
            invalid = {**profile, key: value}
            assert any(key in reason for reason in check_publication_completeness(invalid))
            with pytest.raises(PublicationGateError, match=key):
                generate_public_agents_md(invalid)
            with pytest.raises(PublicationGateError, match=key):
                generate_compliance_md(invalid, internal_preview=True)
            with pytest.raises(PublicationGateError, match=key):
                generate_p12_profile_aggregate([invalid], total_public_repositories=1)
            with pytest.raises(PublicationGateError, match=key):
                generate_ecosystem_profile_aggregate([profile, invalid], internal_preview=True)
    for restricted in (dict(is_public=False), dict(access="private")):
        with pytest.raises(PublicationGateError, match="non-public"):
            generate_ecosystem_profile_aggregate([{**profile, **restricted}])

    path = tmp_path / "profile.json"
    target = tmp_path / "output"
    valid = json.dumps(profile)
    duplicate = '{"production_k2_release_attested":true,' + valid[1:]
    for cmd, option, raw in (
        ("generate-surfaces", "--profile", duplicate),
        ("generate-surfaces", "--profile", json.dumps({**profile, flag: "false"})),
        ("generate-profile-aggregate", "--profile", duplicate),
        ("generate-profile-aggregate", "--manifest", '{"profiles":[' + duplicate + "]}"),
        ("generate-profile-aggregate", "--manifest", '{"profiles":[null]}'),
        ("generate-profile-aggregate", "--manifest", '{"profiles":[],"extra":NaN}'),
    ):
        path.write_text(raw, encoding="utf-8")
        out = io.StringIO()
        assert (
            main([cmd, option, str(path), "--output-dir", str(target), "--json"], stdout=out) == 2
        )
        assert json.loads(out.getvalue())["status"] == "refused"
        assert not target.exists()


def test_current_decision_discovery(tmp_path: Path) -> None:
    """Check current seals, owner and status before rendering a dated citation."""
    coord = tmp_path / "coord"
    project = coord / "decisions" / "GROUP" / "PROJECT"
    project.mkdir(parents=True)
    with pytest.raises(ValueError, match="no sealed"):
        sealed_owner_decision_dates(coord)
    header = (
        "---\nrecord_type: decision\ndecided_by: owner\ngroup: GROUP\nproject: PROJECT\n"
        "written: '2026-12-23T02:09:04Z'\nstatus: approved\n---\n"
    )
    scope = "- **Repository:** `alpha-core`\n- **Licence Identifier:** `Apache-2.0`\n"

    def seal(name: str, body: str, stamp: str = "2026-12-23T020904Z") -> str:
        path = project / f"DECISION_{stamp}_{name}.md"
        path.write_bytes(body.encode())
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_suffix(".md.sha256").write_bytes(f"{digest}  {path.name}\n".encode())
        return digest

    digest = seal("current", header + scope)
    unrelated = seal("other", header + "# Scheduling\n")
    archived = seal(
        "archive",
        "<!-- record -->\n# Owner Decision Record: exception\n"
        "- **Rights Holder:** Example\n- **Date Recorded (UTC):** `2026-12-23T02:09:04Z`\n" + scope,
    )
    seal("ambiguous", header.replace("status:", "status: proposed\nstatus:") + scope)
    seal("no_such_month", header + scope, "2026-13-23T020904Z")
    seal("bad_date", header.replace("02:09:04", "03:00:01") + scope)
    seal("proposal", header.replace("approved", "proposed") + scope)
    seal("peer", header.replace("owner", "agent") + scope)
    seal("wrong", header.replace("GROUP", "OTHER") + scope)
    seal("tampered", header + scope)
    next(project.glob("*tampered.md")).write_bytes((header + scope + "edited").encode())
    (project / "DECISION_2026-12-23T020904Z_unsealed.md").write_bytes(header.encode())
    assert sealed_owner_decision_dates(coord) == dict.fromkeys(
        [digest, unrelated, archived], "2026-12-23"
    )

    def render(key: str, repo: str = "alpha-core") -> str:
        profile = _sample_profile(
            repository=repo, licence="Apache-2.0", hybrid_ref=f"Decision record: sha256:{key}"
        )
        return generate_compliance_md(
            profile,
            coord_root=coord,
            internal_preview=True,
            reuse_toml_text='SPDX-License-Identifier = "Apache-2.0"\n',
        )

    assert f"(2026-12-23). Decision record: sha256:{digest}" in render(digest)
    assert f"sha256:{archived}" in render(archived)
    with pytest.raises(ValueError, match="V04-NOTE-06"):
        render(unrelated)
    with pytest.raises(ValueError, match="V04-NOTE-06"):
        render(digest, "other-repo")

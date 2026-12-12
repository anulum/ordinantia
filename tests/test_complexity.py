# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — cyclomatic complexity regression test
"""Prevent increases in per-function complexity in runtime and repository tools."""

import json
import re
import subprocess
from pathlib import Path

# New functions have a ceiling of ten. Reduce existing ceilings with each simplification.
CEILINGS = {
    "src/ordinantia/condition_dsl.py:build": 15,
    "src/ordinantia/condition_dsl.py:evaluate": 14,
    "src/ordinantia/crypto.py:verify_hybrid_dsse": 11,
    "src/ordinantia/crypto.py:_verify_chain_from_root": 12,
    "src/ordinantia/crypto.py:verify_delegation_chain": 18,
    "src/ordinantia/crypto.py:verify_consistency_proof": 12,
    "src/ordinantia/generators.py:_validate_standards_rows": 12,
    "src/ordinantia/generators.py:render_readme_standards_section": 11,
    "src/ordinantia/generators.py:_render_p12_markdown_for_locale": 14,
    "src/ordinantia/generators.py:generate_p12_profile_aggregate": 18,
    "src/ordinantia/importers.py:import_namespace_readonly": 15,
    "src/ordinantia/jcs.py:canonicalise_jcs": 11,
    "src/ordinantia/model_check.py:check_invariants": 13,
    "src/ordinantia/model_check.py:_next_transitions": 29,
    "src/ordinantia/publication_gate.py:check_publication_completeness": 19,
    "src/ordinantia/scanner.py:_committed_rows": 12,
    "src/ordinantia/scanner.py:scan_repository_evidence": 32,
    "src/ordinantia/standard_packs.py:load_standards_registry": 12,
    "src/ordinantia/validator.py:_check_item_rules": 60,
    "src/ordinantia/validator.py:explain_priority": 11,
    "src/ordinantia/validator.py:validate_work_bundle": 37,
    "tools/check_repository_metadata.py:validate_repository_metadata": 29,
    "tools/check_source_provenance.py:_detect_git_touched_paths": 12,
    "tools/check_source_provenance.py:_extract_png_metadata": 15,
    "tools/check_source_provenance.py:_extract_jpeg_metadata": 17,
    "tools/check_source_provenance.py:_extract_xml_asset_metadata_bytes": 13,
    "tools/check_source_provenance.py:validate_source_provenance": 17,
    "tools/check_suppression_markers.py:validate_suppression_markers": 11,
}


def test_cyclomatic_complexity() -> None:
    """Require an exact inventory so an improvement cannot silently regress later."""
    root = Path(__file__).resolve().parents[1]
    run = subprocess.run(
        [
            "ruff",
            "check",
            "--isolated",
            "--select",
            "C901",
            "--ignore-noqa",
            "--output-format",
            "json",
            "src",
            "tools",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode in (0, 1), run.stderr
    observed: dict[str, int] = {}
    for issue in json.loads(run.stdout):
        assert issue["code"] == "C901"
        path = Path(issue["filename"]).relative_to(root).as_posix()
        match = re.fullmatch(r"`([^`]+)` is too complex \((\d+) > 10\)", issue["message"])
        assert match is not None, issue
        key = f"{path}:{match[1]}"
        assert key not in observed, key
        observed[key] = int(match[2])
    assert observed == CEILINGS

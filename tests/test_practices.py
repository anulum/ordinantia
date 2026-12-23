# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests of the registered engineering practices and their public sentences
"""Hold the practices list to its sources and print a practice only on its evidence."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, cast

import pytest

from ordinantia.generators import SUPPORTED_P12_LOCALES, generate_practices_md
from ordinantia.practices import (
    K2_PRACTICES,
    PRACTICE_CLAUSES,
    counterpart_cell,
    practice_is_met,
    registry_practices,
)
from ordinantia.publication_gate import PRACTICE_ROWS
from ordinantia.scanner import scan_repository_evidence
from ordinantia.standard_packs import (
    ORDINANTIA_OSCAL_NS,
    PRACTICES_PACK_ID,
    export_oscal_catalog,
    load_standards_registry,
)

_PRACTICES = {str(entry["practice_id"]): entry for entry in registry_practices()}


def _registry() -> dict[str, Any]:
    return cast(dict[str, Any], copy.deepcopy(load_standards_registry()))


def _profile(rows: dict[str, str], *, attested: bool = False) -> dict[str, object]:
    return {
        "repository": "alpha-core",
        "deployable_and_sellable": False,
        "production_k2_release_attested": attested,
        "checker_row_statuses": rows,
        "standards": [],
    }


def test_the_sources_are_named_with_their_editions() -> None:
    """Each identifier belongs to a catalogue the registry names by edition and digest."""
    sources = _registry()["practice_sources"]
    assert sources["openssf"]["edition"].startswith("best-practices-badge 880f1cb943a815f4")
    assert sources["ssdf"]["edition"] == "version 1.1 of February 2022"
    for source in sources.values():
        assert len(source["sha256"]) == 64 and source["url"].startswith("https://")
        assert source["ids"] == list(dict.fromkeys(source["ids"]))
    assert (len(sources["openssf"]["ids"]), len(sources["ssdf"]["ids"])) == (129, 42)
    assert "change_control" not in sources["openssf"]["ids"]
    assert "two_person_review" in sources["openssf"]["ids"]
    assert {"PW.8.2", "PS.3.2"} <= set(sources["ssdf"]["ids"])


def test_every_practice_has_its_rows_and_a_counterpart_or_a_reason() -> None:
    """The three practices without a checker row are known, and a review by an agent is stated."""
    assert len(_PRACTICES) == 30
    assert {name for name, entry in _PRACTICES.items() if not entry["checker_rows"]} == {
        "automated-tests",
        "independent-review",
        "linting-and-formatting",
    }
    for entry in _PRACTICES.values():
        assert set(cast(list[str], entry["checker_rows"])) <= PRACTICE_ROWS
    review = cast(dict[str, object], _PRACTICES["independent-review"]["openssf"])
    assert review["ids"] == []
    assert "an agent is not one" in str(review["no_counterpart"])


def test_the_scanner_and_its_catalogue_read_only_standards(tmp_path: Path) -> None:
    """A practice is no standard: the catalogue stays at 59 and no candidate is a practice."""
    scan = scan_repository_evidence(tmp_path, applicability_signed_off=True)
    names = {str(row["standard_id"]) for row in cast(list[dict[str, object]], scan["candidates"])}
    assert scan["catalog_size"] == 59
    assert names and not names & set(_PRACTICES)


def test_sentences_and_practices_match_in_every_language() -> None:
    """No practice lacks a sentence, no sentence lacks a practice, and none is a placeholder."""
    assert set(PRACTICE_CLAUSES) == set(_PRACTICES)
    assert set(_PRACTICES) >= K2_PRACTICES
    for name, by_language in PRACTICE_CLAUSES.items():
        assert tuple(by_language) == SUPPORTED_P12_LOCALES, name
        for language, (one, several) in by_language.items():
            assert one.strip() == one and several.strip() == several and one and several
            assert "\u2014" not in one + several
            assert (one == several) == (language in {"zh", "ja"}), (name, language)
    for language in SUPPORTED_P12_LOCALES:
        sentences = [clauses[language] for clauses in PRACTICE_CLAUSES.values()]
        assert len(set(sentences)) == len(sentences)


@pytest.mark.parametrize(
    ("name", "rows", "attested", "met"),
    [
        ("strict-static-typing", {"F04": "y"}, False, True),
        ("strict-static-typing", {"F04": " Y "}, False, True),
        ("strict-static-typing", {"F04": "n/a"}, False, False),
        ("strict-static-typing", {"F04": "check"}, False, False),
        ("strict-static-typing", {}, False, False),
        ("static-security-analysis", {"F06": "y", "F07": "y", "F17": "y"}, False, True),
        ("static-security-analysis", {"F06": "y", "F07": "y", "F17": "gap"}, False, False),
        ("automated-tests", dict.fromkeys(PRACTICE_ROWS, "y"), True, False),
        ("signed-releases", {"R02": "y", "R04": "y", "R10": "y"}, False, False),
        ("signed-releases", {"R02": "y", "R04": "y", "R10": "y"}, True, True),
        ("signed-releases", {"R02": "y", "R04": "gap", "R10": "y"}, True, False),
    ],
)
def test_a_practice_is_met_only_by_all_of_its_rows(
    name: str, rows: dict[str, str], attested: bool, met: bool
) -> None:
    """Every row must pass; a practice without rows has no evidence here and is never met."""
    assert practice_is_met(_PRACTICES[name], _profile(rows, attested=attested)) is met


@pytest.mark.parametrize("statuses", [None, ["F04"], "F04"])
def test_a_profile_without_row_statuses_meets_nothing(statuses: object) -> None:
    """A missing or malformed status table proves no practice."""
    profile = {**_profile({}), "checker_row_statuses": statuses}
    assert not any(practice_is_met(entry, profile) for entry in _PRACTICES.values())


def test_the_release_key_must_be_attested_with_a_boolean() -> None:
    """A truthy text is not an attestation."""
    profile = _profile({"R02": "y", "R04": "y", "R10": "y"})
    profile["production_k2_release_attested"] = "yes"
    assert not practice_is_met(_PRACTICES["signed-releases"], profile)


def test_practices_md_prints_only_what_the_evidence_meets() -> None:
    """Two repositories with different evidence get different tables."""
    typed = generate_practices_md(_profile({"F04": "y", "C05": "y"}), internal_preview=True)
    rows = [line for line in typed.splitlines() if line.startswith("| ")][1:]
    assert rows == [
        "| Mutation testing | no counterpart: no criterion asks for changes of the code under "
        "test | no counterpart: SP 800-218 does not name mutation testing |",
        "| Strict static typing | `static_analysis` | `PW.7.2` |",
    ]
    assert "It does not claim the criterion." in typed
    fuzzed = generate_practices_md(_profile({"C03": "y"}), internal_preview=True)
    assert "| Fuzzing | `dynamic_analysis` | `PW.8.2` |" in fuzzed
    assert "Strict static typing" not in fuzzed
    for document in (typed, fuzzed):
        assert "change_control" not in document
        assert "Independent review" not in document


def test_practices_md_without_evidence_says_so() -> None:
    """A repository that proves nothing gets the sentence and no empty table."""
    document = generate_practices_md(_profile({}), internal_preview=True)
    assert "The evidence of this repository proves no listed practice yet." in document
    assert "| Practice |" not in document and "does not claim" not in document


def test_the_cell_lists_identifiers_or_the_reason() -> None:
    """Several identifiers are separated; none gives the statement of the registry."""
    assert counterpart_cell({"ids": ["a", "b"], "no_counterpart": None}) == "`a`, `b`"
    assert counterpart_cell({"ids": [], "no_counterpart": "why"}) == "no counterpart: why"


def test_oscal_controls_of_practices_carry_their_counterparts() -> None:
    """The catalogue names each identifier, and the reason where there is none."""
    catalog = cast(dict[str, Any], export_oscal_catalog(load_standards_registry())["catalog"])
    groups = {group["id"]: group["controls"] for group in catalog["groups"]}
    controls = {control["id"]: control for control in groups[PRACTICES_PACK_ID]}
    assert list(controls) == sorted(_PRACTICES)
    changelog = controls["changelog"]
    assert changelog["class"] == "practice"
    assert [(prop["name"], prop["value"]) for prop in changelog["props"]] == [
        ("class", "practice"),
        ("audit-domain", "documentation-claims-ip"),
        ("target-level", "production"),
        ("rigor-control-id", "uwg-practices/changelog"),
        ("openssf", "release_notes"),
        ("ssdf-no-counterpart", "SP 800-218 names no summary of changes"),
    ]
    assert {prop["ns"] for prop in changelog["props"]} == {ORDINANTIA_OSCAL_NS}
    standard = groups["uwg-now-core"][0]
    assert [prop["name"] for prop in standard["props"]][4] == "version-confirmation-needed"


def _refusals() -> list[tuple[str, dict[str, Any], str]]:
    """Return a broken registry for every rule of the practices list."""
    cases: list[tuple[str, dict[str, Any], str]] = []

    def broken(label: str, message: str) -> dict[str, Any]:
        document = _registry()
        cases.append((label, document, message))
        return document

    del broken("no sources", "practice_sources")["practice_sources"]
    del broken("one source", "practice_sources")["practice_sources"]["ssdf"]
    broken("source no object", "must list")["practice_sources"]["ssdf"] = []
    broken("source no list", "must list")["practice_sources"]["ssdf"]["ids"] = "PW.8.2"
    broken("source empty", "must list")["practice_sources"]["ssdf"]["ids"] = []
    broken("source number", "must list")["practice_sources"]["ssdf"]["ids"].append(1)
    broken("source empty name", "must list")["practice_sources"]["ssdf"]["ids"].append("")
    del broken("no practices", "practices list")["practices"]
    broken("empty practices", "practices list")["practices"] = []
    broken("practice no object", "practice_id")["practices"][0] = "fuzzing"
    broken("practice no name", "practice_id")["practices"][0]["practice_id"] = ""
    broken("practice name number", "practice_id")["practices"][0]["practice_id"] = 1
    twice = broken("practice twice", "duplicate practice_id")["practices"]
    twice.append(copy.deepcopy(twice[0]))
    for field, value, message in (
        ("pack_id", "uwg-now-core", "must belong"),
        ("audit_domain", "testing", "audit_domain"),
        ("target_level", "gold", "target_level"),
        ("severity", "P9", "severity"),
        ("checker_rows", "F04", "known row ids"),
        ("checker_rows", [4], "known row ids"),
        ("checker_rows", ["F33"], "known row ids"),
        ("openssf", ["test"], "ids and no_counterpart"),
        ("openssf", {"ids": ["test"]}, "ids and no_counterpart"),
        ("openssf", {"ids": "test", "no_counterpart": None}, "without repetition"),
        ("openssf", {"ids": ["test", "test"], "no_counterpart": None}, "without repetition"),
        ("openssf", {"ids": ["change_control"], "no_counterpart": None}, "without source"),
        ("ssdf", {"ids": ["PW8.2"], "no_counterpart": None}, "without source"),
        ("ssdf", {"ids": ["PW.7"], "no_counterpart": None}, "without source"),
        ("ssdf", {"ids": ["PW.8.2"], "no_counterpart": "none"}, "or the reason"),
        ("ssdf", {"ids": [], "no_counterpart": None}, "or the reason"),
        ("ssdf", {"ids": [], "no_counterpart": " "}, "or the reason"),
        ("ssdf", {"ids": [], "no_counterpart": 1}, "or the reason"),
    ):
        broken(f"{field}={value}", message)["practices"][-1][field] = value
    return cases


@pytest.mark.parametrize(
    ("document", "message"),
    [pytest.param(document, message, id=label) for label, document, message in _refusals()],
)
def test_a_broken_practices_list_is_refused(
    tmp_path: Path, document: dict[str, Any], message: str
) -> None:
    """Every rule fails closed, and an identifier without a source cannot come back."""
    path = tmp_path / "standards.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_standards_registry(path)

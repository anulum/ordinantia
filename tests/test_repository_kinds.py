# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests of the repository facts that decide which standards apply
"""Keep website delivery distinct from tool support in the same audit domain."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
from typing import cast

import pytest

from ordinantia.condition_dsl import ConditionExpression
from ordinantia.dry_run import compile_dry_run_standard_packs
from ordinantia.scanner import RepositoryProfile, scan_repository_evidence
from ordinantia.standard_packs import (
    STANDARDS_REGISTRY_PATH,
    export_oscal_catalog,
    load_standards_registry,
    validate_scope_domains,
)
from tests.invalid_arguments import invalid_arguments

_WEB = "wcag-2.2-aa-pdfua-warc"
_SCOPE = frozenset({"general", "web-publishing"})
_AUDIO = "itu-h870-en50332-iec62471"
_NUCLEAR = {"endf-6", "nuclear-ic-iec61513-iaea-asme"}


def _ids(scan: dict[str, object], section: str = "candidates") -> set[str]:
    rows = cast(list[dict[str, str]], scan[section])
    assert len(rows) == len({row["standard_id"] for row in rows})
    return {row["standard_id"] for row in rows}


@pytest.mark.parametrize("watch", [False, True])
def test_web_rule_tracks_what_the_repository_delivers(watch: bool) -> None:
    """A website may also build tools. A tool repository may include a local handbook."""
    site = scan_repository_evidence(
        repository_name="build-tools",
        scope_domains=_SCOPE,
        repository_kind="website",
        include_watch=watch,
        applicability_signed_off=True,
    )
    tool = scan_repository_evidence(
        repository_name="site",
        scope_domains=_SCOPE,
        repository_kind="tool",
        include_watch=watch,
        applicability_signed_off=True,
    )
    assert site["repository_kind"] == "website" and tool["repository_kind"] == "tool"
    assert site["pending_signoff_count"] == tool["pending_signoff_count"] == 0
    assert _WEB not in _ids(tool)
    assert _ids(site) == _ids(tool) | {_WEB}
    assert _ids(tool) == _ids(
        scan_repository_evidence(include_watch=watch, applicability_signed_off=True)
    )


@pytest.mark.parametrize("watch", [False, True])
def test_missing_kind_survives_signoff(watch: bool) -> None:
    """Neither a scope nor either form of approval establishes the kind."""
    scan = scan_repository_evidence(
        repository_name="website",
        scope_domains=_SCOPE,
        include_watch=watch,
        signed_off_standards={_WEB},
        applicability_signed_off=True,
    )
    assert "repository_kind" not in scan
    assert _WEB not in _ids(scan)
    assert scan["pending_signoff_count"] == 1
    pending = "pending_applicability_signoff"
    assert _ids(scan, pending) == {_WEB}
    assert cast(list[dict[str, str]], scan[pending])[0]["status"] == "missing repo.kind"


def test_domain_must_be_declared_independently_of_scope() -> None:
    """Hold missing domain evidence after class selection and resolve only matching rules."""
    scope = {"general", "audio-wellness", "nuclear-engineering"}
    all_three = _NUCLEAR | {_AUDIO}
    for domain, matches in (
        ("audio-wellness", {_AUDIO}),
        ("nuclear-engineering", _NUCLEAR),
        (None, set[str]()),
    ):
        scan = scan_repository_evidence(
            scope_domains=scope,
            repository_domain=domain,
            deployable_and_sellable=True,
            applicability_signed_off=True,
        )
        assert scan.get("repository_domain") == domain
        assert _ids(scan) & all_three == matches
        assert _ids(scan, "pending_applicability_signoff") == (
            all_three if domain is None else set()
        )
    outside = scan_repository_evidence(scope_domains=scope, applicability_signed_off=True)
    assert outside["pending_signoff_count"] == 0
    assert not _ids(outside) & all_three


@pytest.mark.parametrize("bad", ["", "tools", "to", "Tool", "tool ", False, []])
def test_reject_unregistered_kind_even_outside_web_scope(
    pytestconfig: pytest.Config, bad: object
) -> None:
    """Use exact names and distinguish omission from a supplied invalid value."""
    expected = () if isinstance(bad, str) else ("repository_kind", "kind", "kind")
    with (
        invalid_arguments(pytestconfig, "scanner", *expected),
        pytest.raises(ValueError, match="repository kind"),
    ):
        scan_repository_evidence(repository_kind=cast(str, bad))


@pytest.mark.parametrize("bad", ["", 42, " ", " other", "other ", "a\tb", "a\x00b", "a\u200bb"])
def test_reject_invalid_domain(pytestconfig: pytest.Config, bad: object) -> None:
    """Never let a malformed fact make a conditional rule disappear."""
    expected = () if isinstance(bad, str) else ("repository_domain", "domain", "domain")
    with (
        invalid_arguments(pytestconfig, "scanner", *expected),
        pytest.raises(ValueError, match="repository domain"),
    ):
        scan_repository_evidence(repository_domain=cast(str, bad))


@pytest.mark.parametrize(
    "table",
    [
        None,
        [],
        {},
        {"WEBSITE": "Upper case"},
        {"tool--chain": "Repeated hyphen"},
        {"website": False},
        {"website": ""},
        {"website": "Leading or trailing space "},
        {"website": "Split\nline"},
    ],
)
def test_reject_invalid_kind_table(tmp_path: Path, table: object) -> None:
    """A malformed vocabulary must stop loading before any profile is assessed."""
    registry = load_standards_registry()
    registry["repository_kinds"] = table
    file = tmp_path / "standards.json"
    file.write_text(json.dumps(registry), encoding="utf-8")
    with pytest.raises(ValueError, match="repository_kinds"):
        load_standards_registry(file)


def test_require_declared_kinds_and_unique_names(tmp_path: Path) -> None:
    """Never infer the whole vocabulary from a condition or silently replace an entry."""
    registry = load_standards_registry()
    kinds = cast(dict[str, str], registry.pop("repository_kinds"))
    assert set(kinds) == {"tool", "website"}
    file = tmp_path / "standards.json"
    file.write_text(json.dumps(registry), encoding="utf-8")
    with pytest.raises(ValueError, match="repository_kinds"):
        load_standards_registry(file)
    source = STANDARDS_REGISTRY_PATH.read_text(encoding="utf-8")
    for key in ('"repository_kinds":', '"website":'):
        assert source.count(key) == 1
        file.write_text(source.replace(key, key + " null, " + key), encoding="utf-8")
        with pytest.raises(ValueError, match="duplicate key"):
            load_standards_registry(file)
    with pytest.raises(ValueError, match="declared repository kind"):
        export_oscal_catalog({**registry, "repository_kinds": {"tool": kinds["tool"]}})


def _set_condition(
    registry: dict[str, object], section: str, condition: ConditionExpression
) -> None:
    entries = cast(list[dict[str, object]], registry[section])
    entries[0]["condition"] = condition.to_dict()


@pytest.mark.parametrize("section", ["standards", "practices"])
def test_check_nested_kind_references_at_each_public_boundary(tmp_path: Path, section: str) -> None:
    """Check even an unreachable condition and check mutable inputs again before export."""
    registry = load_standards_registry()
    make = ConditionExpression.build
    known = make("eq", reference="repo.kind", value="tool")
    exists = make("exists", reference="repo.kind")
    negative = make("not", children=(known,))
    accepted = make("all", children=(exists, make("not", children=(negative,))))
    _set_condition(registry, section, accepted)
    file = tmp_path / "standards.json"
    file.write_text(json.dumps(registry), encoding="utf-8")
    assert load_standards_registry(file) == registry
    for invalid in (
        make("eq", reference="repo.kind", value="web-sitte9"),
        make("eq", reference="repo.kind", value=1),
        make("exists", reference="repo.kind.name"),
        make("ne", reference="repo.kind", value="website"),
        negative,
    ):
        _set_condition(registry, section, make("any", children=(exists, invalid)))
        file.write_text(json.dumps(registry), encoding="utf-8")
        with pytest.raises(ValueError, match=r"repo\.kind"):
            load_standards_registry(file)
        with pytest.raises(ValueError, match=r"repo\.kind"):
            export_oscal_catalog(registry)
        with pytest.raises(ValueError, match=r"repo\.kind"):
            compile_dry_run_standard_packs(registry)


@pytest.mark.parametrize(
    "bad",
    [
        [" "],
        ["general "],
        ["web-publisher"],
        ["web-publishing", "web-publishing"],
        ["general", 1],
        ["general", []],
        "general",
        {"general": True},
        None,
    ],
)
def test_refuse_unrecognised_scope_before_selection(
    pytestconfig: pytest.Config, bad: object
) -> None:
    """A misspelling or duplicate must never silently exclude a website."""
    with (
        invalid_arguments(pytestconfig, "scanner", "scope_domains", "domains"),
        pytest.raises(ValueError, match="scope_domains") as error,
    ):
        scan_repository_evidence(
            scope_domains=cast(frozenset[str], bad),
            repository_kind="website",
            applicability_signed_off=True,
        )
    for name in (
        "audio-wellness",
        "corporate-records",
        "general",
        "neuromorphic-hardware",
        "nuclear-engineering",
        "quantum-computing",
        "web-publishing",
    ):
        assert name in str(error.value)


@pytest.mark.parametrize("section", ["standards", "practices"])
@pytest.mark.parametrize("bad", [None, 1, "", " ", "general ", "no\tspace"])
def test_refuse_corrupt_scope_in_registry(tmp_path: Path, section: str, bad: object) -> None:
    """Reject malformed registry names on read, pack compilation and OSCAL export."""
    registry = load_standards_registry()
    entries = cast(list[dict[str, object]], registry[section])
    entries[0]["scope_domain"] = bad
    path = tmp_path / "standards.json"
    path.write_text(json.dumps(registry), encoding="utf-8")
    with pytest.raises(ValueError, match="scope_domain"):
        load_standards_registry(path)
    with pytest.raises(ValueError, match="scope_domain"):
        compile_dry_run_standard_packs(registry)
    with pytest.raises(ValueError, match="scope_domain"):
        export_oscal_catalog(registry)


@pytest.mark.parametrize("section", ["standards", "practices"])
def test_scope_names_come_from_the_entire_registry(section: str) -> None:
    """Accept the first use of a domain in either section without a second list of names."""
    registry = load_standards_registry()
    entries = cast(list[dict[str, object]], registry[section])
    before = ["general", "future-domain"]
    with pytest.raises(ValueError, match="unknown"):
        validate_scope_domains(registry, before)
    entries[0]["scope_domain"] = "future-domain"
    assert validate_scope_domains(registry, before) == {"general", "future-domain"}
    assert before == ["general", "future-domain"]
    with pytest.raises(ValueError, match="repeats"):
        validate_scope_domains(registry, [*before, "general"])


def test_audit_scope_is_independent_of_a_valid_other_domain() -> None:
    """Permit a fact without a matching rule and preserve the explicit audit scope."""
    raw = ["audio-wellness", "web-publishing"]
    scope = validate_scope_domains(load_standards_registry(), raw)
    scan = scan_repository_evidence(
        scope_domains=scope,
        repository_domain="other",
        repository_kind="website",
        deployable_and_sellable=True,
        applicability_signed_off=True,
    )
    assert scan["scope_domains"] == ["audio-wellness", "general", "web-publishing"]
    assert scan["repository_domain"] == "other"
    assert _WEB in _ids(scan)
    assert _AUDIO not in _ids(scan)
    assert scan["pending_signoff_count"] == 0
    assert scan_repository_evidence(scope_domains=set())["scope_domains"] == ["general"]
    assert scan_repository_evidence()["scope_domains"] == ["general"]


@dataclass(frozen=True)
class _Profile:
    """A profile with the same frozen field types as RIGOR's parsed object."""

    repository: str = "example"
    scope_domains: tuple[str, ...] | None = ("general",)
    deployable_and_sellable: bool | None = None
    include_watch: bool | None = None
    domain: str | None = None
    kind: str | None = None


def test_unknown_flags_stay_pending_after_signoff() -> None:
    """Missing profile flags and an express false lead to different decisions."""
    raw = _Profile(scope_domains=("general", "web-publishing"))
    scan = scan_repository_evidence(repository_profile=raw, applicability_signed_off=True)
    waiting = cast(list[dict[str, str]], scan["pending_applicability_signoff"])
    assert Counter(row["status"] for row in waiting) == {
        "missing include_watch": 5,
        "missing deployable_and_sellable": 12,
        "missing repo.kind": 1,
    }
    assert scan["pending_signoff_count"] == 18
    assert scan["repository"] == raw.repository
    assert _WEB in _ids(scan, "pending_applicability_signoff")
    for watch, deploy, outstanding in ((False, None, 12), (None, False, 5), (False, False, 0)):
        facts = replace(raw, kind="website", include_watch=watch, deployable_and_sellable=deploy)
        decided = scan_repository_evidence(repository_profile=facts, applicability_signed_off=True)
        assert decided["pending_signoff_count"] == outstanding
        assert _WEB in _ids(decided)
    direct = scan_repository_evidence(repository_name="example", applicability_signed_off=True)
    explicit = _Profile(include_watch=False, deployable_and_sellable=False)
    assert direct == scan_repository_evidence(
        repository_profile=explicit, applicability_signed_off=True
    )


def test_omitted_scope_preserves_every_decision() -> None:
    """No scope declaration is different from an explicit empty one."""
    profile = _Profile(scope_domains=None, include_watch=False, deployable_and_sellable=False)
    pending = scan_repository_evidence(repository_profile=profile, applicability_signed_off=True)
    assert pending["catalog_size"] == pending["pending_signoff_count"] == 59
    assert pending["candidates"] == []
    assert pending["scope_domains"] is None
    waiting = cast(list[dict[str, str]], pending["pending_applicability_signoff"])
    assert {row["status"] for row in waiting} == {"missing scope_domains"}
    explicit = scan_repository_evidence(
        repository_profile=replace(profile, scope_domains=()), applicability_signed_off=True
    )
    assert explicit["scope_domains"] == ["general"]
    assert explicit["pending_signoff_count"] == 0
    assert explicit["applicable_count"] == 40


@pytest.mark.parametrize("value", ["false", 0, 1, [], {}])
def test_flags_need_real_booleans(pytestconfig: pytest.Config, value: object) -> None:
    """A supplied flag must retain its type in either calling convention."""
    bad = cast(bool, value)
    with pytest.raises(ValueError, match="include_watch"):
        scan_repository_evidence(repository_profile=_Profile(include_watch=bad))
    with pytest.raises(ValueError, match="deployable_and_sellable"):
        scan_repository_evidence(repository_profile=_Profile(deployable_and_sellable=bad))
    with (
        invalid_arguments(pytestconfig, "scanner", "include_watch", "watch"),
        pytest.raises(ValueError, match="include_watch"),
    ):
        scan_repository_evidence(include_watch=bad)
    with (
        invalid_arguments(pytestconfig, "scanner", "deployable_and_sellable", "deployable"),
        pytest.raises(ValueError, match="deployable_and_sellable"),
    ):
        scan_repository_evidence(deployable_and_sellable=bad)


def test_profile_cannot_silently_override_direct_facts(pytestconfig: pytest.Config) -> None:
    """Keep the source of application facts unambiguous."""
    profile = _Profile()
    with (
        invalid_arguments(pytestconfig, "scanner", "repository_profile", "profile"),
        pytest.raises(ValueError, match="parsed profile"),
    ):
        scan_repository_evidence(repository_profile=cast(RepositoryProfile, {}))
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, repository_name="other")
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, repository_kind="tool")
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, repository_domain="other")
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, deployable_and_sellable=True)
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, include_watch=True)
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, scope_domains=_SCOPE)
    with pytest.raises(ValueError, match="repository name"):
        scan_repository_evidence(repository_profile=_Profile(repository=" "))
    with pytest.raises(ValueError, match="scope_domains"):
        scan_repository_evidence(repository_profile=_Profile(scope_domains=("general", "general")))


def test_profile_rejects_explicit_scope_default() -> None:
    """Keep an unstated scope distinct from an explicit general audit."""
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(
            repository_profile=_Profile(scope_domains=None), scope_domains=frozenset({"general"})
        )


def test_profile_rejects_explicit_false_for_watch() -> None:
    """Even an explicit false would decide rules left pending by the profile."""
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=_Profile(), include_watch=False)


def test_profile_rejects_explicit_false_for_deployment() -> None:
    """Do not accept a sellability decision beside a parsed profile."""
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=_Profile(), deployable_and_sellable=False)


def test_profile_rejects_explicit_unknown_labels() -> None:
    """Explicit null labels are direct arguments too."""
    profile = _Profile(kind="tool", domain="web-publishing")
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, repository_name=None)
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, repository_kind=None)
    with pytest.raises(ValueError, match="direct"):
        scan_repository_evidence(repository_profile=profile, repository_domain=None)


@pytest.mark.parametrize("bad", [" app", "app ", "a\npp", "ap\u200bp", "a\x00pp"])
def test_repository_label_cannot_hide_characters(bad: str) -> None:
    """Reject altered labels at both entry points without echoing them."""
    with pytest.raises(ValueError, match="repository name") as parsed:
        scan_repository_evidence(repository_profile=_Profile(repository=bad))
    with pytest.raises(ValueError, match="repository name") as direct:
        scan_repository_evidence(repository_name=bad)
    assert bad not in str(parsed.value) and bad not in str(direct.value)


def test_repository_label_preserves_printable_text_and_direct_defaults() -> None:
    """Accept spaces inside names and retain the original direct call defaults."""
    name = "Žilina 工具"
    legacy = scan_repository_evidence(repository_name=name)
    direct = scan_repository_evidence(
        repository_name=name,
        repository_kind=None,
        repository_domain=None,
        scope_domains={"general"},
        include_watch=False,
        deployable_and_sellable=False,
    )
    profile = _Profile(repository=name, include_watch=False, deployable_and_sellable=False)
    assert legacy["repository"] == name
    assert scan_repository_evidence(repository_profile=profile) == direct == legacy

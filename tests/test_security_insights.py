# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — closed-schema validation for OpenSSF Security Insights v2.2.0
"""Verify SECURITY-INSIGHTS.yml conforms to OpenSSF Security Insights v2.2.0 closed keys."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]

_CONTACT_KEYS = frozenset({"name", "email", "affiliation", "social", "primary"})


def _assert_contact(entry: object) -> None:
    assert isinstance(entry, dict)
    mapping = cast(dict[str, object], entry)
    assert set(mapping) <= _CONTACT_KEYS
    name = mapping.get("name")
    email = mapping.get("email")
    assert isinstance(name, str) and name
    assert isinstance(email, str) and "@" in email
    assert isinstance(mapping.get("primary"), bool)


def test_security_insights_conforms_to_v2_2_0_closed_schema() -> None:
    """SECURITY-INSIGHTS.yml uses only valid OpenSSF Security Insights v2.2.0 keys and values."""
    raw = (REPO_ROOT / "SECURITY-INSIGHTS.yml").read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw)
    assert isinstance(loaded, dict)
    doc = cast(dict[str, object], loaded)
    assert set(doc) == {"header", "project", "repository"}

    header = cast(dict[str, object], doc["header"])
    assert set(header) <= {"schema-version", "last-updated", "last-reviewed", "url", "comment"}
    assert header["schema-version"] == "2.2.0"
    assert isinstance(header["last-updated"], str) and len(header["last-updated"]) == 10
    assert isinstance(header["last-reviewed"], str) and len(header["last-reviewed"]) == 10
    assert header["url"] == "https://github.com/anulum/ordinantia/blob/main/SECURITY-INSIGHTS.yml"

    project = cast(dict[str, object], doc["project"])
    assert set(project) <= {
        "name",
        "homepage",
        "administrators",
        "repositories",
        "vulnerability-reporting",
        "documentation",
        "roadmap",
        "funding",
        "steward",
    }
    assert project["name"] == "Ordinantia"
    assert project["homepage"] == "https://github.com/anulum/ordinantia"

    admins = cast(list[object], project["administrators"])
    assert len(admins) >= 1
    for admin in admins:
        _assert_contact(admin)
    assert any(cast(dict[str, object], a)["primary"] is True for a in admins)

    repos = cast(list[object], project["repositories"])
    assert len(repos) >= 1
    for repo_entry in repos:
        assert isinstance(repo_entry, dict)
        rm = cast(dict[str, object], repo_entry)
        assert set(rm) <= {"name", "url", "comment"}
        assert rm["name"] == "ordinantia"
        assert rm["url"] == "https://github.com/anulum/ordinantia"
        assert isinstance(rm["comment"], str) and rm["comment"]

    vuln = cast(dict[str, object], project["vulnerability-reporting"])
    assert set(vuln) <= {
        "reports-accepted",
        "bug-bounty-available",
        "bug-bounty-url",
        "policy",
        "contact",
        "comment",
        "pgp-key",
        "in-scope",
        "out-of-scope",
    }
    assert vuln["reports-accepted"] is True
    assert vuln["bug-bounty-available"] is False
    assert vuln["policy"] == "https://github.com/anulum/ordinantia/blob/main/SECURITY.md"
    _assert_contact(vuln["contact"])

    repo = cast(dict[str, object], doc["repository"])
    assert set(repo) <= {
        "url",
        "status",
        "accepts-change-request",
        "accepts-automated-change-request",
        "bug-fixes-only",
        "core-team",
        "license",
        "security",
        "documentation",
        "funding",
        "release",
    }
    assert repo["url"] == "https://github.com/anulum/ordinantia"
    assert repo["status"] == "active"
    assert repo["accepts-change-request"] is True
    assert repo["accepts-automated-change-request"] is False
    assert repo["bug-fixes-only"] is False

    core_team = cast(list[object], repo["core-team"])
    assert len(core_team) >= 1
    for member in core_team:
        _assert_contact(member)

    lic = cast(dict[str, object], repo["license"])
    assert set(lic) <= {"expression", "url"}
    assert lic["expression"] == "AGPL-3.0-or-later"
    assert lic["url"] == "https://github.com/anulum/ordinantia/blob/main/LICENSE"

    sec = cast(dict[str, object], repo["security"])
    assert set(sec) == {"assessments"}
    assessments = cast(dict[str, object], sec["assessments"])
    assert set(assessments) <= {"self", "third-party"}
    self_assess = cast(dict[str, object], assessments["self"])
    assert set(self_assess) <= {"comment", "evidence"}
    assert isinstance(self_assess["comment"], str) and self_assess["comment"]

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — deterministic public-surface generators and conformance attestations (D09 r4)
"""Generate COMPLIANCE.md, PRACTICES.md, README Standards (P10), AGENTS.md, DSSE & OD-5."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Final, cast

from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.publication_gate import (
    APPROVED_DEVELOPMENT_STATEMENT as APPROVED_DEVELOPMENT_STATEMENT,
)
from ordinantia.publication_gate import (
    APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT as APPROVED_REPOSITORY_DEVELOPMENT_STATEMENT,
)
from ordinantia.publication_gate import (
    INTERNAL_PREVIEW_MARKER as INTERNAL_PREVIEW_MARKER,
)
from ordinantia.publication_gate import (
    INTERNAL_PREVIEW_NOTICE as INTERNAL_PREVIEW_NOTICE,
)
from ordinantia.publication_gate import (
    PublicationGateError as PublicationGateError,
)
from ordinantia.publication_gate import (
    check_publication_completeness as check_publication_completeness,
)
from ordinantia.publication_gate import (
    enforce_publication_gate as enforce_publication_gate,
)
from ordinantia.scanner import FRAMEWORK_STANDARD_IDS, OPENSSF_BADGE_LEVELS
from ordinantia.schema_validation import validate_instance
from ordinantia.standard_packs import (
    BASELINE_LICENCE,
    DECISION_RECORD_RE,
    ED25519_ALGORITHM,
    PackSigner,
    load_standards_registry,
    sealed_owner_decision_dates,
    validate_pack_licence,
)

HYBRID_RESERVATION_SENTENCE: Final = (
    "Hybrid and bespoke licensing reserved by the rights holder; commercial licences available."
)
BASELINE_LICENCE_STATEMENT: Final = f"AGPL-3.0-or-later (baseline). {HYBRID_RESERVATION_SENTENCE}"
PENDING_REGENERATION_MARKER: Final = "<!-- tier0v2:hand-written pending-regeneration -->"
STANDARDS_START_MARKER: Final = "<!-- standards:start -->"
STANDARDS_END_MARKER: Final = "<!-- standards:end -->"
LOGO_START_MARKER: Final = "<!-- logo-block:start -->"
LOGO_END_MARKER: Final = "<!-- logo-block:end -->"
LOCK_HEADER_RE: Final = re.compile(
    r"<!--\s*uwg-generated:\s*effective_profile_lock=sha256:([0-9a-f]{64})\s*-->"
)
AGGREGATE_HEADER_RE: Final = re.compile(
    r"<!--\s*uwg-generated:\s*ecosystem_aggregate=sha256:([0-9a-f]{64})\s*-->"
)
DEFAULT_ECOSYSTEM_STANDARDS_URL: Final = "https://anulum.li/standards/"
SUPPORTED_P12_LOCALES: Final[tuple[str, ...]] = ("en", "de", "sk", "zh", "ja")
_P12_CONFORMS_STATUSES: Final[frozenset[str]] = frozenset({"certified", "conformance-tested"})
_P12_TDM_HEADING_RE: Final = re.compile(
    r"^(#{1,6})\s+[^\n]*(?:text[- ]and[- ]data[- ]mining|\bTDM\b|scraping"
    r"|text-?\s+und\s+data[- ]mining|vyťažovanie\s+textov"
    r"|文本与数据挖掘|テキスト[・および]*データマイニング)[^\n]*$",
    re.IGNORECASE | re.MULTILINE,
)
_HTTPS_URL_RE: Final = re.compile(r"^https://[^\s<>\"']+$")
_P12_PLANNED_TOKEN_RE: Final = re.compile(r"\bplanned\b", re.IGNORECASE)
_P12_PRACTICE_SPECS: Final[
    tuple[tuple[str, tuple[str, ...], bool, dict[str, tuple[str, str]]], ...]
] = (
    (
        "static_analysis_and_typing",
        ("F04",),
        False,
        {
            "en": (
                "enforces strict static analysis and typing",
                "enforce strict static analysis and typing",
            ),
            "de": (
                "erzwingt strenge statische Analyse und Typprüfung",
                "erzwingen strenge statische Analyse und Typprüfung",
            ),
            "sk": (
                "vynucuje prísnu statickú analýzu a typovú kontrolu",
                "vynucujú prísnu statickú analýzu a typovú kontrolu",
            ),
            "zh": (
                "强制执行严格静态分析与类型检查",
                "强制执行严格静态分析与类型检查",
            ),
            "ja": (
                "厳格な静的解析および型検査を適用しています",
                "厳格な静的解析および型検査を適用しています",
            ),
        },
    ),
    (
        "reuse_provenance",
        ("F38",),
        False,
        {
            "en": (
                "carries verified REUSE 3.3 and SPDX provenance headers",
                "carry verified REUSE 3.3 and SPDX provenance headers",
            ),
            "de": (
                "führt geprüfte REUSE-3.3- und SPDX-Herkunftsangaben",
                "führen geprüfte REUSE-3.3- und SPDX-Herkunftsangaben",
            ),
            "sk": (
                "nesie overené hlavičky pôvodu REUSE 3.3 a SPDX",
                "nesú overené hlavičky pôvodu REUSE 3.3 a SPDX",
            ),
            "zh": (
                "带有经核验的 REUSE 3.3 与 SPDX 溯源声明头",
                "带有经核验的 REUSE 3.3 与 SPDX 溯源声明头",
            ),
            "ja": (
                "検証済み REUSE 3.3 および SPDX 出所ヘッダを備えています",
                "検証済み REUSE 3.3 および SPDX 出所ヘッダを備えています",
            ),
        },
    ),
    (
        "pinned_ci_and_sbom",
        ("F07", "F09"),
        False,
        {
            "en": (
                "runs pinned read-only CI with CycloneDX SBOM and OSV advisory checks",
                "run pinned read-only CI with CycloneDX SBOM and OSV advisory checks",
            ),
            "de": (
                "betreibt fest gepinnte Read-Only-CI mit CycloneDX-SBOM und OSV-Prüfung",
                "betreiben fest gepinnte Read-Only-CI mit CycloneDX-SBOM und OSV-Prüfung",
            ),
            "sk": (
                "prevádzkuje pripnutú CI iba na čítanie s CycloneDX SBOM a kontrolou OSV",
                "prevádzkujú pripnutú CI iba na čítanie s CycloneDX SBOM a kontrolou OSV",
            ),
            "zh": (
                "运行固定版本的只读 CI，并启用 CycloneDX SBOM 与 OSV 漏洞扫描",
                "运行固定版本的只读 CI，并启用 CycloneDX SBOM 与 OSV 漏洞扫描",
            ),
            "ja": (
                "固定版読み取り専用 CI と CycloneDX SBOM・OSV 検査を実行しています",
                "固定版読み取り専用 CI と CycloneDX SBOM・OSV 検査を実行しています",
            ),
        },
    ),
    (
        "property_testing",
        ("C02",),
        False,
        {
            "en": ("runs property-based tests", "run property-based tests"),
            "de": (
                "führt eigenschaftsbasierte Tests aus",
                "führen eigenschaftsbasierte Tests aus",
            ),
            "sk": (
                "spúšťa testy založené na vlastnostiach",
                "spúšťajú testy založené na vlastnostiach",
            ),
            "zh": ("运行基于属性的测试", "运行基于属性的测试"),
            "ja": (
                "プロパティベーステストを実行しています",
                "プロパティベーステストを実行しています",
            ),
        },
    ),
    (
        "fuzzing",
        ("C03",),
        False,
        {
            "en": ("runs fuzz testing", "run fuzz testing"),
            "de": ("führt Fuzzing-Tests aus", "führen Fuzzing-Tests aus"),
            "sk": ("spúšťa fuzzingové testy", "spúšťajú fuzzingové testy"),
            "zh": ("运行模糊测试", "运行模糊测试"),
            "ja": ("ファジングテストを実行しています", "ファジングテストを実行しています"),
        },
    ),
    (
        "mutation_testing",
        ("C05",),
        False,
        {
            "en": ("runs mutation testing", "run mutation testing"),
            "de": ("führt Mutationstests aus", "führen Mutationstests aus"),
            "sk": ("spúšťa mutačné testovanie", "spúšťajú mutačné testovanie"),
            "zh": ("运行变异测试", "运行变异测试"),
            "ja": (
                "ミューテーションテストを実行しています",
                "ミューテーションテストを実行しています",
            ),
        },
    ),
    (
        "signed_release_provenance",
        ("R02",),
        True,
        {
            "en": (
                "publishes cryptographically signed release provenance (SLSA v1.0 / in-toto DSSE)",
                "publish cryptographically signed release provenance (SLSA v1.0 / in-toto DSSE)",
            ),
            "de": (
                "veröffentlicht kryptografisch signierte Release-Provenienz "
                "(SLSA v1.0 / in-toto DSSE)",
                "veröffentlichen kryptografisch signierte Release-Provenienz "
                "(SLSA v1.0 / in-toto DSSE)",
            ),
            "sk": (
                "zverejňuje kryptograficky podpísanú provenienciu vydaní "
                "(SLSA v1.0 / in-toto DSSE)",
                "zverejňujú kryptograficky podpísanú provenienciu vydaní "
                "(SLSA v1.0 / in-toto DSSE)",
            ),
            "zh": (
                "发布经密码学签名的发行溯源证明（SLSA v1.0 / in-toto DSSE）",
                "发布经密码学签名的发行溯源证明（SLSA v1.0 / in-toto DSSE）",
            ),
            "ja": (
                "暗号署名済みのリリース来歴（SLSA v1.0 / in-toto DSSE）を公開しています",
                "暗号署名済みのリリース来歴（SLSA v1.0 / in-toto DSSE）を公開しています",
            ),
        },
    ),
)
_P12_LOCALE_TEXT: Final[dict[str, dict[str, str]]] = {
    "en": {
        "heading": "Followed practices and standards",
        "scope_line_one": "{adopted} of {total} public repositories has completed full "
        "practice and standards adoption.",
        "scope_line_few": "{adopted} of {total} public repositories have completed full "
        "practice and standards adoption.",
        "scope_line_other": "{adopted} of {total} public repositories have completed full "
        "practice and standards adoption.",
        "practice_line": "{count} of {total} public repositories {clause}.",
        "practices_label": "Verified engineering practices",
        "ecosystem_label": "Ecosystem-wide standards",
        "domains_label": "Per-domain standard highlights",
        "conforms_label": "Conforms",
        "implements_label": "Implements",
        "aligned_label": "Aligned with",
        "count_suffix": "({count} of {total})",
        "overview_prefix": "Full ecosystem catalogue:",
        "overview_link": "Ecosystem standards overview",
        "adopted_repos_label": "Adopted public repositories",
        "dev_statement_label": "Development statement",
    },
    "de": {
        "heading": "Befolgte Praktiken und Standards",
        "scope_line_one": "{adopted} von {total} öffentlichen Repositories hat die vollständige "
        "Übernahme der Praktiken und Standards abgeschlossen.",
        "scope_line_few": "{adopted} von {total} öffentlichen Repositories haben die vollständige "
        "Übernahme der Praktiken und Standards abgeschlossen.",
        "scope_line_other": "{adopted} von {total} öffentlichen Repositories haben die "
        "vollständige Übernahme der Praktiken und Standards abgeschlossen.",
        "practice_line": "{count} von {total} öffentlichen Repositories {clause}.",
        "practices_label": "Geprüfte Entwicklungspraktiken",
        "ecosystem_label": "Ökosystemweite Standards",
        "domains_label": "Bereichsspezifische Standards",
        "conforms_label": "Konform",
        "implements_label": "Implementiert",
        "aligned_label": "Ausgerichtet an",
        "count_suffix": "({count} von {total})",
        "overview_prefix": "Vollständiger Ökosystem-Katalog:",
        "overview_link": "Übersicht der Ökosystem-Standards",
        "adopted_repos_label": "Vollständig übernommene öffentliche Repositories",
        "dev_statement_label": "Entwicklungserklärung",
    },
    "sk": {
        "heading": "Dodržiavané postupy a normy",
        "scope_line_one": "{adopted} {prep} {total} verejných repozitárov dokončil úplnú "
        "adopciu inžinierskych postupov a noriem.",
        "scope_line_few": "{adopted} {prep} {total} verejných repozitárov dokončili úplnú "
        "adopciu inžinierskych postupov a noriem.",
        "scope_line_other": "{adopted} {prep} {total} verejných repozitárov dokončilo úplnú "
        "adopciu inžinierskych postupov a noriem.",
        "practice_line": "{count} {prep} {total} verejných repozitárov {clause}.",
        "practices_label": "Overené inžinierske postupy",
        "ecosystem_label": "Normy v rámci celého ekosystému",
        "domains_label": "Doménové normy",
        "conforms_label": "Spĺňa (certifikované alebo testované na zhodu)",
        "implements_label": "Implementuje",
        "aligned_label": "Zosúladené s",
        "count_suffix": "({count} {prep} {total})",
        "overview_prefix": "Úplný katalóg ekosystému:",
        "overview_link": "Prehľad noriem ekosystému",
        "adopted_repos_label": "Verejné repozitáre s plnou adopciou",
        "dev_statement_label": "Vyhlásenie o vývoji",
    },
    "zh": {
        "heading": "遵循的工程实践与标准",
        "scope_line_one": (
            "{total} 个公开仓库中有 {adopted} 个已完成全部工程实践与标准的完整采用。"
        ),
        "scope_line_few": (
            "{total} 个公开仓库中有 {adopted} 个已完成全部工程实践与标准的完整采用。"
        ),
        "scope_line_other": (
            "{total} 个公开仓库中有 {adopted} 个已完成全部工程实践与标准的完整采用。"
        ),
        "practice_line": "{total} 个公开仓库中有 {count} 个{clause}。",
        "practices_label": "已验证的工程实践",
        "ecosystem_label": "全生态系统标准",
        "domains_label": "各领域标准重点",
        "conforms_label": "符合（经认证或一致性测试）",
        "implements_label": "已实现",
        "aligned_label": "对齐",
        "count_suffix": "（{count}/{total}）",
        "overview_prefix": "完整生态系统标准目录：",
        "overview_link": "生态系统标准总览",
        "adopted_repos_label": "已完成完整采用的公开仓库",
        "dev_statement_label": "开发声明",
    },
    "ja": {
        "heading": "採用しているエンジニアリング実践と標準",
        "scope_line_one": "公開リポジトリ {total} 件中 {adopted} 件が実践および標準の完全導入を"
        "完了しています。",
        "scope_line_few": "公開リポジトリ {total} 件中 {adopted} 件が実践および標準の完全導入を"
        "完了しています。",
        "scope_line_other": "公開リポジトリ {total} 件中 {adopted} 件が実践および標準の完全導入を"
        "完了しています。",
        "practice_line": "公開リポジトリ {total} 件中 {count} 件が{clause}。",
        "practices_label": "検証済みエンジニアリング実践",
        "ecosystem_label": "エコシステム全体の標準",
        "domains_label": "分野別標準ハイライト",
        "conforms_label": "適合（認証・適合試験済み）",
        "implements_label": "実装",
        "aligned_label": "整合",
        "count_suffix": "（{count}/{total}）",
        "overview_prefix": "エコシステム全体の標準一覧：",
        "overview_link": "エコシステム標準概要",
        "adopted_repos_label": "完全導入済みの公開リポジトリ",
        "dev_statement_label": "開発に関する声明",
    },
}
_P12_DOMAIN_LABELS: Final[dict[str, dict[str, str]]] = {
    "audio-wellness": {
        "en": "Audio and wellness",
        "de": "Audio und Wohlbefinden",
        "sk": "Audio a bezpečnosť počúvania",
        "zh": "音频与健康安全",
        "ja": "オーディオ・ウェルネス",
    },
    "corporate-records": {
        "en": "Corporate records",
        "de": "Unternehmensunterlagen",
        "sk": "Podnikové záznamy",
        "zh": "机构记录",
        "ja": "法人記録",
    },
    "neuromorphic-hardware": {
        "en": "Neuromorphic hardware",
        "de": "Neuromorphe Hardware",
        "sk": "Neuromorfný hardvér",
        "zh": "神经形态硬件",
        "ja": "ニューロモーフィックハードウェア",
    },
    "nuclear-engineering": {
        "en": "Reactor and nuclear engineering",
        "de": "Reaktor- und Kerntechnik",
        "sk": "Reaktorové a jadrové inžinierstvo",
        "zh": "反应堆与核工程",
        "ja": "原子炉・原子力工学",
    },
    "quantum-computing": {
        "en": "Quantum computing",
        "de": "Quantencomputing",
        "sk": "Kvantové výpočty",
        "zh": "量子计算",
        "ja": "量子計算",
    },
    "web-publishing": {
        "en": "Web publishing",
        "de": "Web-Publikation",
        "sk": "Webové publikovanie",
        "zh": "网页发布",
        "ja": "ウェブ公開",
    },
}
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_INTERNAL_ID_RE: Final = re.compile(r"\b([A-Z]{2,8})-[1-9][0-9]*\b(?!\.)")
_NON_ITEM_PREFIXES: Final[frozenset[str]] = frozenset(
    {
        "AGPL",
        "GPL",
        "LGPL",
        "BSD",
        "MPL",
        "EPL",
        "EUPL",
        "OFL",
        "CC",
        "ISO",
        "IEC",
        "IEEE",
        "NIST",
        "RFC",
        "CVE",
        "CWE",
        "SHA",
        "UTF",
        "SPDX",
        "DO",
        "ED",
        "ML",
        "EU",
        "SP",
        "SLSA",
        "FIPS",
        "ASME",
        "PCI",
        "SOC",
        "OSPS",
        "PEP",
        "CEN",
        "CLC",
        "ITU",
        "EN",
        "ENDF",
        "ECMA",
        "OCI",
        "WCAG",
        "TLP",
        "CVSS",
        "SSVC",
        "EPSS",
        "ASVS",
        "MASVS",
        "LLM",
        "OR",
        "BIS",
        "NQA",
        "RG",
        "SSG",
        "CFR",
        "INCF",
        "TUF",
        "CODATA",
        "OCFL",
    }
)
_VENDOR_LEAK_RE: Final = re.compile(
    r"\b(?:anthropic|openai|google|claude-opus|claude-sonnet|gpt-4|gpt-5|gemini-\d)\b",
    re.IGNORECASE,
)
_TDM_HEADING_RE: Final = re.compile(
    r"^(#{1,6})\s+[^\n]*(?:text[- ]and[- ]data[- ]mining|\bTDM\b|scraping)[^\n]*$",
    re.IGNORECASE | re.MULTILINE,
)
_BADGE_LINE_RE: Final = re.compile(
    r"(?:!\[[^\]]*\]\([^)]*(?:badge|shields\.io|bestpractices\.dev|reuse\.software|scorecard|zenodo\.org|codecov\.io)[^)]*\)"
    r"|<img\b[^>]*src=[\"'][^\"']*(?:badge|shields\.io|bestpractices\.dev|reuse\.software|scorecard|zenodo\.org|codecov\.io)[^\"']*[\"'])",
    re.IGNORECASE,
)
_VALID_STATUSES: Final[frozenset[str]] = frozenset(
    {"certified", "conformance-tested", "implements", "aligned", "planned"}
)
_PROMOTED_STATUSES: Final[frozenset[str]] = frozenset(
    {"certified", "conformance-tested", "implements"}
)
_REUSE_IDS: Final[frozenset[str]] = frozenset({"reuse-3.3", "reuse-3.3-spdx"})
_GATE_IDS: Final[frozenset[str]] = frozenset(
    {
        "openssf-best-practices",
        "nist-ssdf-sp-800-218",
        "pep-561-typed-packages",
        "conventional-commits-1.0",
        "cyclonedx-1.6-purl-cle",
        "osv-schema",
        "iso-29110-9001-33001",
        "github-ci-workflows",
    }
)
_ATTESTATION_IDS: Final[frozenset[str]] = frozenset({"slsa-v1.0", "in-toto-statement-v1-dsse"})
_REUSE_SPDX_RE: Final = re.compile(r'SPDX-License-Identifier\s*=\s*"([^"]+)"')
DSSE_PAYLOAD_TYPE_IN_TOTO: Final = "application/vnd.in-toto+json"


def compute_effective_profile_lock(profile: dict[str, object]) -> str:
    """Compute the deterministic RFC 8785 JCS SHA-256 ``EffectiveProfileLock`` digest."""
    return jcs_sha256(profile)


def _format_lock_comment(lock_sha256: str) -> str:
    return f"<!-- uwg-generated: effective_profile_lock=sha256:{lock_sha256} -->"


def _validate_standards_rows(standards: Sequence[dict[str, object]]) -> None:
    """Enforce status vocabulary, R41/E1 per-standard evidence, E2 framework mapping and E3."""
    seen_evidence: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for row in standards:
        std_id = str(row.get("standard_id", ""))
        status = str(row.get("status", ""))
        if status not in _VALID_STATUSES:
            raise ValueError(f"unsupported standard status: {status!r}")
        if status == "planned" and row.get("applicability_signed_off") is not True:
            raise ValueError(
                f"VAL-30/E3: public 'planned' standard {std_id!r} requires "
                "applicability_signed_off=True"
            )
        if status in _PROMOTED_STATUSES:
            ev_sha = cast(str | None, row.get("evidence_sha256"))
            ev_url = cast(str | None, row.get("public_ci_run_url"))
            if not (ev_sha or ev_url):
                raise ValueError(f"R41: standard {std_id!r} with status {status!r} lacks evidence")
            if std_id in FRAMEWORK_STANDARD_IDS:
                mapping_sha = str(row.get("practice_mapping_sha256") or "")
                if _HEX64_RE.fullmatch(mapping_sha) is None:
                    raise ValueError(
                        f"VAL-30/E2: framework standard {std_id!r} requires 64-hex "
                        "practice_mapping_sha256 before claiming promoted status"
                    )
                if (
                    std_id == "openssf-best-practices"
                    and str(row.get("achieved_badge_level", "")).strip().lower()
                    not in OPENSSF_BADGE_LEVELS
                ):
                    raise ValueError(
                        "VAL-30/E2: openssf-best-practices requires achieved_badge_level "
                        "in {'passing', 'silver', 'gold'}"
                    )
            if ev_sha:
                checker_rows = tuple(
                    str(r) for r in cast(list[object], row.get("checker_rows", []))
                )
                art_paths = tuple(
                    str(a["path"])
                    for a in cast(list[dict[str, str]], row.get("evidence_artifacts", []))
                )
                sig = (checker_rows, art_paths)
                prev = seen_evidence.get(ev_sha)
                if prev is not None and (not art_paths or prev == sig):
                    raise ValueError(
                        f"VAL-30/E1: omnibus evidence_sha256 reused on {std_id!r} without "
                        "distinct per-standard checker_rows/evidence_artifacts"
                    )
                seen_evidence[ev_sha] = sig
        title = str(row.get("title", ""))
        if any(
            m.group(1) not in _NON_ITEM_PREFIXES for m in _INTERNAL_ID_RE.finditer(title)
        ) or _VENDOR_LEAK_RE.search(title):
            raise ValueError(f"VAL-30: forbidden public token in standard title: {title!r}")


def _format_evidence_cell(row: dict[str, object]) -> str:
    """Format per-standard Checker r8 row IDs plus specific artefact/tool-report digests (E1)."""
    checker_rows = [str(r) for r in cast(list[object], row.get("checker_rows", []))]
    artifacts = cast(list[dict[str, str]], row.get("evidence_artifacts", []))
    status = str(row.get("status", ""))
    std_id = str(row.get("standard_id", ""))

    if artifacts:
        if len(artifacts) == 1:
            art_desc = f"`{artifacts[0]['path']}` (`sha256:{artifacts[0]['sha256']}`)"
        else:
            parts = ", ".join(f"`{a['path']}` (`sha256:{a['sha256'][:16]}…`)" for a in artifacts)
            art_desc = f"{parts}; set `sha256:{row['evidence_sha256']}`"
        prefix = f"rows `{', '.join(checker_rows)}` — " if checker_rows else ""
        cell = f"{prefix}{art_desc}"
    elif row.get("public_ci_run_url"):
        cell = str(row["public_ci_run_url"])
    elif row.get("evidence_sha256"):
        cell = f"`sha256:{row['evidence_sha256']}`"
    elif checker_rows and status == "aligned":
        suffix = " (practice mapping pending)" if std_id in FRAMEWORK_STANDARD_IDS else " (partial)"
        return f"rows `{', '.join(checker_rows)}`{suffix}"
    else:
        return "—"

    mapping_sha = cast(str | None, row.get("practice_mapping_sha256"))
    if mapping_sha:
        badge = cast(str | None, row.get("achieved_badge_level"))
        badge_note = f", badge `{badge}`" if badge else ""
        cell += f"; mapping `sha256:{mapping_sha[:16]}…`{badge_note}"
    return cell


def _extract_reuse_spdx_summary(reuse_toml_text: str) -> tuple[str, ...]:
    """Return sorted unique SPDX identifiers declared in ``REUSE.toml``."""
    return tuple(sorted(set(_REUSE_SPDX_RE.findall(reuse_toml_text))))


_R36_LOCALE_TEXT: Final[dict[str, dict[str, object]]] = {
    "en": {
        "plural_core": (
            "These repositories are developed with ANULUM's in-house agentic system, "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, under the accountability "
            "of the rights holder, Miroslav Šotek (ANULUM)."
        ),
        "singular_core": (
            "This repository is developed with ANULUM's in-house agentic system, "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, under the accountability "
            "of the rights holder, Miroslav Šotek (ANULUM)."
        ),
        "sentence_join": " ",
        "controls_wrapper": "Verified engineering controls include {joined}.",
        "sep": ", ",
        "last_sep": " and ",
        "controls": (
            "deterministic static analysis and verification gates",
            "REUSE 3.3 provenance headers",
            "cryptographically signed release attestations",
        ),
    },
    "de": {
        "plural_core": (
            "Diese Repositories werden mit dem hauseigenen agentischen System von ANULUM, "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, unter der Verantwortung "
            "des Rechteinhabers Miroslav Šotek (ANULUM) entwickelt."
        ),
        "singular_core": (
            "Dieses Repository wird mit dem hauseigenen agentischen System von ANULUM, "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, unter der Verantwortung "
            "des Rechteinhabers Miroslav Šotek (ANULUM) entwickelt."
        ),
        "sentence_join": " ",
        "controls_wrapper": "Zu den geprüften technischen Kontrollen gehören {joined}.",
        "sep": ", ",
        "last_sep": " und ",
        "controls": (
            "deterministische statische Analyse- und Verifikationsschranken",
            "REUSE-3.3-Herkunftsangaben",
            "kryptografisch signierte Release-Attestierungen",
        ),
    },
    "sk": {
        "plural_core": (
            "Tieto repozitáre sú vyvíjané pomocou interného agentického systému spoločnosti "
            "ANULUM, AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, pod zodpovednosťou "
            "nositeľa práv, ktorým je Miroslav Šotek (ANULUM)."
        ),
        "singular_core": (
            "Tento repozitár je vyvíjaný pomocou interného agentického systému spoločnosti "
            "ANULUM, AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS, pod zodpovednosťou "
            "nositeľa práv, ktorým je Miroslav Šotek (ANULUM)."
        ),
        "sentence_join": " ",
        "controls_wrapper": "Medzi overené inžinierske kontroly patria {joined}.",
        "sep": ", ",
        "last_sep": " a ",
        "controls": (
            "deterministická statická analýza a verifikačné brány",
            "hlavičky pôvodu REUSE 3.3",
            "kryptograficky podpísané atestácie vydaní",
        ),
    },
    "zh": {
        "plural_core": (
            "这些仓库使用 ANULUM 自主研发的智能体工程系统 "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS 开发，"
            "由权利持有人 Miroslav Šotek (ANULUM) 承担全部责任。"
        ),
        "singular_core": (
            "本仓库使用 ANULUM 自主研发的智能体工程系统 "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS 开发，"
            "由权利持有人 Miroslav Šotek (ANULUM) 承担全部责任。"
        ),
        "sentence_join": "",
        "controls_wrapper": "经核验的工程控制措施包括{joined}。",
        "sep": "、",
        "last_sep": "以及",
        "controls": (
            "确定性静态分析与验证门禁",
            "REUSE 3.3 溯源声明头",
            "经密码学签名的发行证明",
        ),
    },
    "ja": {
        "plural_core": (
            "これらのリポジトリは、権利保有者 Miroslav Šotek (ANULUM) の責任のもと、"
            "ANULUM の自社開発エージェンティックシステム "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS を用いて開発されています。"
        ),
        "singular_core": (
            "本リポジトリは、権利保有者 Miroslav Šotek (ANULUM) の責任のもと、"
            "ANULUM の自社開発エージェンティックシステム "
            "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS を用いて開発されています。"
        ),
        "sentence_join": "",
        "controls_wrapper": "検証済みのエンジニアリング管理には、{joined}が含まれます。",
        "sep": "、",
        "last_sep": "および",
        "controls": (
            "決定論的な静的解析および検証ゲート",
            "REUSE 3.3 出所ヘッダ",
            "暗号署名済みのリリースアテステーション",
        ),
    },
}
_P12_EN_R36_BOILERPLATE: Final[tuple[str, ...]] = (
    "These repositories are developed",
    "This repository is developed",
    "Verified engineering controls include",
)


def _slovak_z_preposition(n: int) -> str:
    """Return vocalised Slovak preposition ``zo`` before sibilant-initial numerals, else ``z``."""
    m = abs(n)
    for tier in (1_000_000_000, 1_000_000, 1_000):
        if m >= tier:
            lead = m // tier
            if lead == 1:
                return "z"
            m = lead
            break
    if 100 <= m <= 199 or 400 <= m <= 499 or 600 <= m <= 799:
        return "zo"
    if m < 100 and (m in {4, 6, 7, 14, 16, 17} or 40 <= m <= 49 or 60 <= m <= 79):
        return "zo"
    return "z"


def build_inhouse_ai_statement(
    standards: Sequence[dict[str, object]],
    *,
    plural: bool = False,
    production_k2_release_attested: bool = False,
    locale: str = "en",
) -> str:
    """Build the R36 strict in-house development statement localised across supported locales."""
    if locale not in SUPPORTED_P12_LOCALES:
        raise ValueError(
            f"unsupported statement locale {locale!r}; expected one of {SUPPORTED_P12_LOCALES}"
        )
    spec = _R36_LOCALE_TEXT[locale]
    core = str(spec["plural_core"] if plural else spec["singular_core"])
    clause_texts = cast(tuple[str, str, str], spec["controls"])
    verified_ids = {
        str(row["standard_id"])
        for row in standards
        if str(row.get("status", "")) in _PROMOTED_STATUSES
        and bool(row.get("evidence_sha256") or row.get("public_ci_run_url"))
    }
    controls: list[str] = []
    if verified_ids & _GATE_IDS:
        controls.append(clause_texts[0])
    if verified_ids & _REUSE_IDS:
        controls.append(clause_texts[1])
    if production_k2_release_attested and (verified_ids & _ATTESTATION_IDS):
        controls.append(clause_texts[2])
    if not controls:
        return core
    sep = str(spec["sep"])
    last_sep = str(spec["last_sep"])
    joined = sep.join(controls[:-1]) + last_sep + controls[-1] if len(controls) > 1 else controls[0]
    wrapper = str(spec["controls_wrapper"]).format(joined=joined)
    return f"{core}{spec['sentence_join']}{wrapper}"


def _resolve_decision_date(
    digest: str,
    *,
    coord_root: Path | None,
    sealed_decision_dates: Mapping[str, str] | None,
) -> str:
    """Resolve the sealed ``YYYY-MM-DD`` decision date for ``digest`` (never hand-typed)."""
    dates = (
        dict(sealed_decision_dates)
        if sealed_decision_dates is not None
        else (sealed_owner_decision_dates(coord_root) if coord_root is not None else {})
    )
    date_str = dates.get(digest)
    if not date_str:
        raise ValueError(f"R2: sealed decision date missing for Decision record: sha256:{digest}")
    return date_str


def _format_licensing_lines(
    profile: dict[str, object],
    *,
    coord_root: Path | None,
    sealed_decision_digests: AbstractSet[str] | None,
    sealed_decision_dates: Mapping[str, str] | None,
) -> tuple[str, list[str]]:
    """Return ``(summary_licence, licensing_section_lines)`` obeying RIGOR R2 public citation."""
    licence = str(profile.get("licence", BASELINE_LICENCE))
    decision_ref = cast(str | None, profile.get("hybrid_owner_decision_ref"))
    effective_digests: AbstractSet[str] | None = sealed_decision_digests
    if effective_digests is None and sealed_decision_dates is not None:
        effective_digests = frozenset(sealed_decision_dates.keys())
    validate_pack_licence(
        licence,
        hybrid_owner_decision_ref=decision_ref,
        coord_root=coord_root,
        sealed_decision_digests=effective_digests,
    )
    if licence == BASELINE_LICENCE and decision_ref is None:
        return BASELINE_LICENCE, [BASELINE_LICENCE_STATEMENT]
    match = DECISION_RECORD_RE.fullmatch(str(decision_ref).strip())
    digest = match.group(1) if match is not None else ""
    decision_date = _resolve_decision_date(
        digest,
        coord_root=coord_root,
        sealed_decision_dates=sealed_decision_dates,
    )
    citation_line = (
        f"{licence}, by decision of the rights holder ({decision_date}). "
        f"Decision record: sha256:{digest}"
    )
    return citation_line, [citation_line, HYBRID_RESERVATION_SENTENCE]


def generate_compliance_md(
    profile: dict[str, object],
    *,
    coord_root: Path | None = None,
    sealed_decision_digests: AbstractSet[str] | None = None,
    sealed_decision_dates: Mapping[str, str] | None = None,
    reuse_toml_text: str | None = None,
    existing_text: str | None = None,
    internal_preview: bool = False,
) -> str:
    """Generate deterministic ``COMPLIANCE.md`` bound to ``EffectiveProfileLock``."""
    repo_name = str(profile["repository"])
    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    if not internal_preview:
        enforce_publication_gate(profile)

    _summary_lic, lic_lines = _format_licensing_lines(
        profile,
        coord_root=coord_root,
        sealed_decision_digests=sealed_decision_digests,
        sealed_decision_dates=sealed_decision_dates,
    )

    deployable = bool(profile.get("deployable_and_sellable", False))
    r21_determination = cast(str | None, profile.get("regulatory_determination_text"))
    r21_digest = cast(str | None, profile.get("regulatory_determination_sha256"))
    if not deployable:
        reg_status = "not yet applicable"
    elif r21_determination and r21_digest and len(r21_digest) == 64:
        r21_date = _resolve_decision_date(
            r21_digest,
            coord_root=coord_root,
            sealed_decision_dates=sealed_decision_dates,
        )
        reg_status = (
            f"{r21_determination}, by decision of the rights holder ({r21_date}). "
            f"Decision record: sha256:{r21_digest}"
        )
    else:
        reg_status = "pending determination"

    lock_sha = compute_effective_profile_lock(profile)
    replaced_marker = existing_text is not None and PENDING_REGENERATION_MARKER in existing_text

    lines = [
        _format_lock_comment(lock_sha),
    ]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    lines.extend(
        [
            f"# Compliance — {repo_name}",
            "",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
        ]
    )
    if replaced_marker:
        lines.append("- **Regeneration Note:** Replaced pending-regeneration hand-written marker.")
    lines.extend(
        [
            "",
            "## Applicable Standards",
            "",
            "| Standard | Edition / Version | Status | Evidence |",
            "|---|---|---|---|",
        ]
    )
    for row in sorted(standards, key=lambda r: str(r["standard_id"])):
        edition = str(row.get("edition_or_version", "current"))
        ev = _format_evidence_cell(row)
        lines.append(
            f"| `{row['standard_id']}` ({row['title']}) | `{edition}` | `{row['status']}` | {ev} |"
        )

    lines.extend(["", "## Licensing", "", *lic_lines])
    if reuse_toml_text:
        spdx_ids = _extract_reuse_spdx_summary(reuse_toml_text)
        if spdx_ids:
            lines.append(f"- **Per-Path REUSE SPDX Licences:** {', '.join(spdx_ids)}")

    ai_statement = build_inhouse_ai_statement(
        standards,
        plural=False,
        production_k2_release_attested=bool(profile.get("production_k2_release_attested", False)),
    )
    lines.extend(
        [
            "",
            "## Security, Data and Export Controls",
            "",
            f"- **Security Disclosure:** `{profile.get('security_contact', 'SECURITY.md')}`",
            f"- **Data Categories:** `{profile.get('data_classification', 'no personal data')}`",
            f"- **Export Control:** `{profile.get('export_control', 'not yet applicable')}`",
            "",
            "## Regulatory Applicability (EU CRA / EU PLD 2024/2853)",
            "",
            f"- **Product-Law Status (`deployable_and_sellable={str(deployable).lower()}`):** "
            f"{reg_status}",
            "",
            "## Artificial Intelligence Development Statement",
            "",
            ai_statement,
            "",
        ]
    )
    return "\n".join(lines)


def generate_practices_md(
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> str:
    """Generate deterministic ``PRACTICES.md`` mapped to OpenSSF Best Practices and NIST SSDF."""
    if not internal_preview:
        enforce_publication_gate(profile)
    repo_name = str(profile["repository"])
    lock_sha = compute_effective_profile_lock(profile)
    lines = [_format_lock_comment(lock_sha)]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    lines.extend(
        [
            f"# Engineering Practices — {repo_name}",
            "",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
            "",
            "## OpenSSF Best Practices and NIST SP 800-218 (SSDF v1.1) Mapping",
            "",
            "| Practice | OpenSSF Best Practices | NIST SSDF v1.1 |",
            "|---|---|---|",
            "| Deterministic static analysis and strict typing "
            "| `static_analysis` | `PW.7`, `PW.8` |",
            "| Unit and branch coverage gates | `test`, `test_continuous_integration` | `PW.8` |",
            "| Pinned read-only CI workflows | `build_repeatable` | `PO.3`, `PS.1` |",
            "| REUSE 3.3 per-file licensing and SBOM export "
            "| `license_location` | `PS.3`, `RV.1` |",
            "| Independent cross-seat review and signed receipts "
            "| `change_control` | `PW.7`, `PS.2` |",
            "",
        ]
    )
    return "\n".join(lines)


def _find_comment_markers(text: str, key: str) -> list[re.Match[str]]:
    return list(re.finditer(rf"<!--\s*{re.escape(key)}\s*-->", text))


def _extract_badge_lines(block_text: str) -> list[str]:
    """Extract existing badge lines in order so rendering never deletes any badge."""
    preserved: list[str] = []
    for line in block_text.splitlines():
        stripped = line.strip()
        if stripped and _BADGE_LINE_RE.search(stripped) and stripped not in preserved:
            preserved.append(stripped)
    return preserved


def render_readme_standards_section(
    readme_text: str,
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> str:
    """Render ``<!-- standards:start -->...<!-- standards:end -->`` obeying Checker r8 P10."""
    if not internal_preview:
        enforce_publication_gate(profile)
    l0_hits = _find_comment_markers(readme_text, "logo-block:start")
    l1_hits = _find_comment_markers(readme_text, "logo-block:end")
    if len(l0_hits) != 1 or len(l1_hits) != 1 or l0_hits[0].end() > l1_hits[0].start():
        raise ValueError(
            "OD-1/R35/P10: README.md must contain one "
            "<!-- logo-block:start -->...<!-- logo-block:end --> pair"
        )
    l0, l1 = l0_hits[0], l1_hits[0]
    tail = readme_text[l1.end() :].lstrip("\n\r\t ")
    first_tdm = _TDM_HEADING_RE.match(tail)
    if first_tdm is None:
        raise ValueError(
            "OD-1/R35/P10: TDM and scraping reservation heading must follow <!-- logo-block:end -->"
        )
    level = len(first_tdm.group(1))
    if re.search(rf"^#{{1,{level}}}\s", tail[first_tdm.end() :], re.MULTILINE):
        raise ValueError(
            "OD-1/R35/P10: TDM and scraping reservation must be the last README section"
        )

    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    lock_sha = compute_effective_profile_lock(profile)

    s0_hits = _find_comment_markers(readme_text, "standards:start")
    s1_hits = _find_comment_markers(readme_text, "standards:end")
    preserved_badges: list[str] = []

    if s0_hits or s1_hits:
        if (
            len(s0_hits) != 1
            or len(s1_hits) != 1
            or not (s0_hits[0].end() <= s1_hits[0].start() < s1_hits[0].end() <= l0.start())
            or readme_text[s1_hits[0].end() : l0.start()].strip()
        ):
            raise ValueError(
                "OD-1/R35/P10: malformed <!-- standards:start -->...<!-- standards:end --> pair"
            )
        s0, s1 = s0_hits[0], s1_hits[0]
        preserved_badges = _extract_badge_lines(readme_text[s0.end() : s1.start()])
        prefix = readme_text[: s0.start()]
        suffix = readme_text[s1.end() :]
    else:
        if re.search(r"^## Standards\b", readme_text[: l0.start()], re.MULTILINE):
            raise ValueError(
                "OD-1/R35/P10: existing ## Standards lacks "
                "<!-- standards:start -->...<!-- standards:end --> markers"
            )
        prefix = readme_text[: l0.start()].rstrip() + "\n\n"
        suffix = "\n\n" + readme_text[l0.start() :]

    block_lines = [
        STANDARDS_START_MARKER,
        "## Standards",
        "",
        _format_lock_comment(lock_sha),
    ]
    if internal_preview:
        block_lines.append(INTERNAL_PREVIEW_MARKER)
    block_lines.append("")
    if preserved_badges:
        block_lines.extend(preserved_badges)
        block_lines.append("")
    block_lines.extend(
        [
            "Conformance and engineering practices are tracked in [COMPLIANCE.md](COMPLIANCE.md) "
            "and [PRACTICES.md](PRACTICES.md).",
            "",
        ]
    )
    for row in sorted(standards, key=lambda r: str(r["standard_id"])):
        edition = str(row.get("edition_or_version", "current"))
        block_lines.append(f"- `{row['standard_id']}` (`{edition}`) — `{row['status']}`")
    block_lines.append(STANDARDS_END_MARKER)
    return prefix + "\n".join(block_lines) + suffix


def generate_public_agents_md(
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> str:
    """Generate clean public ``AGENTS.md`` (R31) with zero internal paths or vendor names."""
    repo_name = str(profile["repository"])
    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    if not internal_preview:
        enforce_publication_gate(profile)
    lock_sha = compute_effective_profile_lock(profile)
    ai_statement = build_inhouse_ai_statement(
        standards,
        plural=False,
        production_k2_release_attested=bool(profile.get("production_k2_release_attested", False)),
    )
    lines = [_format_lock_comment(lock_sha)]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    lines.extend(
        [
            f"# Public Agent Engineering Guide — {repo_name}",
            "",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
            "",
            "## Verification Gates",
            "",
            "1. Run static linting, strict typing and unit tests with 100% branch coverage.",
            "2. Run REUSE 3.3 licensing checks and repository preflight checks before landing.",
            "3. Never edit generated compliance files by hand; regenerate from the profile lock.",
            "",
            "## Development Accountability",
            "",
            ai_statement,
            "",
        ]
    )
    return "\n".join(lines)


def generate_conformance_attestation(
    profile: dict[str, object],
    *,
    signer: PackSigner,
    generated_at_utc: str,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Generate a schema-valid in-toto Statement v1 + DSSE conformance attestation."""
    standards = cast(list[dict[str, object]], profile["standards"])
    _validate_standards_rows(standards)
    if not internal_preview:
        enforce_publication_gate(profile)
    lock_sha = compute_effective_profile_lock(profile)
    predicate: dict[str, object] = {
        "schema_version": "conformance_predicate.v1",
        "repository": str(profile["repository"]).lower(),
        "release_version": str(profile.get("release_version", "0.1.0")),
        "effective_profile_lock_sha256": lock_sha,
        "generated_at_utc": generated_at_utc,
        "standards": [
            {
                "standard_id": str(r["standard_id"]),
                "title": str(r["title"]),
                "status": str(r["status"]),
                "evidence_sha256": r.get("evidence_sha256"),
                "public_ci_run_url": r.get("public_ci_run_url"),
                "target_stage": r.get("target_stage"),
            }
            for r in sorted(standards, key=lambda item: str(item["standard_id"]))
        ],
    }
    errors = validate_instance("conformance_predicate.v1", predicate)
    if errors:
        raise ValueError("; ".join(errors))

    statement: dict[str, object] = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": str(profile["repository"]),
                "digest": {"sha256": lock_sha},
            }
        ],
        "predicateType": "https://anulum.li/attestations/uwg.conformance.v1",
        "predicate": predicate,
    }
    payload_bytes = canonicalise_jcs(statement).encode("utf-8")
    payload_digest = hashlib.sha256(payload_bytes).hexdigest()
    sig_hex = signer.sign_pack_payload_digest(payload_digest)
    envelope: dict[str, object] = {
        "payloadType": DSSE_PAYLOAD_TYPE_IN_TOTO,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": signer.key_id,
                "algorithm": ED25519_ALGORITHM,
                "sig": base64.b64encode(bytes.fromhex(sig_hex)).decode("ascii"),
                "payload_sha256": payload_digest,
            }
        ],
    }
    if internal_preview:
        envelope["internal_preview"] = True
    return envelope


def generate_discoverability_metadata(
    profile: dict[str, object],
    *,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Generate deterministic repository topics, keywords and schema.org JSON-LD (R37)."""
    if not internal_preview:
        enforce_publication_gate(profile)
    repo_name = str(profile["repository"])
    raw_topics = cast(list[str], profile.get("topics", []))
    topics = sorted({t.strip().lower() for t in raw_topics if t.strip()})
    licence = str(profile.get("licence", BASELINE_LICENCE))
    return {
        "repository": repo_name,
        "internal_preview": internal_preview,
        "publishable": not internal_preview,
        "topics": topics,
        "json_ld": {
            "@context": "https://schema.org",
            "@type": "SoftwareSourceCode",
            "name": repo_name,
            "license": licence,
            "keywords": topics,
            "codeRepository": str(profile.get("repository_url", "")),
        },
    }


def generate_ecosystem_profile_aggregate(
    profiles: Sequence[dict[str, object]],
    *,
    coord_root: Path | None = None,
    sealed_decision_dates: Mapping[str, str] | None = None,
    provenance_root_label: str | None = None,
    provenance_root_sha256: str | None = None,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Build the ecosystem followed-practices aggregate obeying E1–E3 and D09 r4 (R45)."""
    if not internal_preview and not profiles:
        raise PublicationGateError(("profiles list must not be empty for public aggregate",))
    status_counts: dict[str, int] = {s: 0 for s in sorted(_VALID_STATUSES)}
    rows: list[dict[str, object]] = []
    all_standards: list[dict[str, object]] = []
    all_attested = bool(profiles)
    per_repo_sections: list[str] = []
    distinct_evidence_digests: set[str] = set()

    for prof in sorted(profiles, key=lambda p: str(p["repository"])):
        standards = cast(list[dict[str, object]], prof["standards"])
        _validate_standards_rows(standards)
        if not internal_preview:
            enforce_publication_gate(prof)
        all_standards.extend(standards)
        all_attested = all_attested and bool(prof.get("production_k2_release_attested", False))
        summary_lic, _lic_lines = _format_licensing_lines(
            prof,
            coord_root=coord_root,
            sealed_decision_digests=None,
            sealed_decision_dates=sealed_decision_dates,
        )
        lock_sha = compute_effective_profile_lock(prof)
        repo_counts: dict[str, int] = {s: 0 for s in sorted(_VALID_STATUSES)}
        for st in standards:
            s_val = str(st["status"])
            status_counts[s_val] += 1
            repo_counts[s_val] += 1
            ev_sha = cast(str | None, st.get("evidence_sha256"))
            if ev_sha:
                distinct_evidence_digests.add(ev_sha)
        pending_count = int(cast(int, prof.get("pending_signoff_count", 0)))
        rows.append(
            {
                "repository": str(prof["repository"]),
                "licence": summary_lic,
                "scope_domains": list(cast(list[str], prof.get("scope_domains", ["general"]))),
                "effective_profile_lock_sha256": lock_sha,
                "standard_count": len(standards),
                "conformance_tested_count": repo_counts["conformance-tested"],
                "implements_count": repo_counts["implements"],
                "aligned_count": repo_counts["aligned"],
                "planned_count": repo_counts["planned"],
                "pending_signoff_count": pending_count,
                "verified_count": sum(
                    1 for st in standards if str(st["status"]) in _PROMOTED_STATUSES
                ),
            }
        )
        domains_csv = ", ".join(cast(list[str], prof.get("scope_domains", ["general"])))
        sec_lines = [
            f"### `{prof['repository']}`",
            "",
            f"- **Licence:** {summary_lic}",
            f"- **Scope Domains:** `{domains_csv}`",
            f"- **EffectiveProfileLock:** `sha256:{lock_sha}`",
            f"- **Default-Catalogue Rows Pending Group Sign-Off (Omitted):** `{pending_count}`",
            "",
            "| Standard | Title | Edition / Version | Status | Evidence |",
            "|---|---|---|---|---|",
        ]
        for st in sorted(standards, key=lambda item: str(item["standard_id"])):
            edition = str(st.get("edition_or_version", "current"))
            ev = _format_evidence_cell(st)
            sec_lines.append(
                f"| `{st['standard_id']}` | {st['title']} | `{edition}` | `{st['status']}` | {ev} |"
            )
        sec_lines.append("")
        per_repo_sections.append("\n".join(sec_lines))

    md_lines: list[str] = []
    if internal_preview:
        md_lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE, ""])
    md_lines.extend(
        [
            "# Ecosystem Standards & Practices Aggregate",
            "",
            f"- **Repositories Covered:** `{len(rows)}`",
            f"- **Status Distribution:** `{json.dumps(status_counts, sort_keys=True)}`",
            f"- **Distinct Per-Standard Evidence Digests:** `{len(distinct_evidence_digests)}`",
        ]
    )
    if provenance_root_sha256:
        root_lbl = provenance_root_label or "Checker r8b TSV"
        md_lines.append(f"- **Provenance Root ({root_lbl}):** `sha256:{provenance_root_sha256}`")
    md_lines.extend(
        [
            "",
            "## Applicability and EffectiveProfileLock Methodology",
            "",
            "1. **Per-Standard Evidence (E1):** Every `conformance-tested` or `implements` claim "
            "cites the exact Checker r8 row identifier(s) that passed (`y`) together with the "
            "SHA-256 digest of the specific committed artefact, CI workflow, or conformance tool "
            "report. Any sealed Checker TSV digest is recorded solely as the provenance root "
            "above, never substituted as per-standard evidence.",
            "2. **Practice Frameworks & Badge Programmes (E2):** Multi-practice frameworks "
            "(`nist-ssdf-sp-800-218`, `openssf-best-practices`, `owasp-asvs-masvs-agentic`, "
            "`iso-29110-9001-33001`) report `aligned` unless backed by a sealed "
            "practice-by-practice mapping record and (for OpenSSF Best Practices) an achieved "
            "badge level (`passing`, `silver`, or `gold`).",
            "3. **Group-Signed-Off Applicability Only (E3):** Public profiles show `planned` "
            "standards strictly where the owning group has signed off applicability in the "
            "repository registry. Default-catalogue standards whose group applicability sign-off "
            "is still pending are omitted from public claims and counted separately as pending "
            "group sign-off.",
            "4. **Binding:** Each repository's active standards set and per-standard evidence "
            "digests are bound deterministically to an RFC 8785 JCS SHA-256 "
            "`EffectiveProfileLock`.",
            "",
            "## Repository Summary",
            "",
            "| Repository | Licence | Active | `conformance-tested` | `implements` | `aligned` "
            "| Pending Sign-Off (Omitted) | `EffectiveProfileLock` |",
            "|---|---|---:|---:|---:|---:|---:|---|",
        ]
    )
    for r in rows:
        md_lines.append(
            f"| `{r['repository']}` | {r['licence']} | {r['standard_count']} | "
            f"{r['conformance_tested_count']} | {r['implements_count']} | "
            f"{r['aligned_count']} | {r['pending_signoff_count']} | "
            f"`sha256:{str(r['effective_profile_lock_sha256'])[:16]}...` |"
        )
    md_lines.extend(["", "## Per-Repository Active Standards", ""])
    md_lines.extend(per_repo_sections)
    md_lines.extend(
        [
            "## Development Statement",
            "",
            build_inhouse_ai_statement(
                all_standards,
                plural=True,
                production_k2_release_attested=all_attested,
            ),
            "",
        ]
    )
    return {
        "internal_preview": internal_preview,
        "publishable": not internal_preview,
        "repositories": rows,
        "status_counts": status_counts,
        "distinct_evidence_digest_count": len(distinct_evidence_digests),
        "provenance_root_sha256": provenance_root_sha256,
        "markdown": "\n".join(md_lines),
    }


def compute_ecosystem_aggregate_digest(aggregate_core: dict[str, object]) -> str:
    """Compute the deterministic RFC 8785 JCS SHA-256 ecosystem aggregate digest."""
    return jcs_sha256(aggregate_core)


def _format_aggregate_comment(aggregate_sha256: str) -> str:
    return f"<!-- uwg-generated: ecosystem_aggregate=sha256:{aggregate_sha256} -->"


def _has_forbidden_public_token(text: str) -> bool:
    return (
        any(m.group(1) not in _NON_ITEM_PREFIXES for m in _INTERNAL_ID_RE.finditer(text))
        or _VENDOR_LEAK_RE.search(text) is not None
    )


def _validate_https_url(raw_url: object, *, field_name: str) -> str:
    url = str(raw_url or "").strip()
    if _HTTPS_URL_RE.fullmatch(url) is None or _has_forbidden_public_token(url):
        raise ValueError(f"VAL-30/P12: {field_name} must be a clean https URL: {url!r}")
    return url


def _standards_domain_index() -> dict[str, str]:
    registry = load_standards_registry()
    entries = cast(list[dict[str, object]], registry["standards"])
    return {
        str(entry["standard_id"]): str(entry.get("scope_domain", "general")) for entry in entries
    }


def _resolve_repo_doc_urls(profile: Mapping[str, object]) -> tuple[str, str]:
    repo_url = _validate_https_url(profile.get("repository_url"), field_name="repository_url")
    branch = str(profile.get("default_branch", "main")).strip() or "main"
    base = repo_url.rstrip("/")
    comp = _validate_https_url(
        profile.get("compliance_url") or f"{base}/blob/{branch}/COMPLIANCE.md",
        field_name="compliance_url",
    )
    prac = _validate_https_url(
        profile.get("practices_url") or f"{base}/blob/{branch}/PRACTICES.md",
        field_name="practices_url",
    )
    return comp, prac


def _validate_conforms_bucket_entries(entries: Sequence[Mapping[str, object]]) -> None:
    for entry in entries:
        statuses = {str(s) for s in cast(list[object], entry.get("statuses", []))}
        if not statuses or not (statuses <= _P12_CONFORMS_STATUSES):
            raise ValueError(
                "VAL-30/P12: 'Conforms' bucket may contain only 'certified' or "
                f"'conformance-tested' statuses (got {sorted(statuses)!r})"
            )


def validate_p12_public_output(
    markdown: str,
    aggregate_core: Mapping[str, object],
    *,
    expected_aggregate_sha256: str,
    internal_preview: bool = False,
    locale: str | None = None,
) -> None:
    """Enforce VAL-30 overclaim, digest binding, em-dash, locale and slug guards on P12 output."""
    match = AGGREGATE_HEADER_RE.search(markdown)
    if match is None or match.group(1) != expected_aggregate_sha256:
        raise ValueError("VAL-30/P12: missing or mismatched ecosystem_aggregate digest header")
    if not internal_preview and INTERNAL_PREVIEW_MARKER in markdown:
        raise ValueError("VAL-30/P12: internal preview marker forbidden in public P12 output")
    if "\u2014" in markdown:
        raise ValueError("VAL-30/P12: forbidden U+2014 em dash in P12 public output")
    if _has_forbidden_public_token(markdown):
        raise ValueError("VAL-30/P12: forbidden internal ID or vendor token in P12 output")
    if _P12_PLANNED_TOKEN_RE.search(markdown):
        raise ValueError("VAL-30/P12: 'planned' status must never appear in P12 public output")
    if (
        locale is not None
        and locale != "en"
        and any(phrase in markdown for phrase in _P12_EN_R36_BOILERPLATE)
    ):
        raise ValueError(
            "VAL-30/P12: non-English P12 output contains untranslated English R36 boilerplate"
        )
    eco = cast(Mapping[str, object], aggregate_core["ecosystem_standards"])
    _validate_conforms_bucket_entries(cast(list[Mapping[str, object]], eco["conforms"]))
    domains = cast(Mapping[str, Mapping[str, object]], aggregate_core["domain_highlights"])
    for dom_buckets in domains.values():
        _validate_conforms_bucket_entries(cast(list[Mapping[str, object]], dom_buckets["conforms"]))
    for entry in (
        *cast(list[Mapping[str, object]], eco["conforms"]),
        *cast(list[Mapping[str, object]], eco["implements"]),
        *(
            item
            for dom_buckets in domains.values()
            for bucket_key in ("conforms", "implements")
            for item in cast(list[Mapping[str, object]], dom_buckets[bucket_key])
        ),
    ):
        slug = f"`{entry['standard_id']}`"
        if slug in markdown:
            raise ValueError(
                f"VAL-30/P12: raw registry standard_id slug {slug} forbidden in public P12 Markdown"
            )


def _aggregate_p12_standards(
    adopted_profiles: Sequence[Mapping[str, object]],
    domain_index: Mapping[str, str],
) -> tuple[dict[str, list[dict[str, object]]], dict[str, dict[str, list[dict[str, object]]]]]:
    eco_acc: dict[str, dict[str, tuple[str, set[str], set[str]]]] = {
        "conforms": {},
        "implements": {},
    }
    dom_acc: dict[str, dict[str, dict[str, tuple[str, set[str], set[str]]]]] = {}

    for prof in adopted_profiles:
        repo = str(prof["repository"])
        standards = cast(list[dict[str, object]], prof["standards"])
        for row in standards:
            std_id = str(row["standard_id"])
            title = str(row["title"])
            status = str(row["status"])
            bucket = "conforms" if status in _P12_CONFORMS_STATUSES else "implements"
            domain = str(row.get("scope_domain") or domain_index.get(std_id, "general"))
            if domain == "general":
                target = eco_acc[bucket]
            else:
                dom_buckets = dom_acc.setdefault(domain, {"conforms": {}, "implements": {}})
                target = dom_buckets[bucket]
            if std_id not in target:
                target[std_id] = (title, {status}, {repo})
            else:
                target[std_id][1].add(status)
                target[std_id][2].add(repo)

    def _serialise(
        acc: Mapping[str, tuple[str, set[str], set[str]]],
    ) -> list[dict[str, object]]:
        return [
            {
                "standard_id": sid,
                "title": title,
                "statuses": sorted(statuses),
                "repository_count": len(repos),
                "repositories": sorted(repos),
            }
            for sid, (title, statuses, repos) in sorted(acc.items())
        ]

    eco_out = {bucket: _serialise(acc) for bucket, acc in eco_acc.items()}
    dom_out = {
        domain: {bucket: _serialise(acc) for bucket, acc in buckets.items()}
        for domain, buckets in sorted(dom_acc.items())
    }
    return eco_out, dom_out


def _format_standard_items(
    items: Sequence[Mapping[str, object]],
    *,
    total_public: int,
    count_tpl: str,
    sk_prep: str = "z",
) -> str:
    parts: list[str] = []
    for item in items:
        count = int(cast(int, item["repository_count"]))
        suffix = count_tpl.format(count=count, total=total_public, prep=sk_prep)
        parts.append(f"{item['title']} {suffix}")
    return " · ".join(parts)


def _render_p12_markdown_for_locale(
    aggregate_core: Mapping[str, object],
    aggregate_sha256: str,
    locale: str,
    *,
    preserved_badges: Sequence[str] = (),
) -> str:
    tr = _P12_LOCALE_TEXT[locale]
    adopted_count = int(cast(int, aggregate_core["adopted_public_repositories"]))
    total_public = int(cast(int, aggregate_core["total_public_repositories"]))
    sk_prep = _slovak_z_preposition(total_public)
    internal_preview = bool(aggregate_core["internal_preview"])
    eco_url = str(aggregate_core["ecosystem_standards_url"])
    practice_counts = cast(list[dict[str, object]], aggregate_core["practice_counts"])
    eco_stds = cast(dict[str, list[dict[str, object]]], aggregate_core["ecosystem_standards"])
    dom_stds = cast(
        dict[str, dict[str, list[dict[str, object]]]], aggregate_core["domain_highlights"]
    )
    repos = cast(list[dict[str, object]], aggregate_core["repositories"])
    dev_statements = cast(Mapping[str, str], aggregate_core["development_statements"])
    dev_statement = dev_statements[locale]

    lines: list[str] = [
        STANDARDS_START_MARKER,
        f"## {tr['heading']}",
        "",
        _format_aggregate_comment(aggregate_sha256),
    ]
    if internal_preview:
        lines.extend([INTERNAL_PREVIEW_MARKER, "", INTERNAL_PREVIEW_NOTICE])
    lines.append("")
    if preserved_badges:
        lines.extend(preserved_badges)
        lines.append("")

    scope_key = (
        "scope_line_one"
        if adopted_count == 1
        else ("scope_line_few" if adopted_count in {2, 3, 4} else "scope_line_other")
    )
    lines.append(tr[scope_key].format(adopted=adopted_count, total=total_public, prep=sk_prep))

    if practice_counts:
        clause_map = {pid: clauses[locale] for pid, _rows, _k2, clauses in _P12_PRACTICE_SPECS}
        lines.extend(["", f"**{tr['practices_label']}:**", ""])
        for p_row in practice_counts:
            pid = str(p_row["practice_id"])
            count = int(cast(int, p_row["repository_count"]))
            use_singular = (count not in {2, 3, 4}) if locale == "sk" else (count == 1)
            clause = clause_map[pid][0 if use_singular else 1]
            lines.append(
                "- "
                + tr["practice_line"].format(
                    count=count, total=total_public, prep=sk_prep, clause=clause
                )
            )

    if eco_stds["conforms"] or eco_stds["implements"]:
        lines.extend(["", f"**{tr['ecosystem_label']}:**", ""])
        if eco_stds["conforms"]:
            joined = _format_standard_items(
                eco_stds["conforms"],
                total_public=total_public,
                count_tpl=tr["count_suffix"],
                sk_prep=sk_prep,
            )
            lines.append(f"- **{tr['conforms_label']}:** {joined}")
        if eco_stds["implements"]:
            joined = _format_standard_items(
                eco_stds["implements"],
                total_public=total_public,
                count_tpl=tr["count_suffix"],
                sk_prep=sk_prep,
            )
            lines.append(f"- **{tr['implements_label']}:** {joined}")

    if dom_stds:
        lines.extend(["", f"**{tr['domains_label']}:**", ""])
        for domain, buckets in dom_stds.items():
            dom_label = _P12_DOMAIN_LABELS.get(domain, {}).get(locale, domain)
            segments: list[str] = []
            if buckets["conforms"]:
                segments.append(
                    f"{tr['conforms_label']}: "
                    + _format_standard_items(
                        buckets["conforms"],
                        total_public=total_public,
                        count_tpl=tr["count_suffix"],
                        sk_prep=sk_prep,
                    )
                )
            if buckets["implements"]:
                segments.append(
                    f"{tr['implements_label']}: "
                    + _format_standard_items(
                        buckets["implements"],
                        total_public=total_public,
                        count_tpl=tr["count_suffix"],
                        sk_prep=sk_prep,
                    )
                )
            lines.append(f"- **{dom_label}:** " + "; ".join(segments))

    lines.extend(["", f"{tr['overview_prefix']} [{tr['overview_link']}]({eco_url})."])

    if repos:
        lines.extend(["", f"**{tr['adopted_repos_label']}:**", ""])
        for repo in repos:
            lines.append(
                f"- `{repo['repository']}`: [COMPLIANCE.md]({repo['compliance_url']}) · "
                f"[PRACTICES.md]({repo['practices_url']})"
            )

    lines.extend(["", f"**{tr['dev_statement_label']}:** {dev_statement}", STANDARDS_END_MARKER])
    return "\n".join(lines)


def generate_p12_profile_aggregate(
    profiles: Sequence[Mapping[str, object]],
    *,
    total_public_repositories: int | None = None,
    public_repositories: Sequence[str] | None = None,
    ecosystem_standards_url: str = DEFAULT_ECOSYSTEM_STANDARDS_URL,
    locale: str = "en",
    coord_root: Path | None = None,
    sealed_decision_dates: Mapping[str, str] | None = None,
    internal_preview: bool = False,
) -> dict[str, object]:
    """Generate the Tier 0 v2 row P12 GitHub profile aggregate (JSON + 5-locale Markdown)."""
    if locale not in SUPPORTED_P12_LOCALES:
        raise ValueError(
            f"unsupported P12 locale {locale!r}; expected one of {SUPPORTED_P12_LOCALES}"
        )
    clean_eco_url = _validate_https_url(
        ecosystem_standards_url, field_name="ecosystem_standards_url"
    )
    allowed_public: set[str] | None = None
    if public_repositories is not None:
        allowed_public = set()
        for raw_name in public_repositories:
            name = str(raw_name).strip()
            key = name.lower()
            if not name or _has_forbidden_public_token(name) or key in allowed_public:
                raise ValueError(
                    "VAL-30/P12: public_repositories must list unique valid repository names"
                )
            allowed_public.add(key)
        if not allowed_public:
            raise ValueError("VAL-30/P12: public_repositories must not be empty")
        if total_public_repositories is not None and (
            isinstance(total_public_repositories, bool)
            or not isinstance(total_public_repositories, int)
            or total_public_repositories != len(allowed_public)
        ):
            raise ValueError(
                "VAL-30/P12: total_public_repositories must equal len(public_repositories)"
            )
        total_public = len(allowed_public)
    else:
        if (
            total_public_repositories is None
            or isinstance(total_public_repositories, bool)
            or not isinstance(total_public_repositories, int)
            or total_public_repositories < len(profiles)
            or total_public_repositories < 1
        ):
            raise ValueError(
                "VAL-30/P12: explicit total_public_repositories (>= max(1, len(profiles))) "
                "or public_repositories manifest is required"
            )
        total_public = total_public_repositories

    seen_repos: set[str] = set()
    adopted_profiles: list[dict[str, object]] = []
    excluded_incomplete = 0
    repo_rows: list[dict[str, object]] = []
    adopted_standards: list[dict[str, object]] = []

    for raw_prof in sorted(profiles, key=lambda p: str(p.get("repository", "")).lower()):
        prof = dict(raw_prof)
        repo_name = str(prof.get("repository", "")).strip()
        if not repo_name or _has_forbidden_public_token(repo_name):
            raise ValueError(f"VAL-30/P12: invalid repository name {repo_name!r}")
        repo_key = repo_name.lower()
        if repo_key in seen_repos:
            raise ValueError(f"VAL-30/P12: duplicate repository profile {repo_name!r}")
        seen_repos.add(repo_key)
        if allowed_public is not None and repo_key not in allowed_public:
            raise ValueError(
                f"VAL-30/P12: repository {repo_name!r} is not listed in public_repositories"
            )

        access = str(prof.get("access", "public")).strip().lower()
        if access != "public" or prof.get("is_public", True) is False:
            raise ValueError(
                f"VAL-30/P12: non-public repository profile {repo_name!r} cannot enter "
                "public profile aggregate"
            )

        if check_publication_completeness(prof):
            excluded_incomplete += 1
            continue

        standards = cast(list[dict[str, object]], prof["standards"])
        _validate_standards_rows(standards)
        summary_lic, _lic_lines = _format_licensing_lines(
            prof,
            coord_root=coord_root,
            sealed_decision_digests=None,
            sealed_decision_dates=sealed_decision_dates,
        )
        # VAL-30 cross-surface check: COMPLIANCE.md & PRACTICES.md must generate cleanly.
        generate_compliance_md(
            prof,
            coord_root=coord_root,
            sealed_decision_dates=sealed_decision_dates,
            internal_preview=False,
        )
        generate_practices_md(prof, internal_preview=False)
        comp_url, prac_url = _resolve_repo_doc_urls(prof)
        lock_sha = compute_effective_profile_lock(prof)

        adopted_profiles.append(prof)
        adopted_standards.extend(standards)
        repo_rows.append(
            {
                "repository": repo_name,
                "licence": summary_lic,
                "effective_profile_lock_sha256": lock_sha,
                "compliance_url": comp_url,
                "practices_url": prac_url,
                "verified_standard_count": len(standards),
            }
        )

    if not internal_preview and not adopted_profiles:
        raise PublicationGateError(
            (
                f"0 of {total_public} public repositories have completed full practice adoption; "
                "public P12 emission blocked until at least one repository is complete",
            )
        )

    practice_counts: list[dict[str, object]] = []
    for practice_id, req_rows, requires_k2, _clauses in _P12_PRACTICE_SPECS:
        matched = [
            str(prof["repository"])
            for prof in adopted_profiles
            if all(
                str(cast(Mapping[str, object], prof["checker_row_statuses"]).get(r, ""))
                .strip()
                .lower()
                == "y"
                for r in req_rows
            )
            and (not requires_k2 or bool(prof.get("production_k2_release_attested", False)))
        ]
        if matched:
            practice_counts.append(
                {
                    "practice_id": practice_id,
                    "required_checker_rows": list(req_rows),
                    "repository_count": len(matched),
                    "total_public_repositories": total_public,
                    "repositories": sorted(matched),
                }
            )

    domain_index = _standards_domain_index()
    eco_stds, dom_stds = _aggregate_p12_standards(adopted_profiles, domain_index)
    all_attested = bool(adopted_profiles) and all(
        bool(p.get("production_k2_release_attested", False)) for p in adopted_profiles
    )
    dev_statements = {
        loc: build_inhouse_ai_statement(
            adopted_standards,
            plural=True,
            production_k2_release_attested=all_attested,
            locale=loc,
        )
        for loc in SUPPORTED_P12_LOCALES
    }
    dev_statement = dev_statements["en"]

    aggregate_core: dict[str, object] = {
        "schema_version": "p12_ecosystem_aggregate.v1",
        "internal_preview": internal_preview,
        "publishable": not internal_preview,
        "adopted_public_repositories": len(adopted_profiles),
        "total_public_repositories": total_public,
        "excluded_incomplete_public_repositories": excluded_incomplete,
        "ecosystem_standards_url": clean_eco_url,
        "practice_counts": practice_counts,
        "ecosystem_standards": eco_stds,
        "domain_highlights": dom_stds,
        "repositories": repo_rows,
        "development_statement": dev_statement,
        "development_statements": dev_statements,
    }
    aggregate_sha256 = compute_ecosystem_aggregate_digest(aggregate_core)
    markdown_by_locale: dict[str, str] = {}
    for loc in SUPPORTED_P12_LOCALES:
        md = _render_p12_markdown_for_locale(aggregate_core, aggregate_sha256, loc)
        validate_p12_public_output(
            md,
            aggregate_core,
            expected_aggregate_sha256=aggregate_sha256,
            internal_preview=internal_preview,
            locale=loc,
        )
        markdown_by_locale[loc] = md

    return {
        "schema_version": "p12_ecosystem_aggregate.v1",
        "internal_preview": internal_preview,
        "publishable": not internal_preview,
        "aggregate_sha256": aggregate_sha256,
        "generator_header": _format_aggregate_comment(aggregate_sha256),
        "locale": locale,
        "aggregate": aggregate_core,
        "markdown": markdown_by_locale[locale],
        "markdown_by_locale": markdown_by_locale,
    }


def render_p12_profile_readme_section(
    readme_text: str,
    profiles: Sequence[Mapping[str, object]],
    *,
    total_public_repositories: int | None = None,
    public_repositories: Sequence[str] | None = None,
    ecosystem_standards_url: str = DEFAULT_ECOSYSTEM_STANDARDS_URL,
    locale: str = "en",
    coord_root: Path | None = None,
    sealed_decision_dates: Mapping[str, str] | None = None,
    internal_preview: bool = False,
) -> str:
    """Splice the P12 section into a profile README obeying P10/P12 end order and P11 badges."""
    result = generate_p12_profile_aggregate(
        profiles,
        total_public_repositories=total_public_repositories,
        public_repositories=public_repositories,
        ecosystem_standards_url=ecosystem_standards_url,
        locale=locale,
        coord_root=coord_root,
        sealed_decision_dates=sealed_decision_dates,
        internal_preview=internal_preview,
    )
    l0_hits = _find_comment_markers(readme_text, "logo-block:start")
    l1_hits = _find_comment_markers(readme_text, "logo-block:end")
    if len(l0_hits) != 1 or len(l1_hits) != 1 or l0_hits[0].end() > l1_hits[0].start():
        raise ValueError(
            "OD-5/P12: profile README must contain one "
            "<!-- logo-block:start -->...<!-- logo-block:end --> pair"
        )
    l0, l1 = l0_hits[0], l1_hits[0]
    tail = readme_text[l1.end() :].lstrip("\n\r\t ")
    first_tdm = _P12_TDM_HEADING_RE.match(tail)
    if first_tdm is None:
        raise ValueError(
            "OD-5/P12: localised TDM and scraping reservation heading must follow "
            "<!-- logo-block:end -->"
        )
    level = len(first_tdm.group(1))
    if re.search(rf"^#{{1,{level}}}\s", tail[first_tdm.end() :], re.MULTILINE):
        raise ValueError("OD-5/P12: TDM and scraping reservation must be the last README section")

    s0_hits = _find_comment_markers(readme_text, "standards:start")
    s1_hits = _find_comment_markers(readme_text, "standards:end")
    preserved_badges: list[str] = []
    if s0_hits or s1_hits:
        if (
            len(s0_hits) != 1
            or len(s1_hits) != 1
            or not (s0_hits[0].end() <= s1_hits[0].start() < s1_hits[0].end() <= l0.start())
            or readme_text[s1_hits[0].end() : l0.start()].strip()
        ):
            raise ValueError(
                "OD-5/P12: malformed <!-- standards:start -->...<!-- standards:end --> pair"
            )
        s0, s1 = s0_hits[0], s1_hits[0]
        preserved_badges = _extract_badge_lines(readme_text[s0.end() : s1.start()])
        prefix = readme_text[: s0.start()]
        suffix = readme_text[s1.end() :]
    else:
        heading_pattern = "|".join(re.escape(v["heading"]) for v in _P12_LOCALE_TEXT.values())
        if re.search(rf"^##\s+(?:{heading_pattern})\b", readme_text[: l0.start()], re.MULTILINE):
            raise ValueError(
                "OD-5/P12: existing Followed practices heading lacks "
                "<!-- standards:start -->...<!-- standards:end --> markers"
            )
        prefix = readme_text[: l0.start()].rstrip() + "\n\n"
        suffix = "\n\n" + readme_text[l0.start() :]

    aggregate_core = cast(Mapping[str, object], result["aggregate"])
    aggregate_sha256 = str(result["aggregate_sha256"])
    block = _render_p12_markdown_for_locale(
        aggregate_core,
        aggregate_sha256,
        locale,
        preserved_badges=preserved_badges,
    )
    validate_p12_public_output(
        block,
        aggregate_core,
        expected_aggregate_sha256=aggregate_sha256,
        internal_preview=internal_preview,
        locale=locale,
    )
    return prefix + block + suffix

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — engineering practices of the registry and their public sentences
"""Tell which registered practices a repository's evidence meets, and name them in public.

The practices, their checker rows and their counterparts in the OpenSSF criteria and
NIST SP 800-218 come from ``standards.json`` alone. This module holds only the
sentences the public surfaces print, keyed by the practice identifier.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final, cast

from ordinantia.standard_packs import load_standards_registry

K2_PRACTICES: Final[frozenset[str]] = frozenset({"signed-releases"})
"""Practices that also need the release key of the K2 ceremony."""


def registry_practices() -> tuple[dict[str, object], ...]:
    """Return the practices of the registry in the order of their identifiers.

    Returns
    -------
    tuple[dict[str, object], ...]
        One entry per practice, as the registry holds it.
    """
    practices = cast(list[dict[str, object]], load_standards_registry()["practices"])
    return tuple(sorted(practices, key=lambda entry: str(entry["practice_id"])))


def practice_is_met(practice: Mapping[str, object], profile: Mapping[str, object]) -> bool:
    """Return whether the evidence of one repository meets a practice.

    A practice without a checker row is never met here, because the profile then
    holds nothing that proves it.

    Parameters
    ----------
    practice : Mapping[str, object]
        One practice of the registry.
    profile : Mapping[str, object]
        The repository profile with its ``checker_row_statuses``.

    Returns
    -------
    bool
        True when every row of the practice passed and its release key exists if it
        needs one.
    """
    rows = cast(list[str], practice["checker_rows"])
    statuses = profile.get("checker_row_statuses")
    if not rows or not isinstance(statuses, Mapping):
        return False
    if any(str(statuses.get(row, "")).strip().lower() != "y" for row in rows):
        return False
    return (
        practice["practice_id"] not in K2_PRACTICES
        or profile.get("production_k2_release_attested") is True
    )


def counterpart_cell(mapping: Mapping[str, object]) -> str:
    """Return the table cell for a practice's counterparts in one source.

    Parameters
    ----------
    mapping : Mapping[str, object]
        The ``openssf`` or ``ssdf`` mapping of a practice.

    Returns
    -------
    str
        The identifiers as code, or the statement that there is none and why.
    """
    ids = cast(list[str], mapping["ids"])
    if not ids:
        return f"no counterpart: {mapping['no_counterpart']}"
    return ", ".join(f"`{identifier}`" for identifier in ids)


PRACTICE_CLAUSES: Final[dict[str, dict[str, tuple[str, str]]]] = {
    "strict-static-typing": {
        "en": ("enforces strict static typing", "enforce strict static typing"),
        "de": ("erzwingt strenge statische Typprüfung", "erzwingen strenge statische Typprüfung"),
        "sk": (
            "vynucuje prísnu statickú typovú kontrolu",
            "vynucujú prísnu statickú typovú kontrolu",
        ),
        "zh": ("强制执行严格的静态类型检查", "强制执行严格的静态类型检查"),
        "ja": ("厳格な静的型検査を適用しています", "厳格な静的型検査を適用しています"),
    },
    "linting-and-formatting": {
        "en": ("enforces linting and formatting rules", "enforce linting and formatting rules"),
        "de": (
            "erzwingt Linting- und Formatierungsregeln",
            "erzwingen Linting- und Formatierungsregeln",
        ),
        "sk": (
            "vynucuje pravidlá lintovania a formátovania",
            "vynucujú pravidlá lintovania a formátovania",
        ),
        "zh": ("强制执行代码检查与格式规则", "强制执行代码检查与格式规则"),
        "ja": ("リントと書式の規則を適用しています", "リントと書式の規則を適用しています"),
    },
    "automated-tests": {
        "en": ("runs automated tests in CI", "run automated tests in CI"),
        "de": (
            "führt automatisierte Tests in der CI aus",
            "führen automatisierte Tests in der CI aus",
        ),
        "sk": ("spúšťa automatické testy v CI", "spúšťajú automatické testy v CI"),
        "zh": ("在 CI 中运行自动化测试", "在 CI 中运行自动化测试"),
        "ja": ("CI で自動テストを実行しています", "CI で自動テストを実行しています"),
    },
    "test-coverage": {
        "en": (
            "measures and publishes its test coverage",
            "measure and publish their test coverage",
        ),
        "de": (
            "misst und veröffentlicht die Testabdeckung",
            "messen und veröffentlichen die Testabdeckung",
        ),
        "sk": ("meria a zverejňuje pokrytie testami", "merajú a zverejňujú pokrytie testami"),
        "zh": ("测量并公布测试覆盖率", "测量并公布测试覆盖率"),
        "ja": (
            "テストカバレッジを計測して公開しています",
            "テストカバレッジを計測して公開しています",
        ),
    },
    "mutation-testing": {
        "en": ("runs mutation testing", "run mutation testing"),
        "de": ("führt Mutationstests aus", "führen Mutationstests aus"),
        "sk": ("spúšťa mutačné testovanie", "spúšťajú mutačné testovanie"),
        "zh": ("运行变异测试", "运行变异测试"),
        "ja": ("ミューテーションテストを実行しています", "ミューテーションテストを実行しています"),
    },
    "property-based-testing": {
        "en": ("runs property-based tests", "run property-based tests"),
        "de": ("führt eigenschaftsbasierte Tests aus", "führen eigenschaftsbasierte Tests aus"),
        "sk": (
            "spúšťa testy založené na vlastnostiach",
            "spúšťajú testy založené na vlastnostiach",
        ),
        "zh": ("运行基于属性的测试", "运行基于属性的测试"),
        "ja": ("プロパティベーステストを実行しています", "プロパティベーステストを実行しています"),
    },
    "fuzzing": {
        "en": ("runs fuzz testing", "run fuzz testing"),
        "de": ("führt Fuzzing-Tests aus", "führen Fuzzing-Tests aus"),
        "sk": ("spúšťa fuzzingové testy", "spúšťajú fuzzingové testy"),
        "zh": ("运行模糊测试", "运行模糊测试"),
        "ja": ("ファジングテストを実行しています", "ファジングテストを実行しています"),
    },
    "warnings-as-errors": {
        "en": ("treats warnings in its tests as errors", "treat warnings in their tests as errors"),
        "de": (
            "lässt Tests bei Warnungen fehlschlagen",
            "lassen Tests bei Warnungen fehlschlagen",
        ),
        "sk": ("považuje varovania v testoch za chyby", "považujú varovania v testoch za chyby"),
        "zh": ("在测试中将警告视为错误", "在测试中将警告视为错误"),
        "ja": ("テストで警告をエラーとして扱っています", "テストで警告をエラーとして扱っています"),
    },
    "runtime-type-checking": {
        "en": ("checks types at run time during tests", "check types at run time during tests"),
        "de": (
            "prüft Typen während der Tests zur Laufzeit",
            "prüfen Typen während der Tests zur Laufzeit",
        ),
        "sk": ("kontroluje typy za behu testov", "kontrolujú typy za behu testov"),
        "zh": ("在测试运行时检查类型", "在测试运行时检查类型"),
        "ja": ("テスト実行時に型を検査しています", "テスト実行時に型を検査しています"),
    },
    "static-security-analysis": {
        "en": ("runs static security analysis", "run static security analysis"),
        "de": (
            "führt statische Sicherheitsanalysen aus",
            "führen statische Sicherheitsanalysen aus",
        ),
        "sk": (
            "vykonáva statickú bezpečnostnú analýzu",
            "vykonávajú statickú bezpečnostnú analýzu",
        ),
        "zh": ("运行静态安全分析", "运行静态安全分析"),
        "ja": ("静的セキュリティ解析を実行しています", "静的セキュリティ解析を実行しています"),
    },
    "dependency-advisories": {
        "en": (
            "checks dependencies against published advisories",
            "check dependencies against published advisories",
        ),
        "de": (
            "prüft Abhängigkeiten gegen veröffentlichte Sicherheitsmeldungen",
            "prüfen Abhängigkeiten gegen veröffentlichte Sicherheitsmeldungen",
        ),
        "sk": (
            "kontroluje závislosti oproti zverejneným bezpečnostným upozorneniam",
            "kontrolujú závislosti oproti zverejneným bezpečnostným upozorneniam",
        ),
        "zh": ("对照已发布的安全公告检查依赖项", "对照已发布的安全公告检查依赖项"),
        "ja": (
            "公開済みの脆弱性情報に照らして依存関係を検査しています",
            "公開済みの脆弱性情報に照らして依存関係を検査しています",
        ),
    },
    "secret-scanning": {
        "en": ("scans its changes for secrets", "scan their changes for secrets"),
        "de": (
            "durchsucht Änderungen nach Zugangsdaten",
            "durchsuchen Änderungen nach Zugangsdaten",
        ),
        "sk": (
            "kontroluje zmeny na prítomnosť tajných údajov",
            "kontrolujú zmeny na prítomnosť tajných údajov",
        ),
        "zh": ("扫描变更中的机密信息", "扫描变更中的机密信息"),
        "ja": (
            "変更に機密情報が含まれないか走査しています",
            "変更に機密情報が含まれないか走査しています",
        ),
    },
    "hash-pinned-dependencies": {
        "en": ("pins its dependencies by hash", "pin their dependencies by hash"),
        "de": ("fixiert Abhängigkeiten per Hash", "fixieren Abhängigkeiten per Hash"),
        "sk": ("pripína závislosti podľa hašu", "pripínajú závislosti podľa hašu"),
        "zh": ("以哈希锁定依赖项", "以哈希锁定依赖项"),
        "ja": ("依存関係をハッシュで固定しています", "依存関係をハッシュで固定しています"),
    },
    "software-bill-of-materials": {
        "en": ("generates a software bill of materials", "generate a software bill of materials"),
        "de": (
            "erzeugt eine Software-Stückliste (SBOM)",
            "erzeugen eine Software-Stückliste (SBOM)",
        ),
        "sk": (
            "vytvára súpis softvérových komponentov (SBOM)",
            "vytvárajú súpis softvérových komponentov (SBOM)",
        ),
        "zh": ("生成软件物料清单（SBOM）", "生成软件物料清单（SBOM）"),
        "ja": (
            "ソフトウェア部品表（SBOM）を生成しています",
            "ソフトウェア部品表（SBOM）を生成しています",
        ),
    },
    "signed-releases": {
        "en": (
            "publishes cryptographically signed release provenance (SLSA v1.0 / in-toto DSSE)",
            "publish cryptographically signed release provenance (SLSA v1.0 / in-toto DSSE)",
        ),
        "de": (
            "veröffentlicht kryptografisch signierte Release-Provenienz (SLSA v1.0 / in-toto DSSE)",
            "veröffentlichen kryptografisch signierte Release-Provenienz "
            "(SLSA v1.0 / in-toto DSSE)",
        ),
        "sk": (
            "zverejňuje kryptograficky podpísanú provenienciu vydaní (SLSA v1.0 / in-toto DSSE)",
            "zverejňujú kryptograficky podpísanú provenienciu vydaní (SLSA v1.0 / in-toto DSSE)",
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
    "scorecard-measurement": {
        "en": ("uses the OpenSSF Scorecard measurement", "use the OpenSSF Scorecard measurement"),
        "de": (
            "nutzt die Messung durch OpenSSF Scorecard",
            "nutzen die Messung durch OpenSSF Scorecard",
        ),
        "sk": (
            "používa meranie nástrojom OpenSSF Scorecard",
            "používajú meranie nástrojom OpenSSF Scorecard",
        ),
        "zh": ("采用 OpenSSF Scorecard 评测", "采用 OpenSSF Scorecard 评测"),
        "ja": (
            "OpenSSF Scorecard による計測を実施しています",
            "OpenSSF Scorecard による計測を実施しています",
        ),
    },
    "workflow-hardening": {
        "en": ("hardens its CI workflows", "harden their CI workflows"),
        "de": ("härtet die CI-Workflows", "härten die CI-Workflows"),
        "sk": ("zabezpečuje svoje pracovné postupy CI", "zabezpečujú svoje pracovné postupy CI"),
        "zh": ("加固 CI 工作流", "加固 CI 工作流"),
        "ja": ("CI ワークフローを堅牢化しています", "CI ワークフローを堅牢化しています"),
    },
    "reproducible-builds": {
        "en": (
            "proves that its builds are reproducible",
            "prove that their builds are reproducible",
        ),
        "de": ("weist reproduzierbare Builds nach", "weisen reproduzierbare Builds nach"),
        "sk": ("dokazuje reprodukovateľné zostavenia", "dokazujú reprodukovateľné zostavenia"),
        "zh": ("验证构建可重现", "验证构建可重现"),
        "ja": ("ビルドの再現性を検証しています", "ビルドの再現性を検証しています"),
    },
    "supported-versions": {
        "en": ("follows a policy on supported versions", "follow a policy on supported versions"),
        "de": (
            "folgt einer Richtlinie für unterstützte Versionen",
            "folgen einer Richtlinie für unterstützte Versionen",
        ),
        "sk": (
            "dodržiava pravidlá podporovaných verzií",
            "dodržiavajú pravidlá podporovaných verzií",
        ),
        "zh": ("遵循受支持版本政策", "遵循受支持版本政策"),
        "ja": (
            "サポート対象バージョンの方針に従っています",
            "サポート対象バージョンの方針に従っています",
        ),
    },
    "licence-provenance": {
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
    "independent-review": {
        "en": (
            "has its changes reviewed independently",
            "have their changes reviewed independently",
        ),
        "de": ("lässt Änderungen unabhängig prüfen", "lassen Änderungen unabhängig prüfen"),
        "sk": ("necháva zmeny nezávisle posudzovať", "nechávajú zmeny nezávisle posudzovať"),
        "zh": ("对变更进行独立评审", "对变更进行独立评审"),
        "ja": ("変更の独立レビューを実施しています", "変更の独立レビューを実施しています"),
    },
    "pre-commit-hooks": {
        "en": ("runs checks before every commit", "run checks before every commit"),
        "de": ("prüft jeden Commit vorab", "prüfen jeden Commit vorab"),
        "sk": ("spúšťa kontroly pred každým commitom", "spúšťajú kontroly pred každým commitom"),
        "zh": ("在每次提交前运行检查", "在每次提交前运行检查"),
        "ja": ("コミットごとに事前検査を実行しています", "コミットごとに事前検査を実行しています"),
    },
    "signed-commits": {
        "en": ("signs its commits", "sign their commits"),
        "de": ("signiert seine Commits", "signieren ihre Commits"),
        "sk": ("podpisuje svoje commity", "podpisujú svoje commity"),
        "zh": ("对提交进行签名", "对提交进行签名"),
        "ja": ("コミットに署名しています", "コミットに署名しています"),
    },
    "threat-model": {
        "en": ("documents a threat model", "document a threat model"),
        "de": ("dokumentiert das Bedrohungsmodell", "dokumentieren das Bedrohungsmodell"),
        "sk": ("dokumentuje model hrozieb", "dokumentujú model hrozieb"),
        "zh": ("提供威胁模型文档", "提供威胁模型文档"),
        "ja": ("脅威モデルを文書化しています", "脅威モデルを文書化しています"),
    },
    "strict-documentation-build": {
        "en": (
            "builds its documentation in strict mode",
            "build their documentation in strict mode",
        ),
        "de": (
            "baut die Dokumentation im strikten Modus",
            "bauen die Dokumentation im strikten Modus",
        ),
        "sk": (
            "zostavuje dokumentáciu v prísnom režime",
            "zostavujú dokumentáciu v prísnom režime",
        ),
        "zh": ("以严格模式构建文档", "以严格模式构建文档"),
        "ja": (
            "ドキュメントを厳格モードでビルドしています",
            "ドキュメントを厳格モードでビルドしています",
        ),
    },
    "changelog": {
        "en": ("keeps a curated changelog", "keep a curated changelog"),
        "de": (
            "pflegt das Änderungsprotokoll",
            "pflegen das Änderungsprotokoll",
        ),
        "sk": ("vedie udržiavaný zoznam zmien", "vedú udržiavaný zoznam zmien"),
        "zh": ("维护经整理的变更日志", "维护经整理的变更日志"),
        "ja": ("整理された変更履歴を維持しています", "整理された変更履歴を維持しています"),
    },
    "documented-interface": {
        "en": ("documents its public interface", "document their public interfaces"),
        "de": (
            "dokumentiert die öffentliche Schnittstelle",
            "dokumentieren die öffentliche Schnittstelle",
        ),
        "sk": ("dokumentuje verejné rozhranie", "dokumentujú verejné rozhranie"),
        "zh": ("为公共接口提供文档", "为公共接口提供文档"),
        "ja": ("公開インターフェースを文書化しています", "公開インターフェースを文書化しています"),
    },
    "interface-compatibility": {
        "en": (
            "checks changes of its public interface for compatibility",
            "check changes of their public interfaces for compatibility",
        ),
        "de": (
            "prüft Änderungen der öffentlichen Schnittstelle auf Kompatibilität",
            "prüfen Änderungen der öffentlichen Schnittstelle auf Kompatibilität",
        ),
        "sk": (
            "kontroluje kompatibilitu zmien verejného rozhrania",
            "kontrolujú kompatibilitu zmien verejného rozhrania",
        ),
        "zh": ("检查公共接口变更的兼容性", "检查公共接口变更的兼容性"),
        "ja": (
            "公開インターフェースの変更の互換性を検査しています",
            "公開インターフェースの変更の互換性を検査しています",
        ),
    },
    "complexity-ceiling": {
        "en": (
            "holds its code under a complexity ceiling",
            "hold their code under a complexity ceiling",
        ),
        "de": (
            "hält den Code unter einer Komplexitätsgrenze",
            "halten den Code unter einer Komplexitätsgrenze",
        ),
        "sk": ("drží kód pod hranicou zložitosti", "držia kód pod hranicou zložitosti"),
        "zh": ("将代码复杂度控制在上限之内", "将代码复杂度控制在上限之内"),
        "ja": ("コードの複雑度を上限以下に保っています", "コードの複雑度を上限以下に保っています"),
    },
    "benchmarks-with-uncertainty": {
        "en": (
            "states the uncertainty of its benchmarks",
            "state the uncertainty of their benchmarks",
        ),
        "de": (
            "gibt die Unsicherheit der Benchmarks an",
            "geben die Unsicherheit der Benchmarks an",
        ),
        "sk": ("uvádza neistotu svojich meraní výkonu", "uvádzajú neistotu svojich meraní výkonu"),
        "zh": ("给出基准测试的不确定度", "给出基准测试的不确定度"),
        "ja": ("ベンチマークの不確かさを明示しています", "ベンチマークの不確かさを明示しています"),
    },
}
"""Public sentence per practice and language: for one repository, then for several."""

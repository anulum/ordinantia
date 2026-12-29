# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — command-line interface and Synapse plugin entry point
"""Provide the ``ordinantia`` CLI and the ``synapse work`` plugin registrar."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, TextIO, cast

from ordinantia import __version__

# argparse exposes the type parameter only in its static stubs.
if TYPE_CHECKING:
    _ParserGroup = argparse._SubParsersAction[argparse.ArgumentParser]
else:
    _ParserGroup = argparse._SubParsersAction


def _offline_status(root: Path) -> tuple[int, dict[str, object]]:
    """Inspect a local work root without requiring a live hub."""
    resolved = root.resolve()
    exists = resolved.is_dir()
    payload: dict[str, object] = {
        "command": "status",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "root": str(resolved),
        "status": "ok" if exists else "unavailable",
    }
    return (0 if exists else 2), payload


def _offline_registries(
    directory: Path | None, *, synthetic: bool
) -> tuple[int, dict[str, object]]:
    """Check the selected registry without substituting examples for real data."""
    from ordinantia.registries import (
        SYNTHETIC_REGISTRY_DIR,
        resolve_registry_dir,
        validate_registries,
    )

    try:
        root = SYNTHETIC_REGISTRY_DIR if synthetic else resolve_registry_dir(directory)
        issues = validate_registries(root)
    except (OSError, ValueError) as exc:
        issues = (str(exc),)
    return (2 if issues else 0), {
        "command": "validate-registries",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "refused" if issues else "ok",
        "issues": list(issues),
    }


def _offline_validate(
    root: Path,
    *,
    bundle_path: Path | None = None,
    registry_dir: Path | None = None,
    migration_grades: bool = False,
) -> tuple[int, dict[str, object]]:
    """Run offline structural and VAL-01..VAL-33 checks on a root or work bundle."""
    resolved = root.resolve()
    exists = resolved.is_dir()
    issues: list[dict[str, str]] = []
    if not exists:
        issues.append({"rule": "VAL-00", "detail": "root directory does not exist"})
    if migration_grades and (bundle_path is None or registry_dir is None):
        issues.append(
            {"rule": "VAL-00", "detail": "--migration-grades requires --bundle and --registry-dir"}
        )
    elif bundle_path is not None:
        from ordinantia.context import read_record
        from ordinantia.validator import migration_grade_findings, validate_work_bundle

        try:
            bundle = read_record(bundle_path)
            findings = validate_work_bundle(bundle, registry_dir=registry_dir)
            if migration_grades:
                findings += migration_grade_findings(bundle, cast(Path, registry_dir))
            issues.extend(f.to_dict() for f in findings)
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            OSError,
            RecursionError,
            OverflowError,
        ):
            issues.append({"rule": "VAL-00", "detail": "invalid bundle or registry input"})
    payload: dict[str, object] = {
        "command": "validate",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "root": str(resolved),
        "status": "pass" if not issues else "refused",
        "issues": issues,
    }
    return (0 if not issues else 2), payload


def _offline_why(item_id: str, bundle_path: Path) -> tuple[int, dict[str, object]]:
    """Explain CPM-Submodular-WSJF band and score for ``item_id`` from ``bundle_path``."""
    from ordinantia.context import read_record
    from ordinantia.validator import explain_priority

    raw = read_record(bundle_path)
    items = cast(list[dict[str, object]], raw.get("items", []))
    explanation = explain_priority(item_id, items)
    payload: dict[str, object] = {
        "command": "why",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "ok",
        "explanation": explanation,
    }
    return 0, payload


def _offline_model_check(disabled_guard: str) -> tuple[int, dict[str, object]]:
    """Run the 1:1 Python exhaustive BFS mirror of ``UWGExecution.tla``."""
    from ordinantia.model_check import DisabledGuard, run_model_check

    res = run_model_check(disabled_guard=cast(DisabledGuard, disabled_guard))
    payload: dict[str, object] = {
        "command": "model-check",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "verification_engine": res.verification_engine,
        "tlc_status": res.tlc_status,
        "disabled_guard": res.disabled_guard,
        "status": "pass" if res.violated_invariant is None else "violated",
        "states_explored": res.states_explored,
        "transitions_explored": res.transitions_explored,
        "violated_invariant": res.violated_invariant,
        "counterexample": list(res.counterexample),
    }
    return (0 if res.violated_invariant is None else 2), payload


def _import_root(source_root: str | None, sources: Sequence[Path]) -> Path | None:
    """Check the selected directory and every supplied input before parsing."""
    base = Path(source_root).resolve() if source_root is not None else None
    if base is not None and not base.is_dir():
        raise ValueError("import root must be a directory")
    for path in sources:
        if not path.is_file():
            raise ValueError("import source unavailable")
        if base is not None and not path.resolve().is_relative_to(base):
            raise ValueError("import source outside selected root")
    return base


def _offline_import_scan(
    namespace: str,
    *,
    source_root: str | None = None,
    expect_changeset: str | None = None,
    receipt_only: bool = False,
    evidence_files: Sequence[str] = (),
    expect_report_sha256: str | None = None,
    planning_files: Sequence[str],
    untracked_files: Sequence[str],
    sqlite_db: str | None,
    scratch_root: str | None,
    allowed_scratch_roots: Sequence[str] = (),
) -> tuple[int, dict[str, object]]:
    """Run a zero-mutation D08 read-only import scan for ``namespace``."""
    from ordinantia.importers import import_namespace_readonly

    compact = receipt_only or expect_report_sha256 is not None
    configured_allowed = list(allowed_scratch_roots)
    if not configured_allowed:
        env_roots = os.environ.get("ORDINANTIA_ALLOWED_SCRATCH_ROOTS", "")
        configured_allowed = [p for p in env_roots.split(os.pathsep) if p.strip()]

    try:
        sources = [Path(p) for p in (*planning_files, *untracked_files, *evidence_files)]
        if sqlite_db is not None:
            sources.append(Path(sqlite_db))
        base = _import_root(source_root, sources)
        changeset, report = import_namespace_readonly(
            namespace,
            base_root=base,
            planning_files=[Path(p) for p in planning_files],
            evidence_files=[Path(p) for p in evidence_files],
            untracked_todo_files=[Path(p) for p in untracked_files],
            sqlite_db_path=Path(sqlite_db) if sqlite_db else None,
            scratch_root=Path(scratch_root) if scratch_root else None,
            allowed_scratch_roots=[Path(p) for p in configured_allowed],
        )
        if expect_changeset is not None and changeset["changeset_id"] != expect_changeset:
            raise ValueError("stale changeset: refresh the draft and repeat review")
        if compact and (not sources or report["missing_sources"]):
            raise ValueError("incomplete source set")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        return 2, {
            "command": "import-scan",
            "mode": "offline",
            "package": "ordinantia",
            "version": __version__,
            "status": "refused",
            "error": "cannot verify import sources or draft" if compact else str(exc),
        }
    payload: dict[str, object] = {
        "command": "import-scan",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "ok",
    }
    full = {**payload, "changeset": changeset, "discrepancy_report": report}
    if not compact:
        return 0, full
    digest = hashlib.sha256(_json_text(full).encode("utf-8")).hexdigest()
    if expect_report_sha256 is not None and digest != expect_report_sha256:
        return 2, {**payload, "status": "refused", "error": "import report digest mismatch"}
    payload.update(
        draft_only=True,
        report_sha256=digest,
        changeset_id=changeset["changeset_id"],
        source_count=len(cast(dict[str, str], changeset["base_definitions"])),
        total_candidates=report["total_candidates"],
        review_line_count=report["review_line_count"],
        truncated_previews=report["truncated_previews"],
        missing_required_fields_count=report["missing_required_fields_count"],
    )
    return 0, payload


def _offline_scan_evidence(repo_root: Path) -> tuple[int, dict[str, object]]:
    """Run the D09 R41 candidate-only repository evidence scanner offline."""
    from ordinantia.scanner import scan_repository_evidence

    scan = scan_repository_evidence(repo_root)
    blocking = cast(list[object], scan["blocking_findings"])
    payload: dict[str, object] = {
        "command": "scan-evidence",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "pass" if not blocking else "refused",
        "scan": scan,
    }
    return (0 if not blocking else 2), payload


class _ProfileInputError(ValueError):
    """Malformed source profile or aggregate manifest."""


def _profile_object(path: Path) -> dict[str, object]:
    from ordinantia.conformance import release_object

    try:
        return release_object(path.read_bytes())
    except (ValueError, RecursionError, OverflowError) as exc:
        raise _ProfileInputError from exc


def _offline_generate_surfaces(
    profile_path: Path,
    output_dir: Path,
    *,
    internal_preview: bool = False,
) -> tuple[int, dict[str, object]]:
    """Generate deterministic COMPLIANCE.md, PRACTICES.md and public AGENTS.md from a profile."""
    from ordinantia.generators import (
        PublicationGateError,
        compute_effective_profile_lock,
        generate_compliance_md,
        generate_discoverability_metadata,
        generate_practices_md,
        generate_public_agents_md,
    )

    profile = _profile_object(profile_path)
    try:
        compliance_md = generate_compliance_md(profile, internal_preview=internal_preview)
        practices_md = generate_practices_md(profile, internal_preview=internal_preview)
        agents_md = generate_public_agents_md(profile, internal_preview=internal_preview)
        disc = generate_discoverability_metadata(profile, internal_preview=internal_preview)
    except PublicationGateError as exc:
        return 2, {
            "command": "generate-surfaces",
            "mode": "offline",
            "package": "ordinantia",
            "version": __version__,
            "status": "refused",
            "gate": "publication_completeness",
            "reasons": list(exc.reasons),
        }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "COMPLIANCE.md").write_text(compliance_md, encoding="utf-8")
    (output_dir / "PRACTICES.md").write_text(practices_md, encoding="utf-8")
    (output_dir / "AGENTS.md").write_text(agents_md, encoding="utf-8")
    (output_dir / "discoverability.json").write_text(
        json.dumps(disc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    payload: dict[str, object] = {
        "command": "generate-surfaces",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "ok",
        "publication_mode": "internal_preview" if internal_preview else "public",
        "effective_profile_lock_sha256": compute_effective_profile_lock(profile),
        "output_dir": str(output_dir.resolve()),
    }
    return 0, payload


def _offline_generate_profile_aggregate(
    *,
    profile_paths: Sequence[str],
    manifest_path: str | None,
    total_public_repositories: int | None,
    ecosystem_standards_url: str,
    locale: str,
    output_dir: Path,
    internal_preview: bool = False,
) -> tuple[int, dict[str, object]]:
    """Generate the GitHub profile aggregate as JSON and 5-locale Markdown."""
    from ordinantia.generators import (
        PublicationGateError,
        generate_p12_profile_aggregate,
    )

    profiles: list[dict[str, object]] = []
    manifest_total: int | None = None
    manifest_public_repos: list[str] | None = None
    if manifest_path:
        raw_manifest = _profile_object(Path(manifest_path))
        raw_list = raw_manifest.get("profiles", [])
        if not isinstance(raw_list, list) or not all(isinstance(row, dict) for row in raw_list):
            return 2, {
                "command": "generate-profile-aggregate",
                "mode": "offline",
                "package": "ordinantia",
                "version": __version__,
                "status": "refused",
                "error": "manifest 'profiles' field must be a list",
            }
        profiles.extend(cast(list[dict[str, object]], raw_list))
        if "total_public_repositories" in raw_manifest:
            manifest_total = cast(int, raw_manifest["total_public_repositories"])
        if "public_repositories" in raw_manifest:
            raw_pub = raw_manifest["public_repositories"]
            if not isinstance(raw_pub, list):
                return 2, {
                    "command": "generate-profile-aggregate",
                    "mode": "offline",
                    "package": "ordinantia",
                    "version": __version__,
                    "status": "refused",
                    "error": "manifest 'public_repositories' field must be a list",
                }
            manifest_public_repos = [str(item) for item in raw_pub]

    for p_str in profile_paths:
        profiles.append(_profile_object(Path(p_str)))

    eff_total = (
        total_public_repositories if total_public_repositories is not None else manifest_total
    )
    try:
        result = generate_p12_profile_aggregate(
            profiles,
            total_public_repositories=eff_total,
            public_repositories=manifest_public_repos,
            ecosystem_standards_url=ecosystem_standards_url,
            locale=locale,
            internal_preview=internal_preview,
        )
    except PublicationGateError as exc:
        return 2, {
            "command": "generate-profile-aggregate",
            "mode": "offline",
            "package": "ordinantia",
            "version": __version__,
            "status": "refused",
            "gate": "publication_completeness",
            "reasons": list(exc.reasons),
        }
    except ValueError as exc:
        return 2, {
            "command": "generate-profile-aggregate",
            "mode": "offline",
            "package": "ordinantia",
            "version": __version__,
            "status": "refused",
            "error": str(exc),
        }

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "p12_aggregate.json").write_text(
        json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (output_dir / "P12_FOLLOWED_PRACTICES.md").write_text(
        str(result["markdown"]) + "\n", encoding="utf-8"
    )
    by_locale = cast(dict[str, str], result["markdown_by_locale"])
    for loc, md_text in sorted(by_locale.items()):
        (output_dir / f"P12_FOLLOWED_PRACTICES.{loc}.md").write_text(
            md_text + "\n", encoding="utf-8"
        )
    agg_core = cast(dict[str, object], result["aggregate"])
    payload: dict[str, object] = {
        "command": "generate-profile-aggregate",
        "mode": "offline",
        "package": "ordinantia",
        "version": __version__,
        "status": "ok",
        "publication_mode": "internal_preview" if internal_preview else "public",
        "ecosystem_aggregate_sha256": str(result["aggregate_sha256"]),
        "adopted_public_repositories": agg_core["adopted_public_repositories"],
        "total_public_repositories": agg_core["total_public_repositories"],
        "locale": locale,
        "output_dir": str(output_dir.resolve()),
    }
    return 0, payload


def _json_text(payload: dict[str, object]) -> str:
    """Serialise the full CLI report identically for output and offline review."""
    return json.dumps(payload, sort_keys=True, indent=2) + "\n"


def _emit(payload: dict[str, object], *, as_json: bool, stream: TextIO) -> None:
    """Write structured JSON or concise plain text to ``stream``."""
    if as_json:
        stream.write(_json_text(payload))
    else:
        stream.write(f"ordinantia {payload['command']} ({payload['mode']}): {payload['status']}\n")


def _native_definitions(args: argparse.Namespace, stream: TextIO) -> int:
    """Emit a plan revision, an offline batch report or a single definition receipt."""
    from ordinantia.context import definition_receipt, review_drafts
    from ordinantia.jcs import rigor_json

    if args.work_command == "review-drafts":
        report = review_drafts(
            args.file,
            expected=args.expect_source_sha256,
            closed_migration=args.closed_migration,
            closed_plan=args.closed_plan,
            check_assignments=args.check_assignments,
            expected_registry=args.expect_registry_sha256,
            expected_work_schema=args.expect_work_schema_sha256,
        )
    else:
        report = definition_receipt(args.file, expected=args.expect_sha256)
    stream.write(rigor_json(report) + "\n")
    return 2 if report.get("findings") else 0


def _plan_command(args: argparse.Namespace, stream: TextIO) -> int:
    """Keep an interrupted save distinct from invalid input and revision conflicts."""
    from ordinantia.plans import PlanSaveUnconfirmed

    try:
        return _plan_receipt(args, stream)
    except PlanSaveUnconfirmed:
        _emit(
            {
                "command": args.work_command,
                "mode": "offline",
                "status": "save_unconfirmed",
                "permitted_effects": [],
            },
            as_json=args.json,
            stream=stream,
        )
        return 4


def _plan_receipt(args: argparse.Namespace, stream: TextIO) -> int:
    """Emit a private revision or a sequence receipt."""
    from ordinantia.jcs import canonicalise_jcs, rigor_json

    if args.work_command == "plan-timing":
        from ordinantia.plan_timing import plan_timing

        report = plan_timing(
            args.file,
            expected=args.expect_sha256,
            registry=args.closed_plan,
            registry_pin=args.expect_registry_sha256,
            schema_pin=args.expect_work_schema_sha256,
            start=args.start_utc,
            item_id=args.item_id,
            include_all=args.all_items,
            compact_paths=args.compact_paths,
        )
        stream.write(rigor_json(report) + "\n")
        return 2 if report["findings"] else 0

    if args.work_command in {"plan-head", "plan-advance"}:
        from ordinantia.plan_sequence import HistorySchemaMismatch, advance_plan, plan_head

        try:
            receipt = (
                plan_head(args.directory)
                if args.work_command == "plan-head"
                else advance_plan(
                    args.directory,
                    args.base,
                    args.file,
                    args.expect_sha256,
                    registry_dir=args.closed_plan or args.closed_migration,
                    registry_pin=args.expect_registry_sha256,
                    schema_pin=args.expect_work_schema_sha256,
                    migration=args.closed_migration is not None,
                )
            )
        except HistorySchemaMismatch:
            _emit(
                {
                    "command": args.work_command,
                    "mode": "offline",
                    "status": "invalid_input",
                    "reason": "history_schema_mismatch",
                    "permitted_effects": [],
                },
                as_json=args.json,
                stream=stream,
            )
            return 4
        stream.write(canonicalise_jcs(receipt) + "\n")
        return 2 if receipt.get("status") == "revision_conflict" else 0
    from ordinantia.plans import plan_revision

    result = plan_revision(
        args.file, expected=args.expect_sha256, output=args.output, compose=args.compose
    )
    stream.write(rigor_json(result) + "\n")
    return 0


def _follow_up_command(args: argparse.Namespace, stream: TextIO) -> int:
    """Validate the previous and current work bundles before projecting a delta."""
    from ordinantia.jcs import canonicalise_jcs
    from ordinantia.obligations import queue_projection
    from ordinantia.records import read_record

    bundle = read_record(args.bundle)
    prior = read_record(args.since_bundle) if args.since_bundle else None
    if prior is not None:
        from ordinantia.validator import validate_work_bundle

        if validate_work_bundle(prior) or validate_work_bundle(bundle):
            raise ValueError("invalid work export")
    payload = queue_projection(
        bundle,
        previous=prior,
        smallest=args.smallest,
        require_history=args.require_history,
    )
    stream.write(canonicalise_jcs(payload) + "\n")
    return 0


_PLAN_COMMANDS = frozenset({"plan-head", "plan-advance", "plan-write", "plan-read", "plan-timing"})


def _refused_input(command: str) -> dict[str, object]:
    """Return the answer to unusable input; a plan command also names its effects, none."""
    payload: dict[str, object] = {"command": command, "mode": "offline", "status": "invalid_input"}
    if command in _PLAN_COMMANDS:
        payload["permitted_effects"] = []
    return payload


def _brief_command(args: argparse.Namespace, stream: TextIO) -> int:
    """Keep an individual task and a selection on the same output contract."""
    from ordinantia.context import brief, plan_briefs
    from ordinantia.jcs import rigor_json

    if args.also:
        if args.plan is None or any(
            (
                args.previous,
                args.compact_dependencies,
                args.graph_dir,
                args.catalogue,
                args.catalogue_digest,
                args.runtime,
            )
        ):
            raise ValueError(
                "selected cards require a private plan without other inputs or outputs"
            )
        code, payload = plan_briefs(
            args.plan,
            [args.item_id, *args.also],
            plan_sha256=args.expect_sha256,
            limit=args.max_bytes,
            digest_only=args.digest_only,
        )
    else:
        code, payload = brief(
            args.plan if args.plan is not None else Path(args.bundle),
            args.item_id,
            plan_sha256=args.expect_sha256,
            limit=args.max_bytes,
            previous=args.previous,
            compact_dependencies=args.compact_dependencies,
            digest_only=args.digest_only,
            catalogue=args.catalogue,
            pin=args.catalogue_digest,
            runtime=args.runtime,
            graph_dir=args.graph_dir,
        )
    stream.write(rigor_json(payload) + "\n")
    return code


def _project(args: argparse.Namespace, stream: TextIO) -> int:
    """Return bounded, value-free errors for malformed work graphs."""
    from ordinantia.context import (
        intake,
        intake_events,
        receive,
    )
    from ordinantia.jcs import canonicalise_jcs, rigor_json

    try:
        if args.work_command in _PLAN_COMMANDS:
            return _plan_command(args, stream)
        if args.work_command in {"review-drafts", "definition-digest"}:
            return _native_definitions(args, stream)
        if args.work_command == "receive":
            received = receive(
                args.file if args.file is not None else sys.stdin.buffer,
                review=args.review,
                pin=args.review_sha256,
                audience=args.audience,
            )
            stream.write(rigor_json(received) + "\n")
            return 0
        if args.work_command == "intake-events":
            receipt = intake_events(sys.stdin.buffer)
            stream.write(canonicalise_jcs(receipt) + "\n")
            return 0
        if args.work_command == "brief" and (
            (args.plan is None) != (args.expect_sha256 is None)
            or ((args.plan is not None or args.digest_only or args.also) and args.external)
            or (args.compact_dependencies and (args.plan is None or args.previous is None))
        ):
            raise ValueError("only private plans accept and require a file pin")
        if args.work_command == "intake" or getattr(args, "external", False):
            receipt = intake(
                Path(args.bundle),
                instruction=getattr(args, "instruction_file", None),
                instruction_sha256=getattr(args, "instruction_sha256", None),
            )
            stream.write(canonicalise_jcs(receipt) + "\n")
            return 0
        if args.work_command == "follow-up":
            return _follow_up_command(args, stream)
        if args.work_command == "why":
            code, payload = _offline_why(str(args.item_id), Path(args.bundle))
        else:
            return _brief_command(args, stream)
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OSError,
        RecursionError,
        OverflowError,
    ):
        code = 4
        payload = _refused_input(args.work_command)
    _emit(payload, as_json=args.json, stream=stream)
    return code


def _generate(args: argparse.Namespace) -> tuple[int, dict[str, object]]:
    """Route the two offline document generators."""
    try:
        if args.work_command == "generate-surfaces":
            return _offline_generate_surfaces(
                Path(args.profile),
                Path(args.output_dir),
                internal_preview=bool(args.internal_preview),
            )
        return _offline_generate_profile_aggregate(
            profile_paths=list(args.profile or ()),
            manifest_path=args.manifest,
            total_public_repositories=args.total_public_repositories,
            ecosystem_standards_url=str(args.ecosystem_standards_url),
            locale=str(args.locale),
            output_dir=Path(args.output_dir),
            internal_preview=bool(args.internal_preview),
        )
    except _ProfileInputError:
        return 2, {
            "command": args.work_command,
            "mode": "offline",
            "package": "ordinantia",
            "version": __version__,
            "status": "refused",
            "error": "expected an unambiguous JSON object",
        }


def _validate_args(args: argparse.Namespace) -> tuple[int, dict[str, object]]:
    if args.work_command == "validate-registries":
        return _offline_registries(args.registry_dir, synthetic=args.synthetic)
    bundle = Path(args.bundle) if getattr(args, "bundle", None) else None
    reg = Path(args.registry_dir) if getattr(args, "registry_dir", None) else None
    return _offline_validate(
        Path(args.root),
        bundle_path=bundle,
        registry_dir=reg,
        migration_grades=args.migration_grades,
    )


def _run_work_namespace(args: argparse.Namespace, *, stream: TextIO) -> int:
    """Execute one parsed ``status``, ``validate``, ``why`` or ``model-check`` subcommand."""
    subcmd = getattr(args, "work_command", None)
    if subcmd == "rebuild-index":
        from ordinantia.index_recovery import run

        code, payload = run(args.manifest, args.expect_sha256, args.checkpoint, args.allowed_root)
    elif subcmd == "status":
        code, payload = _offline_status(Path(args.root))
    elif subcmd == "schema-catalog":
        from ordinantia.schema_validation import schema_catalog

        schemas, issues = schema_catalog()
        code = 2 if issues else 0
        payload = {
            "command": subcmd,
            "mode": "offline",
            "package": "ordinantia",
            "version": __version__,
            "status": "invalid" if issues else "ok",
            "schemas": schemas,
            "issues": issues,
        }
    elif subcmd in {"validate-registries", "validate"}:
        code, payload = _validate_args(args)
    elif subcmd in {
        "definition-digest",
        "plan-head",
        "plan-advance",
        "plan-read",
        "plan-timing",
        "plan-write",
        "review-drafts",
        "why",
        "brief",
        "follow-up",
        "intake",
        "intake-events",
        "receive",
    }:
        return _project(args, stream)
    elif subcmd == "model-check":
        code, payload = _offline_model_check(str(args.disable_guard))
    elif subcmd == "import-scan":
        args.json = args.json or args.receipt_only or args.expect_report_sha256 is not None
        code, payload = _offline_import_scan(
            str(args.namespace),
            source_root=args.source_root,
            evidence_files=args.evidence_file,
            expect_changeset=args.expect_changeset,
            receipt_only=args.receipt_only,
            expect_report_sha256=args.expect_report_sha256,
            planning_files=list(args.planning_file or ()),
            untracked_files=list(args.untracked_todo or ()),
            sqlite_db=args.sqlite_db,
            scratch_root=args.scratch_root,
            allowed_scratch_roots=list(args.allowed_scratch_root or ()),
        )
    elif subcmd == "scan-evidence":
        code, payload = _offline_scan_evidence(Path(args.root))
    elif subcmd in ("generate-surfaces", "generate-profile-aggregate"):
        code, payload = _generate(args)
    else:
        return 4
    _emit(payload, as_json=bool(args.json), stream=stream)
    return code


def build_work_subcommands(parser: argparse.ArgumentParser) -> None:
    """Attach ``status``, ``validate``, ``why`` and ``model-check`` subcommands."""
    parser.add_argument("--version", action="version", version=f"ordinantia {__version__}")
    sub = parser.add_subparsers(dest="work_command")

    rebuild = sub.add_parser("rebuild-index", help="Rebuild a stopped offline task index.")
    rebuild.add_argument("--manifest", required=True, type=Path, help="Pinned recovery JSON.")
    rebuild.add_argument("--expect-sha256", required=True, help="Independent manifest digest.")
    rebuild.add_argument("--checkpoint", required=True, type=Path, help="Exact restart bundle.")
    rebuild.add_argument("--allowed-root", required=True, type=Path, help="Approved data root.")
    rebuild.add_argument("--json", action="store_true")

    status_cmd = sub.add_parser("status", help="Inspect local work-graph state offline.")
    status_cmd.add_argument("--offline", action="store_true", default=True)
    status_cmd.add_argument("--root", default=".", help="Work directory or repository root.")
    status_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    catalog = sub.add_parser("schema-catalog", help="Check packaged schema files offline.")
    catalog.add_argument("--json", action="store_true", help="Show SHA-256 digests and failures.")

    registries = sub.add_parser("validate-registries", help="Check registry consistency offline.")
    source = registries.add_mutually_exclusive_group()
    source.add_argument("--synthetic", action="store_true", help="Use packaged examples.")
    source.add_argument(
        "--registry-dir", type=Path, help="Use this directory over ORDINANTIA_REGISTRY_DIR."
    )
    registries.add_argument(
        "--json", action="store_true", help="Show all validation issues as JSON."
    )

    val_cmd = sub.add_parser("validate", help="Validate local work-graph definitions offline.")
    val_cmd.add_argument("--offline", action="store_true", default=True)
    val_cmd.add_argument("--root", default=".", help="Work directory or repository root.")
    val_cmd.add_argument("--bundle", default=None, help="JSON work bundle to check (VAL-01..33).")
    val_cmd.add_argument("--registry-dir", default=None, help="Runtime registry directory.")
    val_cmd.add_argument(
        "--migration-grades",
        action="store_true",
        help=(
            "Check classes and severities with --bundle and --registry-dir. "
            "Use a class listed in both classes.json and work_item.v1. "
            "Review retired names manually and recompute the definition digest."
        ),
    )
    val_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    pending = sub.add_parser(
        "follow-up", help="List unresolved obligations without executing effects."
    )
    pending.add_argument("--bundle", required=True, type=Path)
    pending.add_argument(
        "--require-history",
        action="store_true",
        help="Require a UTC snapshot time and a history for every declared obligation.",
    )
    pending.add_argument("--since-bundle", type=Path, help="Previous complete tracked bundle.")
    pending.add_argument(
        "--smallest",
        action="store_true",
        help="After continuity checks, emit the smaller of the full projection and delta.",
    )
    pending.add_argument("--json", action="store_true", default=True)

    receiver = sub.add_parser("receive", help="Hold input and check a separate operator review.")
    route = receiver.add_mutually_exclusive_group(required=True)
    route.add_argument("--file", type=Path)
    route.add_argument("--events", action="store_true", help="Read a Synapse export on stdin.")
    receiver.add_argument("--review", type=Path)
    receiver.add_argument("--review-sha256")
    receiver.add_argument("--audience")
    receiver.set_defaults(json=True)

    events_cmd = sub.add_parser(
        "intake-events", help="Hold a bounded Synapse ingest JSONL batch from standard input."
    )
    events_cmd.set_defaults(json=True)

    intake_cmd = sub.add_parser("intake", help="Hold external material without projecting it.")
    intake_cmd.add_argument("--file", dest="bundle", type=Path, required=True)
    intake_cmd.add_argument("--instruction-file", type=Path)
    intake_cmd.add_argument("--instruction-sha256")
    intake_cmd.add_argument("--json", action="store_true", default=True)

    for name, description in (
        ("plan-write", "Save nonclaimable native definitions in a new offline file."),
        ("plan-read", "Return private native definitions from a pinned offline revision."),
    ):
        plan = sub.add_parser(name, help=description)
        plan.add_argument("--file", type=Path, required=True)
        plan.add_argument("--expect-sha256", required=name == "plan-read", help="Input SHA-256")
        plan.add_argument("--json", action="store_true", default=True)
        plan.set_defaults(output=None, compose=False)
        if name == "plan-write":
            plan.add_argument(
                "--compose",
                action="store_true",
                help="Resolve local @names and fill missing technical fields for new drafts.",
            )
            plan.add_argument("--output", type=Path, required=True)

    timing = sub.add_parser(
        "plan-timing",
        help="Calculate critical paths and deadline slack for an offline plan.",
        description="Assume all tasks remain outstanding and available capacity is unlimited.",
    )
    timing.add_argument("--file", type=Path, required=True, help="Path to a native plan revision.")
    timing.add_argument("--expect-sha256", required=True, help="Digest of the reviewed revision.")
    timing.add_argument("--closed-plan", type=Path, required=True, help="Registry directory.")
    timing.add_argument("--expect-registry-sha256", required=True, help="Registry digest.")
    timing.add_argument("--expect-work-schema-sha256", required=True, help="Work schema digest.")
    timing.add_argument("--start-utc", required=True, help="UTC start of the scenario ending in Z.")
    detail = timing.add_mutually_exclusive_group()
    detail.add_argument("--item-id", help="Include timing for this item.")
    detail.add_argument("--all-items", action="store_true", help="Include timing for every item.")
    timing.add_argument(
        "--compact-paths",
        action="store_true",
        help="Use shorter one-based paths when the receiver holds the same revision.",
    )
    timing.add_argument("--json", action="store_true", default=True)

    for name, description in (
        ("plan-head", "Return the base token of a private local plan directory."),
        ("plan-advance", "Append a native plan using the reviewed base token."),
    ):
        seq = sub.add_parser(
            name,
            help=description,
            description=description,
            epilog=(
                "Keep drafts outside the history. If work-schema.json disagrees with "
                "the client, stop and check the schema with the custodian. "
                "On revision_conflict, run plan-head and reconcile before retrying."
            ),
        )
        seq.add_argument("--directory", type=Path, required=True)
        seq.add_argument("--json", action="store_true", default=True)
        if name == "plan-advance":
            check = seq.add_mutually_exclusive_group(required=True)
            check.add_argument(
                "--closed-plan", type=Path, help="Registry directory for new or mixed work."
            )
            check.add_argument(
                "--closed-migration", type=Path, help="Registry directory for migration items only."
            )
            seq.add_argument(
                "--expect-registry-sha256", required=True, help="Reviewed registry digest."
            )
            seq.add_argument(
                "--expect-work-schema-sha256", required=True, help="Reviewed work schema digest."
            )
            seq.add_argument(
                "--base", required=True, help="Reviewed plan-head base token (empty initially)."
            )
            seq.add_argument(
                "--file", type=Path, required=True, help="Reviewed plan-write output file."
            )
            seq.add_argument(
                "--expect-sha256", required=True, help="SHA-256 of that file from its receipt."
            )

    review = sub.add_parser(
        "review-drafts", help="Check an offline JSON array of up to 1000 definitions for gaps."
    )
    review.add_argument("--file", type=Path, required=True)
    review.add_argument("--expect-source-sha256", help="Require this exact source file SHA-256.")
    review.add_argument(
        "--check-assignments",
        action="store_true",
        help="Include owner and restricted assignment holds in a closed plan or migration review.",
    )
    closure = review.add_mutually_exclusive_group()
    closure.add_argument(
        "--closed-plan",
        type=Path,
        metavar="REGISTRY_DIR",
        help="Check a complete native plan against registries without requiring migration intake.",
    )
    closure.add_argument(
        "--closed-migration",
        type=Path,
        metavar="REGISTRY_DIR",
        help=(
            "Check migration drafts against registries and require a closed dependency graph. "
            "If closure_skipped is schema, fix the invalid drafts and recheck the entire batch."
        ),
    )
    review.add_argument(
        "--expect-registry-sha256",
        help="Require this exact registry snapshot for either closure check.",
    )
    review.add_argument(
        "--expect-work-schema-sha256",
        help="Require this exact work_item.v1 schema digest from the reviewed catalogue.",
    )
    review.set_defaults(json=True)

    digest_cmd = sub.add_parser(
        "definition-digest", help="Calculate or verify a draft work_item.v1 digest offline."
    )
    digest_cmd.add_argument("--file", type=Path, required=True)
    digest_cmd.add_argument(
        "--expect-sha256", help="Require an independently reviewed definition digest."
    )
    digest_cmd.add_argument("--json", action="store_true", default=True)

    brief_cmd = sub.add_parser("brief", help="Project one offline task or handover delta.")
    brief_cmd.add_argument("item_id")
    brief_cmd.add_argument(
        "--also",
        action="append",
        metavar="ITEM",
        help="Include another distinct item from the same pinned private plan. "
        "Repeat in the order needed. The byte limit covers all cards together.",
    )
    source = brief_cmd.add_mutually_exclusive_group(required=True)
    source.add_argument("--bundle")
    source.add_argument("--plan", type=Path, help="Read a saved private plan by file digest.")
    brief_cmd.add_argument("--expect-sha256", help="Required with --plan only.")
    brief_cmd.add_argument("--external", action="store_true", help="Return only a held receipt.")
    brief_cmd.add_argument(
        "--compact-dependencies",
        action="store_true",
        help="Allow sparse dependency updates with --plan and --previous.",
    )
    brief_cmd.add_argument("--previous", type=Path, help="Prior full JSON snapshot.")
    brief_cmd.add_argument(
        "--digest-only",
        action="store_true",
        help="Use --plan and --expect-sha256 to check the snapshot digest. "
        "Returns the item ID and plan pin. Omit --previous, --compact-dependencies, "
        "--graph-dir and --external.",
    )
    brief_cmd.add_argument("--max-bytes", type=int, default=8192)
    brief_cmd.add_argument("--graph-dir", type=Path, help="New private retrieval graph directory.")
    brief_cmd.add_argument("--catalogue", type=Path)
    brief_cmd.add_argument("--catalogue-digest", default="")
    brief_cmd.add_argument("--runtime", default="")
    brief_cmd.add_argument("--json", action="store_true", default=True)

    why_cmd = sub.add_parser("why", help="Explain CPM-Submodular-WSJF band and score.")
    why_cmd.add_argument("item_id", help="Work-item identifier.")
    why_cmd.add_argument("--bundle", required=True, help="JSON work bundle path.")
    why_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    mc_cmd = sub.add_parser(
        "model-check",
        help="Run exhaustive 1:1 Python BFS mirror of UWGExecution.tla.",
    )
    mc_cmd.add_argument("--disable-guard", default="none", help="Optional guard to disable.")
    mc_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    imp_cmd = sub.add_parser("import-scan", help="Run read-only D08 import and discrepancy scan.")
    imp_cmd.add_argument("--namespace", required=True, help="Target UWG namespace code.")
    imp_cmd.add_argument(
        "--expect-changeset", help="Refuse a draft different from the reviewed ID."
    )
    imp_cmd.add_argument(
        "--receipt-only", action="store_true", help="Emit only a JSON digest and draft counts."
    )
    imp_cmd.add_argument(
        "--expect-report-sha256",
        help="Require the reviewed full JSON digest. Implies --receipt-only.",
    )
    imp_cmd.add_argument(
        "--evidence-file",
        action="append",
        default=[],
        help="Hash an opaque supporting file under --source-root (repeatable).",
    )
    imp_cmd.add_argument("--source-root", help="Keep stable relative paths beneath this directory.")
    imp_cmd.add_argument(
        "--planning-file", action="append", default=[], help="Planning Markdown or task TSV."
    )
    imp_cmd.add_argument("--untracked-todo", action="append", default=[], help="Untracked TODO.")
    imp_cmd.add_argument("--sqlite-db", default=None, help="Optional SQLite DB (read-only).")
    imp_cmd.add_argument(
        "--scratch-root",
        default=None,
        help="Explicit allowlisted non-root scratch directory required when --sqlite-db is set.",
    )
    imp_cmd.add_argument(
        "--allowed-scratch-root",
        action="append",
        default=[],
        help=(
            "Configured allowed non-root scratch volume "
            "(repeatable; or ORDINANTIA_ALLOWED_SCRATCH_ROOTS)."
        ),
    )
    imp_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    scan_cmd = sub.add_parser("scan-evidence", help="Run R41 candidate-only evidence scanner.")
    scan_cmd.add_argument("--root", default=".", help="Repository root to scan.")
    scan_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    gen_cmd = sub.add_parser("generate-surfaces", help="Generate COMPLIANCE/PRACTICES/AGENTS.")
    gen_cmd.add_argument("--profile", required=True, help="JSON repository profile path.")
    gen_cmd.add_argument("--output-dir", required=True, help="Target directory for generated docs.")
    gen_cmd.add_argument(
        "--internal-preview",
        action="store_true",
        default=False,
        help="Emit marked internal preview outputs for an incomplete repository.",
    )
    gen_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    p12_cmd = sub.add_parser(
        "generate-profile-aggregate",
        help="Generate the GitHub profile aggregate (JSON and 5-locale Markdown).",
    )
    p12_cmd.add_argument(
        "--profile",
        action="append",
        default=[],
        help="Per-repository JSON profile path (repeatable).",
    )
    p12_cmd.add_argument(
        "--manifest",
        default=None,
        help="Optional JSON manifest with 'profiles' list and 'total_public_repositories'.",
    )
    p12_cmd.add_argument(
        "--total-public-repositories",
        type=int,
        default=None,
        help="Optional denominator M of public repositories in the ecosystem.",
    )
    p12_cmd.add_argument(
        "--ecosystem-standards-url",
        default="https://anulum.li/standards/",
        help="Canonical URL of the ecosystem standards overview page.",
    )
    p12_cmd.add_argument(
        "--locale",
        default="en",
        help="Primary Markdown locale (en, de, sk, zh, ja).",
    )
    p12_cmd.add_argument("--output-dir", required=True, help="Target directory for P12 artefacts.")
    p12_cmd.add_argument(
        "--internal-preview",
        action="store_true",
        default=False,
        help="Emit marked internal preview outputs (for 0-of-M state).",
    )
    p12_cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")


def add_synapse_parsers(
    subparsers: _ParserGroup,
) -> argparse.ArgumentParser:
    """Register the ``synapse work`` plugin subcommand without importing Synapse."""
    work_parser = subparsers.add_parser(
        "work",
        help="Unified Work Graph offline planning, validation and provenance commands.",
    )
    build_work_subcommands(work_parser)
    work_parser.set_defaults(func=lambda args: _run_work_namespace(args, stream=sys.stdout))
    return work_parser


def build_parser() -> argparse.ArgumentParser:
    """Build the standalone ``ordinantia`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="ordinantia",
        description="Unified Work Graph schemas, registries and offline validator.",
    )
    build_work_subcommands(parser)
    return parser


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the standalone ``ordinantia`` CLI."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return 0 if code in (0, None) else 4
    stream = sys.stdout if stdout is None else stdout
    return _run_work_namespace(args, stream=stream)


if __name__ == "__main__":
    raise SystemExit(main())

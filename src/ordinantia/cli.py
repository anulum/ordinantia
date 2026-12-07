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
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from ordinantia import __version__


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


def _offline_validate(root: Path) -> tuple[int, dict[str, object]]:
    """Run offline structural checks on a local work directory."""
    resolved = root.resolve()
    exists = resolved.is_dir()
    issues: list[dict[str, str]] = []
    if not exists:
        issues.append({"rule": "VAL-00", "detail": "root directory does not exist"})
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


def _emit(payload: dict[str, object], *, as_json: bool, stream: TextIO) -> None:
    """Write structured JSON or concise plain text to ``stream``."""
    if as_json:
        stream.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    else:
        stream.write(f"ordinantia {payload['command']} ({payload['mode']}): {payload['status']}\n")


def _run_work_namespace(args: argparse.Namespace, *, stream: TextIO) -> int:
    """Execute one parsed ``status`` or ``validate`` subcommand."""
    subcmd = getattr(args, "work_command", None)
    if subcmd == "status":
        code, payload = _offline_status(Path(args.root))
    elif subcmd == "validate":
        code, payload = _offline_validate(Path(args.root))
    else:
        return 4
    _emit(payload, as_json=bool(args.json), stream=stream)
    return code


def build_work_subcommands(parser: argparse.ArgumentParser) -> None:
    """Attach ``status`` and ``validate`` subcommands to ``parser``."""
    sub = parser.add_subparsers(dest="work_command")
    for name, help_text in (
        ("status", "Inspect local work-graph state offline."),
        ("validate", "Validate local work-graph definitions offline."),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument(
            "--offline",
            action="store_true",
            default=True,
            help="Run without contacting a live hub (default in Phase 1).",
        )
        cmd.add_argument("--root", default=".", help="Work directory or repository root.")
        cmd.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")


def add_synapse_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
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
    parser.add_argument("--version", action="version", version=f"ordinantia {__version__}")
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


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — designated landing authority
"""Reserve one verified candidate for a designated lander. No Git writes."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from dulwich.repo import Repo

from . import leases
from .history import HistoryPin, history_available, inspect_history, valid_oid
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Outcome, Request
from .seats import SeatBinding, SeatGate


@dataclass(frozen=True)
class Target:
    """One repository in the verified candidate, without a caller-provided path."""

    repository: str
    base: str
    tree: str


@dataclass(frozen=True)
class Permit:
    """Host decision from OWNERS and the complete retained candidate manifest.

    The resolver authenticates the named seat for every repository and checks
    the retained bundle against its digest. A reservation authorises no Git
    write, release, deployment or external publication.
    """

    seat: str
    item: str
    definition_sha256: str
    candidate_bundle_sha256: str
    review_record_sha256: str
    required_disposition: str
    targets: tuple[Target, ...]
    expires: datetime


type Policy = Callable[[sqlite3.Connection, SeatBinding, str], Permit | None]


def _manifest(permit: Permit) -> dict[str, object]:
    targets: dict[str, object] = {}
    names: set[str] = set()
    for target in permit.targets:
        name = target.repository
        if (
            not name
            or name.strip() != name
            or not name.isprintable()
            or name.casefold() in names
            or not valid_oid(target.base)
            or not valid_oid(target.tree)
            or len(target.base) != len(target.tree)
        ):
            raise ValueError("invalid landing target")
        names.add(name.casefold())
        targets[name] = {"base": target.base, "tree": target.tree}
    if not targets:
        raise ValueError("empty landing manifest")
    return targets


def claim(db: sqlite3.Connection, req: Request, gate: SeatGate, policy: Policy | None) -> Outcome:
    """Reserve all repositories atomically while keeping the item verified."""
    permit = policy(db, gate.binding, req.subject) if policy else None
    if permit is None or permit.seat != req.caller or permit.item != req.subject:
        raise PermissionError("designated lander required")
    if req.params != {
        "definition_sha256": permit.definition_sha256,
        "candidate_bundle_sha256": permit.candidate_bundle_sha256,
        "review_record_sha256": permit.review_record_sha256,
    }:
        raise ValueError("expected approved landing digests")
    if permit.required_disposition not in ("verified_exact", "verified_qualified"):
        raise PermissionError("final review required")
    targets = _manifest(permit)
    gate.admit(db, req)
    row = db.execute(
        "SELECT v.grant_epoch FROM uwg_items i JOIN uwg_verifications v USING(item_id) "
        "JOIN uwg_review_grants r USING(item_id,grant_epoch) "
        "WHERE i.namespace=? AND i.item_id=? AND i.state='verified' "
        "AND i.definition_sha256=? AND r.definition_sha256=i.definition_sha256 "
        "AND r.candidate_bundle_sha256=? AND v.review_record_sha256=? AND v.disposition=? "
        "AND v.grant_epoch=(SELECT MAX(grant_epoch) FROM uwg_review_grants "
        "WHERE item_id=i.item_id) "
        "AND NOT EXISTS (SELECT 1 FROM uwg_landing_grants g WHERE g.item_id=i.item_id "
        "AND g.review_epoch=v.grant_epoch AND g.targets_jcs<>?) "
        "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=i.item_id) "
        "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=i.item_id)",
        (
            req.namespace,
            req.subject,
            permit.definition_sha256,
            permit.candidate_bundle_sha256,
            permit.review_record_sha256,
            permit.required_disposition,
            canonicalise_jcs(targets),
        ),
    ).fetchone()
    if row is None:
        raise PermissionError("landing unavailable")
    lease = leases.Lease(
        req.subject, "exec", req.caller, gate.binding.vendor, "land", permit.expires
    )
    epoch = leases.grant(db, lease, gate.clock())
    db.execute(
        "INSERT INTO uwg_landing_grants(item_id,grant_epoch,review_epoch,targets_jcs) "
        "VALUES (?,?,?,?)",
        (req.subject, epoch, row[0], canonicalise_jcs(targets)),
    )
    data = {"targets_sha256": jcs_sha256(targets), **req.params}
    return Outcome(
        epoch,
        data,
        {
            "item": req.subject,
            "epoch": epoch,
            "targets_sha256": data["targets_sha256"],
            "expires": permit.expires.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        },
    )


@dataclass(frozen=True)
class Inspection:
    """Host-pinned checkout and, for a stand-in, its separate approved history."""

    canonical: HistoryPin
    stand_in: HistoryPin | None = None


type SignatureCheck = Callable[[str, HistoryPin], bool]


# UWG v0.4 puts this unkeyed line immediately after the last field.
_AUTHORSHIP = "Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)"
_UWG_FIELDS = re.compile(
    r"(?:Work-Item: [A-Z]{2,8}-[1-9][0-9]*(?:/[A-Za-z0-9._-]+)?\n)*"
    r"(?:Hooks-Verified: pre-commit sha256:[0-9a-f]{16}\n)?"
    r"Seat: [A-Za-z0-9][A-Za-z0-9_.]{0,31}"
)
_SHARED_KEY = re.compile(r"(?im)^[ \t]*(?:work-item|hooks-verified|seat)[ \t]*:")


def _receipt_trailers(message: str) -> list[str]:
    """Copy a complete final paragraph without interpreting local fields as shared keys."""
    parts = re.split(r"\n[ \t]*\n", message.replace("\r\n", "\n").rstrip("\n"))
    if len(parts) < 2:
        return []
    lines = parts[-1].split("\n")
    signed_off = lines[-1] == _AUTHORSHIP
    fields = lines[:-1] if signed_off else lines
    if not all(re.fullmatch(r"[A-Za-z0-9-]+: [^\r\n]+", line) for line in fields):
        return []
    if not signed_off:
        return fields  # Ordinary key/value paragraphs predate the authorship convention.
    if not fields or not fields[-1].startswith("Seat: "):
        return []
    if any(_SHARED_KEY.search(p) or _AUTHORSHIP in p.split("\n") for p in parts[:-1]):
        return []
    # Validate only the shared subsequence. Seat policy belongs to the commit gate.
    shared = "\n".join(line for line in fields if _SHARED_KEY.match(line))
    return fields if _UWG_FIELDS.fullmatch(shared) else []


def _inspect_one(target: Target, source: Inspection, check: SignatureCheck) -> dict[str, object]:
    pin = source.canonical
    observed = inspect_history(pin, target.tree)
    if pin.measured == pin.base or observed is None:
        raise PermissionError("incomplete or changed landing history")
    base_tree, raw_message = observed
    message = raw_message.decode("utf-8")
    if source.stand_in is None:
        if target.base != pin.base:
            raise PermissionError("unapproved canonical base")
    elif source.stand_in.measured != target.base or not history_available(
        source.stand_in, base_tree
    ):
        raise PermissionError("stand-in base tree mismatch")
    if check(target.repository, pin) is not True:
        raise PermissionError("unverified landing signature")
    return {
        "repository": target.repository,
        "commit": pin.measured,
        "tree": target.tree,
        "base": target.base,
        "canonical_base": pin.base,
        "base_tree": base_tree,
        "trailers": _receipt_trailers(message),
        "commit_signature": {"verified": True},
    }


def inspect_work(
    permit: Permit, sources: dict[str, Inspection], check: SignatureCheck
) -> list[dict[str, object]]:
    """Produce receipt work rows only for the entire host-approved repository set.

    The host checks the signature and signing authority for the exact measured
    commit. No repository path or revision is taken from an RPC. A changed
    checkout invalidates the entire observation, including earlier rows.
    """
    if sources.keys() != _manifest(permit).keys():
        raise PermissionError("incomplete repository set")
    paths = {entry.canonical.repository.resolve() for entry in sources.values()}
    if len(paths) != len(sources):
        raise PermissionError("duplicate landing checkout")
    rows = [
        _inspect_one(t, sources[t.repository], check)
        for t in sorted(permit.targets, key=lambda t: t.repository)
    ]
    for source in sources.values():
        with Repo(source.canonical.repository) as repo:
            if repo.head().decode("ascii") != source.canonical.measured:
                raise PermissionError("checkout changed during inspection")
    return rows

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — paired offline release verification
"""Check two exact distributions under a single revocable host decision."""

from __future__ import annotations

import hashlib
import io
import re
import tomllib
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from email.parser import BytesParser

from ordinantia.admission import Document
from ordinantia.conformance import ReleaseDecision, ReleaseVerifier, release_object
from ordinantia.crypto import parse_utc_timestamp
from ordinantia.jcs import jcs_sha256


@dataclass(frozen=True)
class DistributionPin:
    """Independent host selection of a release and the corresponding build evidence."""

    release: ReleaseDecision
    manifest_sha256: str
    wheel_sha256: str


@dataclass(frozen=True)
class PairDecision:
    """Select an exact public dependency and its private consumer."""

    provider: DistributionPin
    consumer: DistributionPin
    extra: str
    test_group: str
    consumer_lock_sha256: str


@dataclass(frozen=True)
class Candidate:
    """Supply public trust evidence and immutable bytes from one build."""

    root: Document
    chain: Sequence[Document]
    revocations: Document
    envelope: bytes
    manifest: bytes
    wheel: bytes
    surfaces: Mapping[str, bytes]
    lock: bytes = b""


@dataclass(frozen=True)
class _Package:
    name: str
    version: str
    requirements: tuple[str, ...]


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _package(wheel: bytes, predicate: Document) -> _Package:
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        (info,) = [
            entry for entry in archive.infolist() if entry.filename.endswith(".dist-info/METADATA")
        ]
        if info.file_size > 4_194_304:
            raise ValueError("oversized distribution metadata")
        metadata = BytesParser().parsebytes(archive.read(info), headersonly=True)
    (name,) = metadata.get_all("Name", [])
    (version,) = metadata.get_all("Version", [])
    (expression,) = metadata.get_all("License-Expression", [])
    if (name, version, expression) != (
        predicate.get("project"),
        predicate.get("version"),
        predicate.get("license"),
    ):
        raise ValueError("distribution does not match statement")
    if metadata.defects or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
        raise ValueError("noncanonical distribution metadata")
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+){2}", version):
        raise ValueError("expected a three-part release version")
    return _Package(name, version, tuple(metadata.get_all("Requires-Dist", [])))


def _check_surfaces(subjects: object, surfaces: Mapping[str, bytes]) -> None:
    names = {
        "COMPLIANCE.md",
        "PRACTICES.md",
        "README.md",
        "discoverability.json",
        "software.jsonld",
    }
    if not isinstance(subjects, list) or len(subjects) != len(names) or set(surfaces) != names:
        raise ValueError("incomplete release surfaces")
    for item in subjects:
        if not isinstance(item, dict):
            raise ValueError("invalid release surface")
        name = item.get("name")
        if (
            not isinstance(name, str)
            or name not in names
            or item.get("digest") != {"sha256": _digest(surfaces[name])}
        ):
            raise ValueError("inconsistent release surface")
        names.remove(name)


type Renderer = Callable[[ReleaseDecision], Mapping[str, bytes]]


def _check_member(
    candidate: Candidate, pin: DistributionPin, visibility: str, render: Renderer | None
) -> tuple[_Package, dict[str, bytes], object]:
    if (_digest(candidate.manifest), _digest(candidate.wheel)) != (
        pin.manifest_sha256,
        pin.wheel_sha256,
    ):
        raise ValueError("unexpected build inputs")
    verify = ReleaseVerifier(
        candidate.root, candidate.chain, candidate.revocations, lambda: pin.release
    )
    _, payload = verify(candidate.envelope)
    statement = release_object(payload)
    predicate = statement["predicate"]
    if not isinstance(predicate, dict) or predicate.get("visibility") != visibility:
        raise ValueError("wrong release audience")
    surfaces = dict(candidate.surfaces)
    _check_surfaces(statement.get("subject"), surfaces)
    if render is not None:
        expected = dict(render(pin.release))
        if expected != {**surfaces, "conformance.intoto.json": payload}:
            raise ValueError("regenerated release evidence differs")
    package = _package(candidate.wheel, predicate)
    project = tomllib.loads(candidate.manifest.decode())["project"]
    if (project["name"], project["version"], project["license"]) != (
        package.name,
        package.version,
        predicate.get("license"),
    ):
        raise ValueError("manifest and wheel disagree")
    return package, surfaces, predicate.get("files")


def _check_committed_inputs(
    files: object, pin: DistributionPin, lock_digest: str | None = None
) -> None:
    """Compare signed source evidence with the independently checked host pins."""
    if not isinstance(files, dict) or files.get("pyproject.toml") != pin.manifest_sha256:
        raise ValueError("missing or inconsistent committed manifest")
    if lock_digest is not None and files.get("pylock.toml") != lock_digest:
        raise ValueError("missing or inconsistent committed consumer lock")


def _pins(requirements: Sequence[str], name: str) -> list[str]:
    found = []
    for requirement in requirements:
        token = re.match(r"\s*([A-Za-z0-9_.-]+)", requirement)
        if token and re.sub(r"[-_.]+", "-", token[1]).lower() == name:
            found.append(requirement)
    return sorted(found)


def _dependencies(
    provider: _Package, consumer: _Package, manifest: bytes, decision: PairDecision
) -> None:
    name = provider.name
    base = f"{name}=={provider.version}"
    extra = decision.extra
    optional = f"{name}[{extra}]=={provider.version}"
    data = tomllib.loads(manifest.decode())
    project = data["project"]
    if _pins(project["dependencies"], name) != [base]:
        raise ValueError("runtime pin mismatch")
    if _pins(project["optional-dependencies"][extra], name) != [optional]:
        raise ValueError("optional pin mismatch")
    if _pins(data["dependency-groups"][decision.test_group], name) != [base]:
        raise ValueError("test pin mismatch")
    if _pins(consumer.requirements, name) != sorted([base, f'{optional}; extra == "{extra}"']):
        raise ValueError("wheel pin mismatch")


def _check_lock(provider: _Package, lock: bytes, decision: PairDecision) -> None:
    if _digest(lock) != decision.consumer_lock_sha256:
        raise ValueError("unexpected consumer lock")
    packages = tomllib.loads(lock.decode())["packages"]
    (entry,) = [
        item for item in packages if re.sub(r"[-_.]+", "-", item["name"]).lower() == provider.name
    ]
    (wheel,) = entry["wheels"]
    if (
        entry["version"] != provider.version
        or wheel["hashes"]["sha256"] != decision.provider.wheel_sha256
    ):
        raise ValueError("locked provider mismatch")
    if set(entry) - {"name", "version", "wheels"}:
        raise ValueError("expected unconditional wheel-only provider")


_IDENTIFIER = r"[a-z][a-z0-9-]*"
_CAPABILITY_FIELDS = {
    "capability_id",
    "owner",
    "mode",
    "status",
    "surfaces",
    "promotion_gate",
    "released_core_version",
    "required_core_symbols",
}


def _canonical_names(names: object, pattern: str) -> bool:
    return (
        isinstance(names, list)
        and bool(names)
        and all(isinstance(name, str) and re.fullmatch(pattern, name) for name in names)
        and names == sorted(set(names))
    )


def _check_capability(row: dict[str, object], version: str) -> None:
    symbols = row["required_core_symbols"]
    if not isinstance(symbols, dict) or list(symbols) != sorted(symbols):
        raise ValueError("invalid capability symbol map")
    for module, names in symbols.items():
        if not re.fullmatch(
            r"synapse_channel(?:\.[A-Za-z_][A-Za-z0-9_]*)+", module
        ) or not _canonical_names(names, r"[A-Za-z_][A-Za-z0-9_]*"):
            raise ValueError("invalid capability symbols")
    gate = row["promotion_gate"]
    owner, status = row["owner"], row["status"]
    released = row["released_core_version"]
    if gate == "installed-core":
        if owner not in ("core", "shared") or not symbols:
            raise ValueError("invalid installed capability ownership or symbols")
        if (status, released) not in (("supported", version), ("pending-core-release", None)):
            raise ValueError("capability release mismatch")
    elif (
        (gate, owner, status)
        not in (("fleet-source", "fleet", "supported"), ("core-ownership", "core", "core-owned"))
        or released is not None
        or symbols
    ):
        raise ValueError("invalid capability promotion evidence")


def _check_capabilities(rows: object, version: str) -> None:
    if not isinstance(rows, list) or not rows:
        raise ValueError("missing capability declarations")
    ids = []
    for row in rows:
        if not isinstance(row, dict) or row.keys() != _CAPABILITY_FIELDS:
            raise ValueError("invalid capability fields")
        if row["mode"] not in ("consume", "operate", "preserve") or not _canonical_names(
            row["surfaces"], _IDENTIFIER
        ):
            raise ValueError("invalid capability mode or surfaces")
        _check_capability(row, version)
        ids.append(row["capability_id"])
    if not _canonical_names(ids, _IDENTIFIER):
        raise ValueError("invalid capability identifiers")


def _compatibility(provider: _Package, consumer: _Package, wheel: bytes) -> None:
    """Check the Fleet v3 compatibility record actually packaged in the wheel."""
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        (info,) = [
            entry
            for entry in archive.infolist()
            if entry.filename == "synapse_fleet/core_compatibility.json"
        ]
        if info.file_size > 1048576:
            raise ValueError("oversized compatibility record")
        contract = release_object(archive.read(info))
    window = contract.get("test_window")
    if (
        contract.get("schema_version") != "synapse-fleet.core-compatibility.v3"
        or contract.get("fleet_version") != consumer.version
        or contract.get("product_core")
        != {"version": provider.version, "requirement": f"{provider.name}=={provider.version}"}
        or not isinstance(window, dict)
        or window.get("current") != provider.version
    ):
        raise ValueError("packaged compatibility mismatch")
    _check_capabilities(contract.get("capability_support"), provider.version)


def verify_pair(
    provider: Candidate, consumer: Candidate, *, current: Callable[[], PairDecision | None]
) -> PairDecision:
    """Check one cohort and withhold both results if any evidence or authorisation changes."""
    return _verify_pair(provider, consumer, current, None)


def verify_rendered_pair(
    provider: Candidate,
    consumer: Candidate,
    *,
    current: Callable[[], PairDecision | None],
    render: Renderer | None,
) -> PairDecision:
    """Compare both authenticated releases with fresh host output under one decision.

    A host that has no renderer is refused; it never falls back to an unrendered check.
    """
    if render is None or not callable(render):
        raise ValueError("independent renderer required")
    return _verify_pair(provider, consumer, current, render)


def _verify_pair(
    provider: Candidate,
    consumer: Candidate,
    current: Callable[[], PairDecision | None],
    render: Renderer | None,
) -> PairDecision:
    decision = current()
    if (
        decision is None
        or decision.provider.release.repository == decision.consumer.release.repository
    ):
        raise ValueError("distinct release decisions required")
    public, public_files, public_inputs = _check_member(
        provider, decision.provider, "public", render
    )
    private, private_files, private_inputs = _check_member(
        consumer, decision.consumer, "private", render
    )
    if public.name == private.name:
        raise ValueError("distinct distributions required")
    _dependencies(public, private, consumer.manifest, decision)
    _check_lock(public, consumer.lock, decision)
    _compatibility(public, private, consumer.wheel)
    _check_committed_inputs(public_inputs, decision.provider)
    _check_committed_inputs(private_inputs, decision.consumer, decision.consumer_lock_sha256)
    expires = min(
        parse_utc_timestamp(pin.release.expires_utc)
        for pin in (decision.provider, decision.consumer)
    )
    if current() != decision or datetime.now(UTC) >= expires:
        raise ValueError("pair decision changed")
    if dict(provider.surfaces) != public_files or dict(consumer.surfaces) != private_files:
        raise ValueError("release surfaces changed during verification")
    for candidate, pin in ((provider, decision.provider), (consumer, decision.consumer)):
        if (jcs_sha256(candidate.root), jcs_sha256(candidate.revocations)) != (
            pin.release.root_digest,
            pin.release.revocations_digest,
        ):
            raise ValueError("pair trust state changed")
    return decision

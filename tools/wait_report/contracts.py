# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — bounded inputs for the offline comparison
"""Keep approval of the inputs outside the documents being inspected."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from typing import cast

from ordinantia.condition_dsl import ConditionExpression
from ordinantia.jcs import IJSON_MAX_INTEGER, rigor_canonical_digest
from ordinantia.journal import Document
from ordinantia.records import decode_record
from ordinantia.validator import checked_condition

# The first four kinds have readers. The rest have no production fact producer here.
LEAVES: dict[str, tuple[str, str | bool]] = {
    "WORK": ("work.ready", True),
    "READ": ("record.sealed.review", True),
    "DATA": ("record.sealed.packet", True),
    "TREE": ("lease.state", "free"),
    "GATE": ("checks.passed", True),
    "REL": ("release.available", True),
    "TIME": ("time.elapsed", True),
    "CAP": ("capacity.available", True),
    "OWNER": ("record.owner-decision.approved", True),
    "PEER": ("peer.selected", True),
}
ROLES = {"fact", "independent", "owner", "delegated"}
NAMED_ROLES = {"READ": "independent", "OWNER": "owner", "PEER": "delegated"}
LIMIT = 4 * 1024 * 1024


def require(ok: bool, reason: str) -> None:
    """Stop on a contract error without reflecting the input."""
    if not ok:
        raise ValueError(reason)


def exact(value: object, names: str) -> Document:
    """Use closed records throughout, including nested records."""
    require(isinstance(value, dict) and value.keys() == set(names.split()), "fields")
    return cast(Document, value)


def rows(value: object, limit: int = 256) -> list[object]:
    """Check an array before walking any children."""
    require(isinstance(value, list) and len(value) <= limit, "array")
    return cast(list[object], value)


def natural(value: object, minimum: int = 0) -> int:
    """Reject booleans, numeric strings and numbers outside the exact integer range."""
    require(type(value) is int and minimum <= value <= IJSON_MAX_INTEGER, "integer")
    return cast(int, value)


def string(value: object, pattern: str = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}") -> str:
    """Check an identifier without interpreting it as a filename."""
    require(isinstance(value, str) and re.fullmatch(pattern, value) is not None, "identifier")
    return cast(str, value)


def digest(value: object) -> str:
    """Check the full digest."""
    return string(value, "[0-9a-f]{64}")


def utc(value: object) -> datetime:
    """Keep microseconds exact and refuse local times or implicit conversions."""
    return datetime.fromisoformat(
        string(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
    )


def verify_bytes(raw: bytes, pin: str, limit: int = LIMIT) -> None:
    """Bind immutable, bounded input bytes to an independent host receipt."""
    require(
        type(raw) is bytes
        and type(pin) is str
        and len(raw) <= limit
        and sha256(raw).hexdigest() == pin,
        "document pin or size",
    )


def document(raw: bytes, fields: str, pin: str, limit: int = LIMIT) -> Document:
    """Verify an independent byte pin and parse bounded UTF-8 with unique keys."""
    verify_bytes(raw, pin, limit)
    try:
        parsed = decode_record(raw.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise ValueError("invalid document") from error
    return exact(parsed, fields)


@dataclass(frozen=True)
class Window:
    """Half-open validity, or a single instant if the end is null."""

    start: datetime
    end: datetime | None

    @classmethod
    def read(cls, data: Document) -> Window:
        """Refuse empty intervals."""
        start = utc(data["from"])
        end = None if data["until"] is None else utc(data["until"])
        require(end is None or start < end, "empty interval")
        return cls(start, end)

    def covers(self, at: datetime) -> bool:
        """Check the proposed answer instant, never the wall clock."""
        return at == self.start if self.end is None else self.start <= at < self.end


def operand(kind: str, role: str) -> tuple[str, str | bool]:
    """Separate availability from a delegated selection before building a condition."""
    if kind == "PEER" and role == "fact":
        return "peer.available", True
    require(kind in LEAVES and role in ROLES and NAMED_ROLES.get(kind, role) == role, "kind")
    return LEAVES[kind]


def condition(kind: str, item: str, scope: str, role: str) -> Document:
    """Build the least condition for an observation of this kind and scope."""
    key, expected = operand(kind, role)
    return ConditionExpression.build(
        "all",
        children=tuple(
            ConditionExpression.build("eq", reference=ref, value=value)
            for ref, value in (
                ("binding.item", item),
                ("binding.scope_sha256", scope),
                (key, expected),
            )
        ),
    ).to_dict()


@dataclass(frozen=True)
class Wait:
    """One approved link to a producer, with its requested evidence and decision."""

    name: str
    revision: int
    kind: str
    subject: str
    source: str
    scope: str
    role: str
    author: str
    authority: str | None
    window: Window
    target: Document
    expression: ConditionExpression
    key: str

    @classmethod
    def read(cls, raw: object, context: Document) -> Wait:
        """Bind a wait to one consumer revision, epoch, phase and policy."""
        data = exact(
            raw,
            "id revision kind subject source scope role author authority "
            "from until target condition",
        )
        kind, role = string(data["kind"]), string(data["role"])
        leaf, _ = operand(kind, role)
        author = seat(data["author"])
        authority = None if data["authority"] is None else seat(data["authority"])
        require((role == "fact") == (authority is None), "authority")
        require(role != "independent" or author != authority, "independence")
        scope, item = digest(data["scope"]), string(context["item"])
        expr = checked_condition(
            {"condition": data["condition"], "spec": {"scope_sha256": scope}}, item
        )
        required = {"binding.item", "binding.scope_sha256", leaf}
        require(expr.references == required, "unbound reference")
        target = data["target"]
        require(isinstance(target, dict), "target")
        return cls(
            string(data["id"]),
            natural(data["revision"], 1),
            kind,
            string(data["subject"]),
            string(data["source"]),
            scope,
            role,
            author,
            authority,
            Window.read(data),
            cast(Document, target),
            expr,
            rigor_canonical_digest([context, data]),
        )


def seat(value: object) -> str:
    """Bind a seat to its full project-qualified identity."""
    return string(value, r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


@dataclass(frozen=True)
class Fact:
    """An inert value with independent obstacles and references to verified evidence."""

    state: str
    value: object
    reasons: tuple[str, ...] = ()
    receipts: tuple[str, ...] = ()
    next_at: datetime | None = None

    @classmethod
    def missing(cls, reason: str) -> Fact:
        """Do not turn missing evidence into an assertion of absence."""
        return cls("unknown", None, (reason,))


def observation(value: object, wait: Wait) -> Document:
    """Validate a source export against the full approved link."""
    data = exact(value, "wait source position supersedes observed from until state proof")
    require(data["wait"] == wait.key and data["source"] == wait.source, "source binding")
    natural(data["position"], 1)
    if data["supersedes"] is not None:
        digest(data["supersedes"])
    utc(data["observed"])
    Window.read(data)
    require(string(data["state"]) in {"known", "absent", "unknown"}, "state")
    require((data["proof"] is not None) == (data["state"] == "known"), "proof state")
    return data


@dataclass(frozen=True)
class Plan:
    """An approved, versioned selection for one phase and one definition."""

    pin: str
    context: Document
    waits: dict[str, Wait]

    @classmethod
    def read(cls, raw: bytes, pin: str) -> Plan:
        """Validate the complete manifest before reading any observations."""
        context = document(raw, "version graph heads policy item definition epoch phase waits", pin)
        require(context["version"] == "waits.v1", "plan version")
        require(context["phase"] in ("build", "land"), "phase")
        digest(context["policy"])
        natural(context["epoch"])
        waits: dict[str, Wait] = {}
        links: set[tuple[str, str, str]] = set()
        for value in rows(context.pop("waits")):
            wait = Wait.read(value, context)
            link = wait.kind, wait.subject, wait.scope
            require(wait.name not in waits and link not in links, "ambiguous wait")
            links.add(link)
            waits[wait.name] = wait
        require(bool(waits), "empty plan")
        return cls(pin, context, waits)


@dataclass(frozen=True)
class Cut:
    """A producer-certified capture, including coverage and the decision roster."""

    pin: str
    at: datetime
    clock: int
    policy: str
    facts: dict[str, Document]
    decisions: dict[str, list[Document]]

    @classmethod
    def read(cls, raw: bytes, pin: str, plan: Plan) -> Cut:
        """Check the source revision and reject observations for any other request."""
        data = document(raw, "version plan at clock policy observations decisions", pin)
        require(data["version"] == "capture.v1" and data["plan"] == plan.pin, "capture pin")
        policy = string(data["policy"])
        require(policy in {"ready", "blocked", "held", "unknown"}, "policy")
        keys = {w.key: w for w in plan.waits.values()}
        facts: dict[str, Document] = {}
        for value in rows(data["observations"]):
            key = _binding(value, keys)
            require(key not in facts, "conflicting observations")
            facts[key] = observation(value, keys[key])
        decisions: dict[str, list[Document]] = {}
        for value in rows(data["decisions"], 1024):
            key = _binding(value, keys)
            record = exact(
                value, "wait issuer role position receipt observed from until outcome supersedes"
            )
            seat(record["issuer"])
            require(string(record["role"]) in ROLES | {"author"}, "decision class")
            natural(record["position"], 1)
            digest(record["receipt"])
            if record["supersedes"] is not None:
                digest(record["supersedes"])
            utc(record["observed"])
            Window.read(record)
            require(record["outcome"] in ("approve", "refuse", "revoke", "retire"), "decision")
            decisions.setdefault(key, []).append(record)
        for history in decisions.values():
            history.sort(key=lambda row: natural(row["position"]))
        return cls(pin, utc(data["at"]), natural(data["clock"], 1), policy, facts, decisions)


def _binding(value: object, keys: dict[str, Wait]) -> str:
    """Resolve only a link that was explicitly approved for this graph."""
    require(isinstance(value, dict) and "wait" in value, "missing link")
    key = digest(cast(Document, value)["wait"])
    require(key in keys, "different wait")
    return key

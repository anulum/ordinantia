# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — pure condition evaluation and private comparison
"""Compare two independently captured states without holding a producer connection."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from importlib import import_module
from pathlib import Path
from typing import cast

from ordinantia.history import valid_oid
from ordinantia.jcs import rigor_canonical_digest, rigor_json
from ordinantia.journal import Document

from .archive import Report
from .contracts import (
    Cut,
    Fact,
    Plan,
    Wait,
    Window,
    digest,
    exact,
    natural,
    operand,
    require,
    seat,
    string,
    utc,
    verify_bytes,
)
from .leases import Discontinuity, replay
from .records import read_packet, read_review
from .work import Graph, Publication, read_work

_EVALUATOR = "rigor-foundry-1.1.0+comparison.1"
_ORDER = ("held", "blocked", "unknown", "would_recheck", "retired")


@dataclass(frozen=True)
class Capture:
    """Caller-certified cut and read-only locations, independent of the input plan.

    The producer supplies the pin from its verified receipt. Its current policy
    covers the requested item, epoch and phase. Only the host can map a source
    to a local path or bind a Git verification to a commit and required signer.
    """

    raw: bytes
    pin: str
    roots: Mapping[str, Path] = field(default_factory=dict)
    signatures: Mapping[tuple[str, str], str] = field(default_factory=dict)


@dataclass(frozen=True)
class Reading:
    """Keep lasting evidence separate from its usability at this cut."""

    fact: Fact
    checkpoint: Document | None = None
    gap: bool = False


def _read(
    wait: Wait,
    data: Document,
    plan: Plan,
    capture: Capture,
    at: datetime,
    minimum: str,
    prior: Document | None,
    simulate: bool,
    service: Document,
) -> Reading:
    observed = utc(data["observed"])
    if observed > at or not Window.read(data).covers(at):
        return Reading(Fact.missing("outside_observation"))
    if data["state"] != "known":
        return Reading(Fact(str(data["state"]), None, ("unobserved",)))
    proof = data["proof"]
    if wait.kind == "TREE":
        try:
            fact, mark = replay(wait, proof, at, prior)
        except Discontinuity:
            return Reading(Fact.missing("journal_gap"), gap=True)
        return Reading(fact, mark)
    if wait.kind not in ("WORK", "READ", "DATA"):
        if not simulate:
            return Reading(Fact.missing("manual_source"))
        return Reading(Fact("known", exact(proof, "value")["value"]))
    return _proof(wait, proof, capture, observed, str(plan.context["phase"]), minimum, service)


def _proof(
    wait: Wait,
    proof: object,
    capture: Capture,
    observed: datetime,
    phase: str,
    minimum: str,
    service: Document,
) -> Reading:
    """Use only caller-owned roots for proofs obtained from a published source."""
    root = capture.roots.get(wait.source)
    try:
        if wait.kind == "WORK":
            return Reading(
                read_work(
                    wait,
                    phase,
                    minimum,
                    proof,
                    root,
                    capture.signatures,
                    service,
                    observed,
                )
            )
        if root is None:
            return Reading(Fact.missing("no_source"))
        if wait.kind == "READ":
            return Reading(read_review(wait, proof, root, observed))
        return Reading(read_packet(wait, proof, root, observed))
    except (ValueError, OSError):
        return Reading(Fact.missing("unverified_record"))


def _evaluate(wait: Wait, item: str, fact: Fact) -> str:
    """Use the independent evaluator with explicitly known, absent or unknown facts."""
    require(import_module("rigor_foundry").__version__ == "1.1.0", "evaluator version")
    language = import_module("rigor_foundry.condition_language")
    facts = import_module("rigor_foundry.condition_facts")
    evaluate = import_module("rigor_foundry.condition_evaluation").evaluate_condition_state
    expr = language.ConditionExpression.from_dict(wait.expression.to_dict())
    values = {
        "binding.item": facts.ConditionFact.known(item),
        "binding.scope_sha256": facts.ConditionFact.known(wait.scope),
        operand(wait.kind, wait.role)[0]: facts.ConditionFact.from_dict(
            {"state": fact.state, "value": fact.value}
        ),
    }
    truth = evaluate(expr, values)
    return cast(str, truth.value)


def _consistent(records: list[Document], at: datetime) -> bool:
    """Require one authority to account for every link in a decision history."""
    previous: str | None = None
    position = 0
    seen: set[str] = set()
    observed: datetime | None = None
    for row in records:
        issued = utc(row["observed"])
        if (
            row["supersedes"] != previous
            or natural(row["position"]) <= position
            or issued > at
            or (observed is not None and issued < observed)
            or str(row["receipt"]) in seen
            or row["issuer"] != records[0]["issuer"]
            or row["role"] != records[0]["role"]
        ):
            return False
        observed = issued
        previous = str(row["receipt"])
        seen.add(previous)
        position = natural(row["position"])
    return True


def _decision(wait: Wait, cut: Cut, fact: Fact) -> tuple[str, list[str]]:
    """Give a scoped refusal or withdrawal precedence over an earlier approval."""
    records = cut.decisions.get(wait.key, [])
    pins = [str(r["receipt"]) for r in records]
    if not records:
        if wait.role == "fact":
            return "unneeded", []
        if wait.kind == "READ" and fact.value is True:
            return "reviewed", []
        return "pending", []
    if not _consistent(records, cut.at):
        return "conflict", pins
    current = records[-1]
    if not Window.read(current).covers(cut.at):
        return "expired", pins
    return _outcome(wait, current, fact), pins


def _outcome(wait: Wait, current: Document, fact: Fact) -> str:
    """Check the role and exact issuer of the current decision."""
    if current["outcome"] == "retire":
        if (
            current["issuer"] == wait.author
            and current["role"] == "author"
            and wait.kind != "WORK"
            and wait.role == "fact"
        ):
            return "retired"
        return "unconfirmed"
    if current["role"] != wait.role or current["issuer"] != wait.authority:
        return "unconfirmed"
    if current["outcome"] != "approve":
        return str(current["outcome"])
    if wait.kind == "READ" and (fact.value is not True or current["receipt"] not in fact.receipts):
        return "pending"
    return "approved"


def _boundary(wait: Wait, cut: Cut, fact: Fact) -> str | None:
    """Find the next time any evidence, decision or wait may change."""
    boundaries = [wait.window.start, wait.window.end, fact.next_at]
    if wait.key in cut.facts:
        interval = Window.read(cut.facts[wait.key])
        boundaries.extend([interval.start, interval.end])
    for record in cut.decisions.get(wait.key, []):
        window = Window.read(record)
        boundaries.extend([window.start, window.end])
    next_at = min((t for t in boundaries if t is not None and t > cut.at), default=None)
    return None if next_at is None else next_at.isoformat().replace("+00:00", "Z")


def _result(
    wait: Wait, cut: Cut, fact: Fact, truth: str, issues: set[str], unstable: bool
) -> Document:
    decision, pins = _decision(wait, cut, fact)
    if unstable:
        decision = "changing"
    issues.update(fact.reasons)
    if not wait.window.covers(cut.at):
        issues.add("outside_wait")
    if cut.policy != "ready":
        issues.add("policy_" + cut.policy)
    if truth != "true":
        issues.add("condition_" + truth)
    positive = fact.state == "known" and rigor_json(fact.value) == rigor_json(
        operand(wait.kind, wait.role)[1]
    )
    if not positive:
        issues.add("no_positive_evidence")
    if decision == "retired":
        result = "retired"
    elif decision not in {"approved", "unneeded", "reviewed"} or cut.policy == "held":
        result = "held"
        issues.add("decision_" + decision)
    elif truth == "false" or cut.policy == "blocked" or (fact.state == "known" and not positive):
        result = "blocked"
    elif issues:
        result = "unknown"
    else:
        result = "would_recheck"
    return {
        "id": wait.name,
        "revision": wait.revision,
        "binding": wait.key,
        "kind": wait.kind,
        "truth": truth,
        "decision": decision,
        "disposition": result,
        "reasons": sorted(issues),
        "receipts": sorted({*fact.receipts, *pins}),
        "next_at": _boundary(wait, cut, fact),
    }


def _bindings(plan: Plan, graph: Graph) -> dict[str, str]:
    minima: dict[str, str] = {}
    for wait in plan.waits.values():
        if wait.kind == "WORK":
            require(wait.subject not in minima, "duplicate predecessor")
            minima[wait.subject] = graph.minimum(wait)
        elif wait.kind in {"READ", "DATA"}:
            if wait.kind == "READ":
                exact(wait.target, "project group")
                require(valid_oid(wait.subject), "exact review subject required")
            else:
                exact(wait.target, "producer project group")
                digest(wait.subject)
                seat(wait.target["producer"])
            string(wait.target["group"])
            string(wait.target["project"])
        elif wait.kind == "TREE":
            seat(exact(wait.target, "requester")["requester"])
        else:
            exact(wait.target, "")
    return minima


@dataclass(frozen=True)
class _State:
    cut: Cut
    readings: dict[str, Reading]


def _sample(
    plan: Plan,
    minima: dict[str, str],
    capture: Capture,
    checkpoints: dict[str, Document],
    simulate: bool,
    service: Document,
) -> _State:
    cut = Cut.read(capture.raw, capture.pin, plan)
    result = {}
    for wait in plan.waits.values():
        data = cut.facts.get(wait.key)
        result[wait.key] = (
            Reading(Fact.missing("missing_source"))
            if data is None
            else _read(
                wait,
                data,
                plan,
                capture,
                cut.at,
                minima.get(wait.subject, ""),
                checkpoints.get(wait.key),
                simulate,
                service,
            )
        )
    return _State(cut, result)


@dataclass
class _Checkpoint:
    """Advance a copy of the last committed positions only for a coherent pair."""

    journals: dict[str, Document] = field(default_factory=dict)
    positions: dict[str, Document] = field(default_factory=dict)
    decisions: dict[str, list[str]] = field(default_factory=dict)
    valid: bool = True

    def record(self) -> Document | None:
        if not self.valid:
            return None
        return {"journals": self.journals, "positions": self.positions, "decisions": self.decisions}

    def decision_changed(self, key: str, first: Cut, second: Cut, issues: set[str]) -> bool:
        records = first.decisions.get(key, [])
        history = [rigor_canonical_digest(event) for event in records]
        known = self.decisions.get(key, [])
        if history[: len(known)] != known:
            issues.add("decision_gap")
            self.valid = False
            return True
        if history:
            self.decisions[key] = history
        return first.policy != second.policy or records != second.decisions.get(key, [])

    def observe(self, key: str, first: _State, second: _State) -> Fact:
        reading = first.readings[key]
        data = first.cut.facts.get(key)
        # A nested Boolean and the number one compare equal in Python.
        # Preserve the types in the producer's canonical representation.
        fresh = rigor_canonical_digest(data)
        if (
            first.cut.pin != second.cut.pin
            and fresh != rigor_canonical_digest(second.cut.facts.get(key))
        ) or reading != second.readings[key]:
            self.valid = False
            return Fact.missing("changed_during_read")
        if reading.gap:
            self.valid = False
        if data is not None:
            if not _advanced(self.positions.get(key), data, fresh):
                self.valid = False
                return Fact.missing("revision_gap")
            self.positions[key] = {"position": data["position"], "digest": fresh}
        if reading.checkpoint is not None:
            self.journals[key] = reading.checkpoint
        return reading.fact


def _resume(previous: Report | None, plan: Plan, simulate: bool) -> tuple[_Checkpoint, Document]:
    if previous is None:
        return _Checkpoint(), {}
    data = previous.read()
    require(
        data["plan"] == plan.pin
        and data["simulation"] is simulate
        and data["evaluator"] == _EVALUATOR,
        "new baseline required",
    )
    mark = exact(data["checkpoint"], "journals positions decisions")
    return _Checkpoint(
        cast(dict[str, Document], mark["journals"]),
        cast(dict[str, Document], mark["positions"]),
        cast(dict[str, list[str]], mark["decisions"]),
    ), data


def _clock(first: Cut, second: Cut, prior: Document) -> None:
    require((first.at, first.clock) == (second.at, second.clock), "clock conflict")
    if prior:
        clock, at = natural(prior["clock"]), utc(prior["at"])
        require(
            first.clock >= clock and first.at >= at and (first.clock > clock or first.at == at),
            "clock rollback",
        )


def _advanced(prior: Document | None, fresh: Document, pin: str) -> bool:
    """Check source continuity without confusing a newer observation with a new fact."""
    if prior is None:
        return True
    seq = natural(prior["position"])
    if natural(fresh["position"]) == seq:
        return pin == prior["digest"]
    return natural(fresh["position"]) > seq and fresh["supersedes"] == prior["digest"]


def _summarise(answers: list[Document], missing: list[str], policy: str) -> tuple[str, list[str]]:
    states = {row["disposition"] for row in answers}
    if missing:
        states.add("held" if policy == "held" else "blocked" if policy == "blocked" else "unknown")
    unresolved = [
        str(row["id"]) for row in answers if row["disposition"] not in ("would_recheck", "retired")
    ]
    return next(code for code in _ORDER if code in states), unresolved


class Reader:
    """Refresh proofs on every pass and reuse only validated syntax and pure results."""

    def __init__(self) -> None:
        self._index: dict[str, tuple[str, str]] = {}
        self.evaluations = 0
        self._plan: Plan | None = None

    def _parse(self, raw: bytes, pin: str, indexed: bool) -> Plan:
        """Keep at most one plan, verifying its immutable bytes on every call."""
        cached = self._plan
        if indexed and cached is not None and cached.pin == pin:
            verify_bytes(raw, pin)
            return cached
        return Plan.read(raw, pin)

    def _truth(
        self, wait: Wait, item: str, fact: Fact, simulate: bool, indexed: bool
    ) -> tuple[str, str]:
        fingerprint = rigor_canonical_digest(
            [_EVALUATOR, simulate, wait.key, fact.state, fact.value]
        )
        entry = self._index.get(wait.key) if indexed else None
        if entry is not None and entry[0] == fingerprint:
            return entry
        truth = _evaluate(wait, item, fact)
        self.evaluations += 1
        return fingerprint, truth

    def compare(
        self,
        raw: bytes,
        *,
        plan_sha256: str,
        publication: Publication,
        capture: Callable[[], Capture],
        previous: Report | None = None,
        simulate: bool = False,
        indexed: bool = False,
    ) -> Report:
        """Read twice at one clock revision and return a non-executable comparison.

        The host supplies the reviewed plan digest, graph and an independent
        capture reader. Pass only a previously committed and verified report
        for the same plan. A ValueError refuses the complete comparison.
        """
        require(type(simulate) is bool and type(indexed) is bool, "boolean mode required")
        plan = self._parse(raw, plan_sha256, indexed)
        graph = publication.read(plan.context)
        minima = _bindings(plan, graph)
        checkpoint, prior = _resume(previous, plan, simulate)
        first = _sample(
            plan, minima, capture(), checkpoint.journals, simulate, publication.service_key
        )
        second = _sample(
            plan, minima, capture(), checkpoint.journals, simulate, publication.service_key
        )
        require(publication.read(plan.context) == graph, "publication changed")
        cut = first.cut
        _clock(cut, second.cut, prior)
        missing = sorted(graph.prerequisites - minima.keys())
        reusable: dict[str, tuple[str, str]] = {}
        results = []
        checkpoint.valid = cut.pin == second.cut.pin
        inputs = [cut.pin, second.cut.pin]
        for _, wait in sorted(plan.waits.items()):
            key = wait.key
            issues: set[str] = set()
            if graph.item in graph.unregistered or (
                wait.kind == "WORK" and wait.subject in graph.unregistered
            ):
                issues.add("unregistered")
            if cut.pin != second.cut.pin:
                issues.add("capture_changed")
            changing = checkpoint.decision_changed(key, cut, second.cut, issues)
            fact = checkpoint.observe(key, first, second)
            reusable[key] = self._truth(wait, graph.item, fact, simulate, indexed)
            result = _result(wait, cut, fact, reusable[key][1], issues, changing)
            if result["decision"] == "conflict":
                checkpoint.valid = False
            results.append(result)
        summary, unresolved = _summarise(results, missing, cut.policy)
        record: Document = {
            "version": "report.v1",
            "evaluator": _EVALUATOR,
            "plan": plan.pin,
            "simulation": simulate,
            "item": graph.item,
            "definition": plan.context["definition"],
            "epoch": plan.context["epoch"],
            "phase": plan.context["phase"],
            "cut": rigor_canonical_digest([_EVALUATOR, simulate, plan.pin, inputs]),
            "at": cut.at.isoformat().replace("+00:00", "Z"),
            "clock": cut.clock,
            "inputs": inputs,
            "results": results,
            "missing": missing,
            "unregistered": graph.unregistered,
            "disposition": summary,
            "unresolved": unresolved,
            "checkpoint": checkpoint.record(),
        }
        if checkpoint.valid:
            self._index = reusable
            self._plan = plan
        return Report(rigor_json(record).encode())

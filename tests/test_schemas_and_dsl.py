# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — conformance tests for packaged UWG schemas, RFC 8785 JCS and RIGOR v1.1 DSL
"""Verify all packaged Draft 2020-12 schemas, RFC 8785 JCS Appendix B vectors and RIGOR v1.1 DSL."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import cast

import pytest

from ordinantia.condition_dsl import (
    MAX_CONDITION_DEPTH,
    MAX_CONDITION_NODES,
    ConditionExpression,
    ConditionOperator,
)
from ordinantia.jcs import (
    IJSON_MAX_INTEGER,
    IJSON_MIN_INTEGER,
    canonicalise_jcs,
    es_number,
    jcs_sha256,
    rigor_canonical_digest,
)
from ordinantia.schema_validation import SCHEMA_NAMES, load_schema, validate_instance

FIXTURES = Path(__file__).resolve().parent / "fixtures"

EXPECTED_NEGATIVE_ERRORS: dict[str, str] = {
    "registry_repository.v1": "$: 'repo_key' is a required property",
    "work_item.v1": "id: 'bad-id' does not match",
    "event.v1": "time: '2026-13-45T99:99:99Z' is not a 'date-time'",
    "completion_receipt.v1": "statement/predicate/reviews/0: 'transcripts' is a required property",
    "checkpoint.v1": "ended_by: 'unknown_reason' is not one of",
    "request.v1": "$: 'consumer_namespace' is a required property",
    "plan_changeset.v1": "changeset_id: 'not-a-uuidv7' does not match",
    "sarif_uwg.v1": "runs/0/results/0:",
    "proposals.v1": "schema_version: 'proposals.v1' was expected",
    "node_heartbeat.v1": "ram_free_ratio: 1.5 is greater than the maximum of 1.0",
    "conformance_predicate.v1": "generated_at_utc: '2026-02-30T00:00:00Z' is not a 'date-time'",
    "permit.v1": "mode: 'unlimited' is not one of",
    "gotm_key_bundle.v1": "role: 'unknown_role' is not one of",
    "root_trust.v1": "root_stem: 'gotm:key:root:e1:1b73e560905b926d...' does not match",
    "delegation_certificate.v1": "allowed_roles/0: 'root' is not one of",
    "revocations.v1": "issued_at_utc: '2026-02-30T00:00:00Z' is not a 'date-time'",
    "hybrid_dsse.v1": "signatures:",
}


@pytest.mark.parametrize("name", SCHEMA_NAMES)
def test_golden_positive_and_pinned_single_rule_negative_fixtures(name: str) -> None:
    """Every schema validates its positive fixture and pins its exact negative fixture error."""
    pos = json.loads((FIXTURES / "positive" / f"{name}.json").read_text(encoding="utf-8"))
    neg = json.loads((FIXTURES / "negative" / f"{name}.json").read_text(encoding="utf-8"))
    assert validate_instance(name, pos) == ()
    errors = validate_instance(name, neg)
    assert len(errors) == 1, (name, errors)
    assert EXPECTED_NEGATIVE_ERRORS[name] in errors[0]


def _with_suffix(value: object, suffix: str) -> Iterator[object]:
    """Yield one copy of a record for every text in it, with the suffix after that text."""
    if isinstance(value, str):
        yield value + suffix
    elif isinstance(value, dict):
        for key, entry in value.items():
            for changed in _with_suffix(entry, suffix):
                yield {**value, key: changed}
    elif isinstance(value, list):
        for index, entry in enumerate(value):
            for changed in _with_suffix(entry, suffix):
                yield [*value[:index], changed, *value[index + 1 :]]


@pytest.mark.parametrize("name", SCHEMA_NAMES)
def test_a_line_break_after_a_closed_text_is_refused(name: str) -> None:
    """An identity followed by a line break is another text and no valid identity."""
    record = json.loads((FIXTURES / "positive" / f"{name}.json").read_text(encoding="utf-8"))
    spaced = [bool(validate_instance(name, row)) for row in _with_suffix(record, " ")]
    broken = [bool(validate_instance(name, row)) for row in _with_suffix(record, "\n")]
    assert True in spaced
    assert broken == spaced


def test_schema_loader_and_datetime_format_checker_edge_cases() -> None:
    """Unknown schema names raise; non-string or non-Z timestamps are checked cleanly."""
    with pytest.raises(ValueError, match="unknown schema name"):
        load_schema("unknown.v1")
    assert validate_instance("event.v1", object()) == ("$: expected a JSON value",)
    assert validate_instance("event.v1", None)
    ev = json.loads((FIXTURES / "positive" / "event.v1.json").read_text(encoding="utf-8"))
    ev_non_z = {**ev, "time": "2026-12-07T02:00:00+01:00"}
    assert any(
        "date-time" in err or "does not match" in err
        for err in validate_instance("event.v1", ev_non_z)
    )
    ev_int = {**ev, "time": 12345}
    assert any(
        "12345 is not of type 'string'" in err for err in validate_instance("event.v1", ev_int)
    )


def test_rfc8785_jcs_appendix_b_numbers_strings_sorting_and_rejections() -> None:
    """RFC 8785 §3.2.2.2/§3.2.2.3/§3.2.3 and Appendix B vectors match ECMAScript exactly."""
    number_vectors: tuple[tuple[float, str], ...] = (
        (0.0, "0"),
        (-0.0, "0"),
        (1e-7, "1e-7"),
        (1e-6, "0.000001"),
        (1e-5, "0.00001"),
        (1.5e-5, "0.000015"),
        (5e-324, "5e-324"),
        (1.5, "1.5"),
        (-1.5, "-1.5"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1e22, "1e+22"),
        (333333333.33333329, "333333333.3333333"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
    )
    for num, expected in number_vectors:
        assert es_number(num) == expected
        assert canonicalise_jcs(num) == expected

    # I-JSON exact integer boundaries (±(2**53 - 1)) accepted; outside refused
    assert canonicalise_jcs(IJSON_MAX_INTEGER) == "9007199254740991"
    assert canonicalise_jcs(IJSON_MIN_INTEGER) == "-9007199254740991"
    for bad_int in (2**53, 2**53 + 1, 10**21, -(2**53)):
        with pytest.raises(ValueError, match="I-JSON exact range"):
            canonicalise_jcs(bad_int)

    # RFC 8785 §3.2.2.2 string escaping (quotes, backslash, short escapes, control <= 0x1F)
    escaped = canonicalise_jcs('a"b\\c\b\f\n\r\t\x00\x1f€')
    assert escaped == '"a\\"b\\\\c\\b\\f\\n\\r\\t\\u0000\\u001f€"'

    # RFC 8785 §3.2.3 UTF-16 code-unit key sorting (U+20AC < U+1F600 < U+FB33 in UTF-16)
    utf16_sorted = canonicalise_jcs({"\ufb33": 3, "\U0001f600": 2, "\u20ac": 1})
    assert utf16_sorted == '{"\u20ac":1,"\U0001f600":2,"\ufb33":3}'

    # Collections, scalars, digests
    assert canonicalise_jcs({"b": 1, "a": [True, False, None, -0.0, 2.0, 2.5, "ok"]}) == (
        '{"a":[true,false,null,0,2,2.5,"ok"],"b":1}'
    )
    assert len(jcs_sha256({"k": "v"})) == 64
    assert len(rigor_canonical_digest({"k": "v"})) == 64

    # Rejections: non-finite float, unpaired surrogate, non-string key, unsupported type
    with pytest.raises(ValueError, match="non-finite"):
        canonicalise_jcs(float("nan"))
    with pytest.raises(ValueError, match="unpaired surrogates"):
        canonicalise_jcs("\ud800")
    with pytest.raises(TypeError, match="must be strings"):
        canonicalise_jcs({1: "bad"})
    with pytest.raises(TypeError, match="unsupported JSON value type"):
        canonicalise_jcs(object())


def test_condition_dsl_all_twelve_operators_and_rigor_v11_fail_closed_semantics() -> None:
    """All 12 operators round-trip and fail closed on present wrongly-typed values (RIGOR v1.1)."""
    ctx: dict[str, object] = {
        "repo": {
            "name": "ordinantia",
            "tags": ["uwg", "tier0"],
            "score": 95,
            "flag": True,
            "empty": None,
            "nested": {"k": 1},
        }
    }
    cases = [
        (ConditionExpression.build("exists", reference="repo.name"), True),
        (ConditionExpression.build("exists", reference="repo.missing"), False),
        (ConditionExpression.build("eq", reference="repo.name", value="ordinantia"), True),
        (ConditionExpression.build("eq", reference="repo.score", value=95.0), True),
        (ConditionExpression.build("eq", reference="repo.flag", value=1), False),
        (ConditionExpression.build("eq", reference="repo.nested", value=1), False),
        (ConditionExpression.build("ne", reference="repo.name", value="other"), True),
        (ConditionExpression.build("lt", reference="repo.score", value=100), True),
        (ConditionExpression.build("lte", reference="repo.score", value=95), True),
        (ConditionExpression.build("gt", reference="repo.score", value=90), True),
        (ConditionExpression.build("gte", reference="repo.score", value=96), False),
        (ConditionExpression.build("contains", reference="repo.name", value="din"), True),
        (ConditionExpression.build("contains", reference="repo.tags", value="uwg"), True),
        (
            ConditionExpression.build("one-of", reference="repo.name", value=("a", "ordinantia")),
            True,
        ),
        (ConditionExpression.build("eq", reference="repo.missing", value="x"), False),
        (ConditionExpression.build("gt", reference="repo.missing", value=0), False),
    ]
    for expr, expected in cases:
        roundtrip = ConditionExpression.from_dict(expr.to_dict())
        assert roundtrip == expr
        assert roundtrip.evaluate(ctx) is expected
        assert roundtrip.references == frozenset({expr.reference})

    # Combinators: all, any, not
    c_all = ConditionExpression.build("all", children=(cases[0][0], cases[2][0]))
    c_any = ConditionExpression.build("any", children=(cases[1][0], cases[2][0]))
    c_not = ConditionExpression.build("not", children=(cases[1][0],))
    assert ConditionExpression.from_dict(c_all.to_dict()).evaluate(ctx) is True
    assert ConditionExpression.from_dict(c_any.to_dict()).evaluate(ctx) is True
    assert ConditionExpression.from_dict(c_not.to_dict()).evaluate(ctx) is True
    assert c_all.references == frozenset({"repo.name"})

    # RIGOR v1.1 golden fail-closed vectors (R1): present wrongly-typed values raise ValueError
    # Critical fail-open regression guard: not(gt x 0) with x=None MUST raise, never return True!
    gt_zero = ConditionExpression.build("gt", reference="x", value=0)
    not_gt_zero = ConditionExpression.build("not", children=(gt_zero,))
    bad_values: tuple[object, ...] = (None, True, "text", [], {"k": 1}, float("inf"))
    for bad_x in bad_values:
        with pytest.raises(ValueError):
            gt_zero.evaluate({"x": bad_x})
        with pytest.raises(ValueError):
            not_gt_zero.evaluate({"x": bad_x})

    # RIGOR v1.1 build-time accepts non-numeric ordered value; evaluate raises when context present
    lt_str = ConditionExpression.build("lt", reference="x", value="text")
    assert ConditionExpression.from_dict(lt_str.to_dict()) == lt_str
    assert lt_str.evaluate({}) is False
    with pytest.raises(ValueError, match="must be numeric"):
        lt_str.evaluate({"x": 1})

    # contains raises on non-string/array context OR string context with non-string needle
    contains_str = ConditionExpression.build("contains", reference="x", value="a")
    contains_int = ConditionExpression.build("contains", reference="x", value=1)
    with pytest.raises(ValueError, match="contains requires"):
        contains_str.evaluate({"x": 42})
    with pytest.raises(ValueError, match="contains requires"):
        contains_int.evaluate({"x": "abc"})


def test_builder_rejects_out_of_contract_types(request: pytest.FixtureRequest) -> None:
    """Check the first rejecting boundary for calls that violate the static signature."""
    error: type[Exception] = ValueError
    if request.config.getoption("typeguard_packages", default=None) == "ordinantia":
        from typeguard import TypeCheckError

        error = TypeCheckError
    with pytest.raises(error):
        ConditionExpression.build("eq", reference="a.b", value=cast(str, object()))
    with pytest.raises(error):
        ConditionExpression.build(cast(ConditionOperator, "bogus"))


def test_condition_dsl_rejects_malformed_and_overbudget_trees() -> None:
    """Malformed expressions, bad digests and depth/node budget violations are refused."""
    leaf = ConditionExpression.build("exists", reference="a.b")
    bad_builders: tuple[Callable[[], object], ...] = (
        lambda: ConditionExpression.build("exists", reference=""),
        lambda: ConditionExpression.build("exists", reference="BAD!"),
        lambda: ConditionExpression.build("exists", reference="a.b", value=1),
        lambda: ConditionExpression.build("eq", reference="a.b", value=(1,)),
        lambda: ConditionExpression.build("eq", reference="a.b", value=float("nan")),
        lambda: ConditionExpression.build("one-of", reference="a.b", value=()),
        lambda: ConditionExpression.build("one-of", reference="a.b", value=(1, 1.0)),
        lambda: ConditionExpression.build("all", reference="a.b", children=(leaf,)),
        lambda: ConditionExpression.build("all", children=()),
        lambda: ConditionExpression.build("not", children=(leaf, leaf)),
    )
    for fn in bad_builders:
        with pytest.raises(ValueError):
            fn()

    # Depth overflow (> MAX_CONDITION_DEPTH)
    deep = leaf
    for _ in range(MAX_CONDITION_DEPTH - 1):
        deep = ConditionExpression.build("not", children=(deep,))
    with pytest.raises(ValueError, match="tree budget"):
        ConditionExpression.build("not", children=(deep,))

    # from_dict validation errors
    raw = leaf.to_dict()
    one_of_raw = ConditionExpression.build("one-of", reference="a.b", value=("x",)).to_dict()
    for bad in (
        "not-a-dict",
        {"schema_version": "1.1"},
        {**raw, "schema_version": "9.9"},
        {**raw, "op": "bogus"},
        {**raw, "op": 123},
        {**raw, "ref": 123},
        {**raw, "children": "bad"},
        {**one_of_raw, "value": "not-a-list"},
        {**raw, "expression_digest": "short"},
        {**raw, "expression_digest": "0" * 64},
    ):
        with pytest.raises(ValueError):
            ConditionExpression.from_dict(bad)

    with pytest.raises(ValueError, match="tree budget"):
        ConditionExpression._from_dict(raw, depth=1, remaining=0)
    assert MAX_CONDITION_NODES == 64


def test_completion_receipt_owner_provenance_contract() -> None:
    """Enforce CEO B1/B2/N1/E1: reviewer transcripts, typed tuples, host and delivery."""
    base = json.loads(
        (FIXTURES / "positive" / "completion_receipt.v1.json").read_text(encoding="utf-8")
    )
    assert validate_instance("completion_receipt.v1", base) == ()

    no_rev_tr = copy.deepcopy(base)
    del no_rev_tr["statement"]["predicate"]["reviews"][0]["transcripts"]
    assert validate_instance("completion_receipt.v1", no_rev_tr)

    empty_rev_tr = copy.deepcopy(base)
    empty_rev_tr["statement"]["predicate"]["reviews"][0]["transcripts"] = []
    assert validate_instance("completion_receipt.v1", empty_rev_tr)

    bare_seg = copy.deepcopy(base)
    bare_seg["statement"]["predicate"]["segments"][0]["transcripts"] = ["sess-1"]
    assert validate_instance("completion_receipt.v1", bare_seg)

    bare_rev = copy.deepcopy(base)
    bare_rev["statement"]["predicate"]["reviews"][0]["transcripts"] = ["sess-2"]
    assert validate_instance("completion_receipt.v1", bare_rev)

    incomplete_ref = copy.deepcopy(base)
    incomplete_ref["statement"]["predicate"]["reviews"][0]["transcripts"] = [
        {"provider": "anthropic", "session_id": "sess-2"}
    ]
    assert validate_instance("completion_receipt.v1", incomplete_ref)

    no_host = copy.deepcopy(base)
    del no_host["statement"]["predicate"]["segments"][0]["host"]
    assert validate_instance("completion_receipt.v1", no_host)

    no_delivery = copy.deepcopy(base)
    del no_delivery["statement"]["predicate"]["delivery"]
    assert validate_instance("completion_receipt.v1", no_delivery)

    with_delivery = copy.deepcopy(base)
    with_delivery["statement"]["predicate"]["delivery"] = {
        "status": "accepted",
        "partner_profile": "zenodo-v1",
        "delivered_at_utc": "2026-12-07T02:11:00Z",
        "acknowledged_at_utc": "2026-12-07T02:12:00Z",
        "accepted_at_utc": "2026-12-07T02:13:00Z",
    }
    assert validate_instance("completion_receipt.v1", with_delivery) == ()


def test_contract_changes_in_disposable_installation(tmp_path: Path) -> None:
    """Exercise real packaged paths without changing the installed contracts."""
    import ordinantia

    tmp_path = tmp_path / "schema-probe"
    shutil.copytree(Path(ordinantia.__file__).parent, tmp_path / "ordinantia")
    shutil.copyfile(__file__, tmp_path / "probe.py")
    shutil.copytree(FIXTURES / "positive", tmp_path / "fixtures/positive")
    subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            "from probe import check_contract_changes; check_contract_changes()",
        ],
        cwd=tmp_path,
        check=True,
    )


def check_contract_changes() -> None:
    """Run all replacements in one interpreter against the disposable package."""
    from ordinantia import schema_validation

    package = Path.cwd() / "ordinantia"
    if (
        Path(__file__).resolve() != Path.cwd() / "probe.py"
        or Path(schema_validation.__file__).resolve().parent != package
    ):
        raise RuntimeError("expected the copied package")
    schemas = package / "schemas"
    _check_work_item_changes(schemas)
    _check_event_changes(schemas)
    _check_swapped_schema(schemas)


def _check_swapped_schema(schemas: Path) -> None:
    """Reject a repository row after a packaging mix-up."""
    from ordinantia import schema_validation

    name = "work_item.v1"
    filename = f"{name}.schema.json"
    row = json.loads((FIXTURES / "positive/registry_repository.v1.json").read_bytes())
    assert validate_instance(name, row)
    (schemas / filename).write_bytes((schemas / "registry_repository.v1.schema.json").read_bytes())
    assert schema_validation.schema_catalog()[1][filename] == "identity_mismatch"
    with pytest.raises(ValueError, match="identity_mismatch"):
        validate_instance(name, row)


def _check_event_changes(schemas: Path) -> None:
    """Observe replacement, removal and recovery in one journal reader process."""
    from ordinantia import schema_validation

    target = schemas / "event.v1.schema.json"
    original = target.read_bytes()
    event = json.loads((FIXTURES / "positive/event.v1.json").read_bytes())
    assert schema_validation.valid_event(event)
    target.write_bytes((schemas / "checkpoint.v1.schema.json").read_bytes())
    with pytest.raises(ValueError, match="identity_mismatch"):
        schema_validation.valid_event(event)
    target.unlink()
    with pytest.raises(FileNotFoundError):
        schema_validation.valid_event(event)
    target.write_bytes(original)
    assert schema_validation.valid_event(event)


def _check_work_item_changes(schemas: Path) -> None:
    """Observe same-size edits and recovery while callers mutate independent documents."""
    name = "work_item.v1"
    target = schemas / f"{name}.schema.json"
    original = target.read_bytes()
    row = json.loads((FIXTURES / "positive/work_item.v1.json").read_bytes())
    assert validate_instance(name, row) == ()
    document = load_schema(name)
    cast(dict[str, object], document["properties"]).clear()
    assert validate_instance(name, row) == ()
    assert load_schema(name)["properties"]
    target.write_bytes(original.replace(b'"work_item.v1"', b'"work_item.v2"'))
    assert any("work_item.v2" in error for error in validate_instance(name, row))
    target.write_bytes(b"{")
    with pytest.raises(ValueError):
        validate_instance(name, row)
    target.unlink()
    with pytest.raises(FileNotFoundError):
        validate_instance(name, row)
    target.write_bytes(original)
    assert validate_instance(name, row) == ()
    with pytest.raises(ValueError, match="unknown schema name"):
        validate_instance("unknown.v1", row)

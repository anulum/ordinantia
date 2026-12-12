# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — condition equivalence tests
"""Compare condition evaluation with direct boolean expressions on generated inputs."""

import random

from ordinantia.condition_dsl import ConditionExpression


def test_interval_and_presence_equivalence() -> None:
    """Exercise both endpoints, absent fields and serialisation for a reproducible corpus."""
    rng = random.Random(314159)
    for _ in range(128):
        lower = rng.randint(-10_000, 10_000)
        upper = lower + rng.randint(0, 100)
        left = ConditionExpression.build("gte", reference="item.value", value=lower)
        right = ConditionExpression.build("lt", reference="item.value", value=upper)
        within = ConditionExpression.build("all", children=(left, right))
        flag = ConditionExpression.build("exists", reference="item.override")
        combined = ConditionExpression.build("any", children=(within, flag))
        parsed = ConditionExpression.from_dict(combined.to_dict())
        assert parsed == combined
        assert parsed.references == {"item.value", "item.override"}
        for x in (None, lower - 1, lower, upper - 1, upper, rng.randint(lower, upper)):
            for override in (False, True):
                item: dict[str, object] = {}
                if x is not None:
                    item["value"] = x
                if override:
                    item["override"] = False
                expected = override or (x is not None and lower <= x < upper)
                assert parsed.evaluate({"item": item}) is expected, (item, lower, upper)

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — argument checks on intentionally malformed public inputs
"""Verify runtime annotations and application validation in the same call."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from threading import get_ident

import pytest


@contextmanager
def invalid_arguments(pytestconfig: pytest.Config, module: str, *arguments: str) -> Iterator[None]:
    """Expect these argument violations in order before the application rejects the input.

    Keep this context outside the application exception check. Every unexpected
    violation, including a bad return or a call on another thread, must propagate.
    The ordinary test environment can run the same validator without Typeguard.
    """
    if not arguments or not pytestconfig.getoption("typeguard_packages", default=None):
        yield
        return

    from typeguard import TypeCheckError, TypeCheckMemo, config

    pending = list(arguments)
    thread = get_ident()
    previous = config.typecheck_fail_callback

    def expect_argument(error: TypeCheckError, memo: TypeCheckMemo) -> None:
        """Match the next parameter of the instrumented module on this thread."""
        if (
            get_ident() != thread
            or memo.globals["__name__"] != f"ordinantia.{module}"
            or not pending
            or not str(error).startswith(f'argument "{pending[0]}" (')
        ):
            raise error
        pending.pop(0)

    config.typecheck_fail_callback = expect_argument
    try:
        yield
    finally:
        config.typecheck_fail_callback = previous
    assert not pending, f"Missing runtime argument errors for {module}: {pending}"

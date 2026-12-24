# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — how long a test waits for something that must happen
"""One guard against a hang for every test, taken from the host that runs it.

A wait for a process or an event ends as soon as it happens, so a long guard
costs time only when something really hangs. A short one fails sound code on a
busy host. A test that needs a time to run out states that time itself.
"""

from __future__ import annotations

import os

_IDLE_HOST_SECONDS = 60.0
_LONGEST_SECONDS = 240.0


def hang_guard_seconds(load: float, processors: int) -> float:
    """Return the guard for a host with ``load`` runnable tasks on ``processors``.

    Parameters
    ----------
    load : float
        The host's load average.
    processors : int
        The number of processors that share the load.

    Returns
    -------
    float
        Sixty seconds, times the tasks per processor when there is more than one,
        up to four minutes.
    """
    return min(_IDLE_HOST_SECONDS * max(1.0, load / max(1, processors)), _LONGEST_SECONDS)


HANG_GUARD_SECONDS = hang_guard_seconds(os.getloadavg()[0], os.cpu_count() or 1)
"""The guard for this host at the start of the test run."""
HANG_GUARD_NS = round(HANG_GUARD_SECONDS * 1_000_000_000)
"""The same guard for a grant or an attempt that must not expire during a test."""

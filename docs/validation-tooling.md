<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Repository Validation Tooling

Local checks validate repository metadata, provenance records, REUSE compliance,
strict typing, lint rules, and documentation builds.

## Check the rendered site

Use Python 3.13 with the hashed development dependencies and Node 26.14.0.
Build the site from the repository root, then check local links relative to
the generated site directory.

```bash
mkdocs build --strict --clean
lychee --offline --root-dir .tool-cache/site .tool-cache/site
```

The documentation workflow serves the output on a loopback address and runs
Pa11y with the axe engine against every generated HTML file. A failed page
check fails the job. Review the site with a keyboard and screen reader as well.

## Check a release pair

Run this Python code inside an isolated release host with both packages
installed. Supply two `Candidate` objects, a function returning the current
`PairDecision` or `None`, and a host-owned mapping named `sources`.
Each key is a repository and full revision. Its value holds an independent,
read-only checkout and the reviewed generator input for that revision.
Keep candidate files out of this mapping.

```python
from ordinantia.paired_release import verify_rendered_pair
from rigor_foundry.addendum_g import generate, inspect_repository


def check_pair(provider, consumer, current, sources):
    def render(release):
        checkout, inputs = sources[release.repository, release.revision]
        if inspect_repository(checkout)["revision"] != release.revision:
            raise ValueError("checkout revision changed")
        return generate(checkout, inputs)

    return verify_rendered_pair(provider, consumer, current=current, render=render)
```

Stop on any exception. For example, if the consumer pins an older
provider, changing the manifest alone leaves the lock, wheel metadata and
packaged support record unresolved. Rebuild the affected artifacts,
test the installed pair and obtain fresh evidence before trying again.

For a local rehearsal, change one expected file in a disposable copy
and confirm refusal. Repeat with the current decision withdrawn during
the check. Keep rehearsal evidence separate from production evidence.

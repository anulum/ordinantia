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

## Check evidence before publishing

For each promoted standard, every cited practice must appear exactly once
in its list and have a passing result in the repository profile. An approved
exemption cannot serve as evidence that a practice passed. A tool report
can still support a standard independently of practice rows.

When several standards share a report digest, each must identify its
artefacts. The combination of practice IDs and artefact paths must be
distinct for each standard, regardless of ordering. These checks validate
the declarations offline. The reviewer still needs to verify the report
contents and the origin of any CI run.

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

The verifier requires UTF-8 JSON objects for the envelope, signed statement
and packaged compatibility record. It rejects duplicate keys, non-finite
numbers and numeric overflow even in nested extensions. Each signed surface
must name exactly one expected file and bind its digest. Malformed JSON or
a missing compatibility window raises `ValueError` before admission.

This profile requires a Synapse Fleet consumer wheel containing
`synapse_fleet/core_compatibility.json` with schema
`synapse-fleet.core-compatibility.v3`. The Fleet version, Core requirement,
test window and every capability declaration must agree with the selected
builds. The host checks the packaged capability list for unique, sorted
identifiers and validates ownership, modes, surfaces and symbol declarations.
Supported installed-Core capabilities require the selected version. Pending
ones carry no release version. Fleet-source and Core-ownership entries may
claim neither a Core release nor required symbols. The installed Fleet tests
still have to resolve the symbols against the selected distribution.

Other consumer profiles need their own verifier.

Run this Python code inside an isolated release host with both packages
installed. Supply two `Candidate` objects, a function returning the current
`PairDecision` or `None`, and a host-owned mapping named `sources`.
Each key is a repository and full revision. Its value holds an independent,
read-only checkout and the reviewed generator input for that revision.
Keep candidate files out of this mapping. Supply exact committed bytes for
both project manifests and the Fleet lock. Both pair checks require their
digests in the signed statement under `predicate.files`. A provider without
a lock can participate. A consumer without a committed lock cannot.

To test the boundary, append a newline to a disposable copy of the lock
and update only the independent test host's digest. The lock still parses
but the signed digest must cause refusal. Regenerate the evidence from
the intended revision before retrying.

The example requires a
RIGOR-FOUNDRY build with the revision-aware Addendum G renderer.
The published consumer used for CI standard-pack checks does not
yet qualify this local integration.

```python
from ordinantia.paired_release import verify_rendered_pair
from rigor_foundry.addendum_g import generate


def check_pair(provider, consumer, current, sources):
    def render(release):
        key = release.repository, release.revision
        checkout, inputs = sources[key]
        return generate(checkout, inputs, revision=key[1])

    return verify_rendered_pair(
        provider, consumer, current=current, render=render
    )
```

Stop on any exception. For example, if the consumer pins an older
provider, changing the manifest alone leaves the lock, wheel metadata and
packaged support record unresolved. Rebuild the affected artefacts,
test the installed pair and obtain fresh evidence before trying again.

For a local rehearsal, change one expected file in a disposable copy
and confirm refusal. Repeat with the current decision withdrawn during
the check. Keep rehearsal evidence separate from production evidence.

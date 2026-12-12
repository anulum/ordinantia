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

<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — changelog fragments directory
-->
# Changelog Fragments

Each change adds a short news fragment in this directory for `towncrier` to assemble into `CHANGELOG.md` at release time.

Name it `<slug>.<type>.md`. The type is `feature`, `bugfix`, `doc`, `removal` or `misc`; a fragment of any other type would be missing from the release notes, so the metadata check refuses it.

When a public Python name changes in a way that breaks its callers, or goes away, name it by its full path in a `removal` fragment, for example `ordinantia.receipts.LocalEvidence.__init__`. The interface check refuses a break that no such fragment names.

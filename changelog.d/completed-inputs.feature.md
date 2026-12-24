<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — claims after completed inputs
-->
A host can wrap its build policy with `require_completed_inputs`. A task is then
claimed only when each direct prerequisite is done with the approved definition,
without a lease and without a pending cleanup.

<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — observations for completion checks
-->
Offline validation of completed tasks now keeps unobserved facts unknown
under negation. It checks every known operand, even after a decisive
sibling, and rejects an explicit item binding for another task. A supplied
null is still an observed value. The Boolean expression API is unchanged.
An observation outside the finite numeric range now produces a finding
for its task and lets validation continue with the next task.

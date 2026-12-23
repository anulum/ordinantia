<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — registered engineering practices
-->
The registry holds 30 engineering practices beside its 59 standards and compiles
them into the fifth pack, `uwg-practices`. Each practice names the checker rows
that prove it and its counterparts in the OpenSSF Best Practices criteria and
NIST SP 800-218 version 1.1, or states that there is none and why. An identifier
that its source does not define is refused.

`PRACTICES.md` and the profile aggregate read this list. A practice appears only
when every row it names has passed. Before this change `PRACTICES.md` printed the
same five rows for every repository, and one of them named a criterion that the
OpenSSF catalogue does not contain. In the aggregate the combined statement on
pinned CI, SBOM and advisory checks is replaced by one statement for each practice.

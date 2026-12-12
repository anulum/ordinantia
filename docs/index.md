<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Ordinantia

Ordinantia defines the Unified Work Graph schemas, offline validation rules,
and execution governance CLI (`ordinantia` and the `synapse work` plugin entry
point). It has no hosted hub service, remote deployment or package release in this foundation checkout.

Ordinantia is part of the **Agentic Coordination, Assurance and Continuity
Systems** group (AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS).

Read [Architecture](ARCHITECTURE.md), [validation tooling](validation-tooling.md),
[threat model](THREAT_MODEL.md), and the [repository boundary decision](adr/0001-repository-boundary.md).

For two builds that must work together, follow the
[paired release check](validation-tooling.md#check-a-release-pair).
It runs in the release host with independent inputs for each project.

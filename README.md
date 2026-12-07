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

Ordinantia is the standalone Unified Work Graph, task architecture, workflow
compilation, and execution governance package for the ANULUM ecosystem. It
registers the optional `synapse work` command family through Python
`entry_points` while keeping runtime dependencies strictly decoupled from
transport hubs.

Ordinantia is part of the **Agentic Coordination, Assurance and Continuity
Systems** group (AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS).

**What this checkout holds:** Tier 0 v2 foundation, standalone `ordinantia`
package CLI skeleton, `synapse.cli` plugin registration, repository validation
tooling, and architecture documentation.

There is no hosted hub service, remote deployment or package release in this foundation checkout.

## Boundary

Ordinantia owns the planned work-graph schemas and offline validation rules:
- work-item records (`ordinantia.work_item.v1`);
- atomic plan change sets (`ordinantia.plan_changeset.v1`);
- completion receipts (`ordinantia.completion_receipt.v1`).

**Runtime coupling boundary:** `ordinantia` is a standalone Python package with
zero mandatory runtime dependencies on `synapse-channel`.

## Documentation and support

Read:
- [Architecture](ARCHITECTURE.md);
- [Support](SUPPORT.md);
- [Security reporting](SECURITY.md);
- [Maintainers](MAINTAINERS.md);
- [Citation metadata](CITATION.cff).

## Licence

Source is licensed under [AGPL-3.0-or-later](LICENSE). Hybrid and bespoke
licensing are reserved by the rights holder; commercial licences are available
through the contact in [NOTICE](NOTICE.md).

<!-- standards:start -->
## Standards

Generated standards summary pending initial conformance scan.
<!-- standards:end -->

<!-- logo-block:start -->
<p align="center">
  <img src="docs/assets/anulum_logo_company.jpg" alt="ANULUM" width="220">
  <img src="docs/assets/fortis_studio_logo.jpg" alt="Fortis Studio" width="220">
</p>
<!-- logo-block:end -->

## Text and data mining reservation

The rightsholder, Miroslav Šotek (ANULUM), expressly reserves the use of the
works in this repository for text and data mining, including the collection of
this content for, and its use in, training, fine-tuning or evaluating machine
learning and artificial intelligence models, in accordance with Article 4(3) of
Directive (EU) 2019/790 and the national provisions transposing it.

No permission for such use has been granted beyond what the licence in
`LICENSE` grants. This reservation does not change that licence: uses the
licence permits remain permitted on its terms, including its attribution and
share-alike conditions.

Reservation made on 2026-12-07. Requests for permission: contact the
rightsholder through the contact listed in this repository.

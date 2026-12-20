<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Architecture

## Current executable surface

The repository includes the following components.

- the standalone `ordinantia` package (`ordinantia` CLI and `synapse.cli` `work` entry point);
- repository validation tooling and tests;
- workflow definitions and Tier 0 v2 governance files;
- native documentation.

## Coupling boundary

Ordinantia keeps zero runtime import coupling into `synapse-channel`. It exposes
`add_synapse_parsers` through Python `entry_points` (`synapse.cli`), leaving
transport and hub runtimes decoupled.

## Compatibility policy

Python support follows [SPEC 0](https://scientific-python.org/specs/spec-0000/)
with `requires-python = ">=3.12"` and CI verification up to Python 3.15.

## Release host

This profile requires a Synapse Fleet consumer wheel containing
`synapse_fleet/core_compatibility.json` with schema
`synapse-fleet.core-compatibility.v3`. The Fleet version, Core requirement,
test window and every capability declaration must agree with the selected
builds. Other consumer profiles need their own verifier.

The host selects two revisions and their exact build inputs. It supplies
the current decision and a renderer to
`ordinantia.paired_release.verify_rendered_pair`. Only the host imports
RIGOR-FOUNDRY. The offline package receives a function that maps one
release decision to six freshly generated files.

| Stage | Independent input | Reason to withhold the pair |
| --- | --- | --- |
| Identify each build | Approved revision, manifest and wheel digests | A file belongs to another build |
| Verify the statement | Trust root, delegation, revocations and validity window | The signer, scope or signed subject differs |
| Reproduce the files | Reviewed profile and scan at the selected revision | Any file differs from the authenticated bytes |
| Compare the packages | Consumer lock, dependency declarations and packaged support record | Any record selects a different provider |
| Bind the build inputs | Signed source digests and independent host pins | Either manifest or the consumer lock differs from its committed bytes |
| Return the decision | Current host policy and staged files | Approval changed, expired or a file changed during the check |

A successful check covers only the bytes provided. The host keeps the
private consumer and the combined decision in its release environment.
Before taking any action it rechecks current authority and uses the exact
verified artifacts. The decision grants no right to publish or deploy.

See [the host example](validation-tooling.md#check-a-release-pair).

## Recover a task board after a disconnect

Use an independently pinned restart bundle. Run `ServiceVolume.replay_events`
until the receiver has acknowledged every event. Each commit survives a later
disconnect. A board refresh in the returned plan is a hint that can go stale.

Call `ServiceVolume.replay_board` with the same bundle, the verified peer and
connection nonce, the namespace and the complete definition snapshot. The
service checks the durable event position again. A newer event requires
another catch-up. An existing receipt for this namespace at the current head
skips the send. Receipts for other namespaces cannot suppress it.

The trusted host supplies an expiring `BoardAdmission` through `current` and
keeps its identity stable until withdrawal. The synchronous `exchange`
callback must bound I/O and return independently verified connection metadata
and the acknowledgement body. No database writer lock spans that callback.
If a response is lost, retry with a fresh attempt. The receiver must tolerate
duplicate snapshots. A successful receipt advances only the board position.
This offline interface neither starts a listener nor grants a work lease.

<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — Offline validation and provenance tutorial
-->

# Tutorial: Offline Validation and Provenance Workflows

This tutorial walks through running Ordinantia offline against synthetic
registries, validating work-graph bundles, and verifying repository provenance
gates without connecting to a network or live hub.

## 1. Validate the Synthetic Registries

Ordinantia ships a purely synthetic example registry (`ALPHA` and `BETA`) for
local testing while keeping live ecosystem registries outside this repository:

```bash
ordinantia validate-registries --synthetic --json
```

With the plugin installed in the Synapse environment, the equivalent command is
`synapse work validate-registries --synthetic --json`. The example data is only
selected with `--synthetic`.

When validating an external private registry directory, supply it explicitly at
runtime via `--registry-dir /path/to/registries` or `ORDINANTIA_REGISTRY_DIR`.

## 2. Verify a Work-Graph Bundle Offline

Run the offline `VAL-01..VAL-33` validator against a JSON work bundle:

```bash
ordinantia validate --bundle path/to/bundle.json --json
```

A clean bundle exits with status `0`. A finding gives status `2`. Check
the `subject` of a `VAL-13` finding for the item ID.

### Check the priority score

Use an ID from the bundle to see the inherited band and the
`CPM-Submodular-WSJF` score.

```bash
ordinantia why ALPHA-1 --bundle path/to/bundle.json --json
```

Write a finite number of at least 0.1 hours in `requires.estimate_hours`.
Flat offline records can use `estimate_hours`. If both fields appear,
both must be valid and the flat field takes precedence. An invalid
estimate anywhere in the bundle stops `why` with status `4` before it
returns any score. Python callers should use a plain `int` or `float`.

The validator checks text in every field name and value, including
nested records. If a privacy rule matches, `VAL-31` names the item
without printing the matched text. An invalid estimate does not stop
this check. Keep sensitive information out of task records.

The score divides the effective cost of delay by the estimate, with a
floor of 0.25 hours for this calculation only. For example, a cost of
60 gives a score of 240 at either 0.1 or 0.25 hours and 30 at two hours.
If the estimate is absent, `why` uses one hour. The validator still
requires an estimate for every item except a container.

A flat offline record may set `strategic_weight`. Use a finite,
nonnegative JSON number. The default is 1. The work item schema
`work_item.v1` has no such field. Keep it out of native plans.

The weight scales the item's own cost of delay. For example, a weight
of 0 gives a task no cost of its own. If another task depends on it,
it still inherits that task's urgency. The optional `lambda_fan`
argument in Python controls the bonus for dependent tasks. It follows
the same numeric rules and defaults to 0.15.

The validator reports an invalid weight or an overflowing weighted
cost under `VAL-13`. Correct that item even if you requested the
priority of a different one. If an inherited cost or final score
exceeds the numeric range, `why` exits with status `4` and withholds
the explanation.

## 3. Run Local Repository Governance Gates

Before committing changes to an Ordinantia checkout, run the full local
preflight suite:

```bash
python3 -B tools/preflight.py --root . --base HEAD --json
```

Preflight verifies repository metadata, diff-aware SPDX copyright headers,
lossless image metadata hygiene, work-graph store isolation, workflow security
policy, and zero suppression markers.

## 4. Check critical paths and deadlines

Suppose the longest chain takes nine hours. A separate three-hour chain
must finish within two and a half hours. Its last task has six hours of
slack against the project finish, yet misses its own deadline by half
an hour. The two margins answer different questions.

Use a private native revision from `plan-write`. Supply the reviewed
file, registry and schema digests. Set the starting instant explicitly
in UTC. Keep the output private because paths contain item identifiers.

```bash
ordinantia plan-timing --file "$revision" --expect-sha256 "$revision_sha256" \
  --closed-plan "$registries" --expect-registry-sha256 "$registry_sha256" \
  --expect-work-schema-sha256 "$schema_sha256" --start-utc 2026-12-31T23:00:00Z
```

Use `synapse work plan-timing` with the same arguments in a paired
installation. The default summary shows one longest path and one path
to the tightest hard deadline. Equal paths use the smallest item ID at
each tie. Add `--item-id ID` to inspect one item or `--all-items` for the
full schedule. The calculation always covers the complete graph.

When both readers have the same revision, add `--compact-paths` to
replace long paths with one-based positions in the file. Short results
keep their original form. Positions refer to file order, even if the
schedule lists tasks in a different order. With the wrong revision they
can point to different tasks.

For a checked round trip, retain the full report digest independently.
Compute it with `ordinantia.jcs.rigor_canonical_digest` on the parsed
report. The trailing newline from the command is outside this digest.
Pass the decoded result in either form to
`ordinantia.plan_timing.expand_timing(path, report, expected=file_sha256, expected_digest=full_digest)`.
The function checks the file and returns the complete report. The
`expanded_sha256` field alone cannot establish which answer you expected.

| Result | Interpretation |
| --- | --- |
| `work_seconds` | Sum of estimates, counting each task once |
| `duration_seconds` | Time to finish with unlimited parallel work |
| `project_slack_seconds` | Delay possible without moving the end of the graph |
| `own_due_slack_seconds` | Margin to the item's own hard or soft date |
| `hard_slack_seconds` | Margin to the tightest hard date on this item or a dependent |
| `limiting_deadline` | ID of the item that sets that hard date |

Times use decimal strings in seconds. Start and finish offsets are
relative to the chosen instant. A negative margin means the date is
already out of reach under these assumptions. Zero leaves no margin.
A missing deadline yields `null`. Soft dates do not constrain prerequisites.

The model treats all work as outstanding. Containers add no hours.
A programme contributes its own estimate after its prerequisites.
Review `early_handoffs_assumed_done` for edges that may allow earlier
handover. The model waits for completion on these edges. Check
`unassigned_obligations` for duties with no task estimate in the graph.
Capacity, calendars, external waits and work already completed can change
the dates. No item is assigned or reordered.

Exit `0` reports a projection, even for late tasks. Exit `2` lists
review findings and withholds timing. Exit `4` means the input cannot
be used. Check the pins, the item ID and the UTC timestamp. Calculations
that would lose precision at 34 significant decimal digits stop.

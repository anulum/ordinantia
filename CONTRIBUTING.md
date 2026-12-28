<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Contributing

Contributions follow the local quality gates: fully annotated Python
(`mypy --strict`), `ruff check` and `ruff format`, 100% statement and branch
coverage on new behaviour, REUSE licence metadata, and strict documentation
builds. See [Validation](VALIDATION.md) and [Governance](GOVERNANCE.md).

## Install the Git checks

Use a fresh checkout with the default Git hooks directory. If your checkout
already has managed hooks or sets `core.hooksPath`, keep those controls in
place. Ask the maintainer how to integrate the checks before installing.

Run the following commands from the repository root in Bash. First activate
your development environment with the packages in
[requirements-dev.txt](requirements-dev.txt). The hooks use tools on
`PATH`. Follow the [CI setup](.github/workflows/pre-commit.yml) for
Actionlint, Gitleaks, Taplo, Typos and Vale. For the Markdown check use
Node.js 22 or newer and the [locked packages](.github/web-checks/package-lock.json).
Use a new temporary directory so installation cannot replace existing modules.

```bash
tools=$(mktemp -d "${TMPDIR:-/tmp}/ordinantia-tools.XXXXXXXX")
cp .github/web-checks/package*.json "$tools/"
npm ci --prefix "$tools" --ignore-scripts --no-audit --no-fund
export PATH="$tools/node_modules/.bin:$PATH"
pre-commit validate-config
pre-commit install --hook-type pre-commit --hook-type commit-msg --hook-type pre-push
```

Keep the environment active and the tools on `PATH` when committing or
pushing. Restore the same path in a new shell. Remove the temporary directory
when you no longer need the tools.

Git runs the staged checks before a commit, checks the message against
[the message policy](tools/check_commit_message.py) and runs the push
checks before sending changes. Confirm that all three hooks are executable.

```bash
(
  for hook in pre-commit commit-msg pre-push; do
    test -x "$(git rev-parse --git-path "hooks/$hook")" || exit 1
  done
  echo "All three hooks are executable"
)
```

To check the proposed push locally, run the hooks on the changed files.
Use the published commit as the base. The following example assumes
that `origin/main` still points to that commit.

```bash
pre-commit run --hook-stage pre-push --from-ref origin/main --to-ref HEAD
```

Git selects staged files for a commit. The Python, spelling, formatting
and prose hooks take the selected paths. The repository checks still
verify provenance, licences and security. GitHub runs the hooks over
all tracked files and checks the full test suite and type coverage.
See [the hook configuration](.pre-commit-config.yaml) for each check.

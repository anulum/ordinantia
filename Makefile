# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — local verification targets
.PHONY: test lint typecheck preflight reuse docs

test:
	pytest -q --cov=ordinantia --cov=tools --cov-branch --cov-fail-under=100

lint:
	ruff check src tools tests
	ruff format --check src tools tests

typecheck:
	mypy --strict src tools tests

preflight:
	python3 -B tools/preflight.py --root . --json

reuse:
	reuse lint

docs:
	mkdocs build --strict --clean --config-file mkdocs.yml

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

.PHONY: tlc
tlc:
	@set -eu; \
	work=$$(mktemp -d); \
	trap 'rm -rf -- "$$work"' EXIT; \
	cp specs/tla/UWGExecution.tla "$$work/"; \
	cp specs/tla/UWGExecution.tlc "$$work/UWGExecution.cfg"; \
	if [ -n "$${TLA2TOOLS_JAR:-}" ]; then \
		cp -- "$$TLA2TOOLS_JAR" "$$work/tla2tools.jar"; \
	else \
		curl -q --fail --silent --show-error --location --proto '=https' \
			--max-time 60 --retry 2 --output "$$work/tla2tools.jar" \
			https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar; \
	fi; \
	cd "$$work"; \
	echo '23fd7a13617b05a86f2ed3de0d86776968fa1f4096bbff2f5db98190728d091d  tla2tools.jar' | sha256sum -c -; \
	echo 'dcbe7bae2cd9e25b8bc9079feb1aea19a9857815d81267e86ca2a5bcc5c08cbe  UWGExecution.cfg' | sha256sum -c -; \
	timeout 180 java -Xmx1200m -XX:+UseParallelGC -Djava.io.tmpdir="$$PWD" \
		-Duser.home="$$PWD" -cp tla2tools.jar tlc2.TLC -workers 2 -fp 1 -seed 42 \
		-config UWGExecution.cfg UWGExecution.tla

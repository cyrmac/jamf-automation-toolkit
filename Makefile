.PHONY: test lint format

SHELL := /bin/bash

test:
	pytest

lint:
	ruff check src tests
	ruff format --check src tests
	find scripts packaging \( -name '*.sh' -o -name preinstall -o -name postinstall -o -name build.sh \) -print0 | xargs -0 shellcheck
	yamllint .github/workflows .pre-commit-config.yaml .yamllint.yml
	jamfkit assets check
	bash packaging/jamfkit-compliance/build.sh --check

format:
	ruff format src tests
	ruff check --fix src tests

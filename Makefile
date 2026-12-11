# make ci runs the same commands as .github/workflows/tests.yml.
# Needs the dev deps installed (pip install -r requirements-dev.txt); ruff comes from there, pinned to 0.17.6.
.PHONY: ci hooks

ci:
	! git grep -nP '[\x{2013}\x{2014}]' -- .
	shellcheck scripts/package.sh
	uvx ruff@0.17.6 check
	uvx ruff@0.17.6 format --check
	python3 tools/check_manifest.py
	pytest -q

# Point git at the tracked .githooks/ directory (pre-push runs make ci).
hooks:
	git config core.hooksPath .githooks

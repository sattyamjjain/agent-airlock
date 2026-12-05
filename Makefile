.PHONY: help test test-live coverage lint format bench benchmark test-badge egress-bench check-links check-docs-api check-docs check-changelog check-changelog-release check-benchmark-freshness check-benchmark-freshness-release check-registry-parity check-registry-parity-distance verify-corpus check-cve-catalog check-crypto-inventory

help:
	@echo "Targets:"
	@echo "  test                    Run the pytest suite (no coverage)"
	@echo "  test-live               Live API contract tests (needs ANTHROPIC_API_KEY; spends API credit)"
	@echo "  coverage                Run pytest with coverage"
	@echo "  lint                    Run ruff + mypy"
	@echo "  format                  Apply ruff format"
	@echo "  bench                   Run pytest-benchmark suite"
	@echo "  benchmark               Regenerate BENCHMARK.md (guard-suite block-rate corpus)"
	@echo "  test-badge              Regenerate the TEST-BADGE block in README.md"
	@echo "  egress-bench            Run the CVE egress-bench walker against tests/cves/fixtures/"
	@echo "  verify-corpus           Verify wild_payload_corpus MANIFEST.sha256"
	@echo "  check-links             Dead relative-link gate (every authored .md; docs/ pages link inside docs/)"
	@echo "  check-docs-api          Docs and example code must use agent_airlock API that exists"
	@echo "  check-cve-catalog       docs/cves/index.md matches the tests/cves/ suite"
	@echo "  check-crypto-inventory  docs/security/cryptography.md and the CBOM match src/agent_airlock's crypto use"
	@echo "  check-docs              mkdocs build --strict, built outside the tree (needs the [docs] extra)"
	@echo "  check-changelog         Drift gate (fails on any [Unreleased] entry while the version is a plain X.Y.Z)"
	@echo "  check-changelog-release Pre-tag gate (fails if [Unreleased] is empty; this repo's release flow never passes it)"
	@echo "  check-benchmark-freshness         Structural gate (dated rows; every docs/benchmarks/ page in the nav)"
	@echo "  check-benchmark-freshness-release Pre-tag gate (fails on a benchmark claim >30d old)"
	@echo "  check-registry-parity             Declared version must not outrun PyPI (distance and age)"
	@echo "  check-registry-parity-distance    Release gate: refuse to skip a version (distance only)"

verify-corpus:
	@python3 scripts/verify_corpus_manifest.py

test:
	python3 -m pytest tests/ -v --no-cov

# Calls the Anthropic API and spends API credit (under $1 a run; see tests/live/README.md).
# The default addopts ignore tests/live, so this names it and clears them. Each test also
# skips unless ANTHROPIC_API_KEY is set; records land in tests/live/.results/ (gitignored).
test-live:
	AIRLOCK_LIVE=1 python3 -m pytest tests/live -o addopts="" -m live -v

coverage:
	python3 -m pytest tests/

lint:
	ruff check src/ tests/
	ruff format --check src/ tests/
	mypy src/

format:
	ruff format src/ tests/
	ruff check --fix src/ tests/

bench:
	python3 -m pytest tests/benchmarks/ --benchmark-only --no-cov

benchmark:
	python3 scripts/generate_benchmark.py

test-badge:
	python3 scripts/update_test_badge.py

egress-bench:
	python3 scripts/egress_bench.py --format tap

check-links:
	python3 scripts/check_links.py

check-docs-api:
	python3 scripts/check_docs_api.py

# The catalog is generated from tests/cves/ docstrings. docs/cves/index.md told
# readers "CI runs `gen_cve_catalog.py --check` on every PR" from the day it was
# written, and no workflow ever did - the script was referenced by neither a
# workflow nor a Makefile target. test_cve_catalog_gate.py gates the committed
# file's *row count*, so a drifted title, CVSS or advisory URL would have shipped
# unnoticed. This is the gate the docs already promised.
check-cve-catalog:
	python3 scripts/gen_cve_catalog.py --check

# docs/security/cryptography.md and docs/security/cbom.cdx.json are generated from an AST walk
# of src/agent_airlock. The check also fails on a module that uses cryptography with no
# PURPOSE line in the script, a PURPOSE line for one that uses none, and a primitive the
# script cannot classify. Regenerate with `python3 scripts/gen_crypto_inventory.py --write`.
check-crypto-inventory:
	python3 scripts/gen_crypto_inventory.py --check

# The CI 'docs' job runs `mkdocs build --strict`, where a link that leaves the docs/
# tree is a warning and a warning is a failure. `make check-links` now refuses such a
# link too (pages under docs/ must link inside docs/), but strict mode fails on every
# other warning as well, so run this before pushing a docs change. Needs the [docs]
# extra.
# Build OUTSIDE the repo. `mkdocs build --strict` defaults to ./site/, which is
# gitignored but still leaves ~8M of stale HTML in the working tree between runs,
# and tooling that classifies a project by scanning for *.html then reads this
# Python library as a web app. CI (ci.yml) invokes mkdocs directly on a throwaway
# runner, so it is unaffected by this target.
check-docs:
	mkdocs build --strict -d $${TMPDIR:-/tmp}/agent-airlock-mkdocs-check

check-changelog:
	python3 scripts/check_changelog.py

check-changelog-release:
	python3 scripts/check_changelog.py --release

check-benchmark-freshness:
	python3 scripts/check_benchmark_freshness.py

check-benchmark-freshness-release:
	python3 scripts/check_benchmark_freshness.py --release

check-registry-parity:
	python3 scripts/check_registry_parity.py

check-registry-parity-distance:
	python3 scripts/check_registry_parity.py --distance-only

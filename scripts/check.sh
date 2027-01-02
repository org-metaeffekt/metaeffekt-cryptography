#!/usr/bin/env bash
#
# On-demand consistency check for the metaeffekt-cryptography repository.
#
# Runs the mechanical integrity checks locally (the ae-pattern-validator
# submodule that holds the cr-*.yaml single source of truth is not part of the
# external repository, so these cannot run in cloud CI — see
# management/content-update-plan.md §8.4).
#
# Slow check (opt-in with --tests / --all; runs first, because the consistency
# validator compares the documentation with the fresh surefire reports):
#   1. mvn test (ae-pattern-validator)         — validator test suite
#
# Fast checks (always run):
#   2. scripts/validate_consistency.py        — cross-file consistency checks
#   3. generate_status_tables_from_yaml.py     — autogen-freshness (--check)
#   4. scripts/check_locators.py               — cited sections and tables exist in the
#                                                source texts (.scratch/source-texts/, built with
#                                                check_locators.py --extract / --fetch-rfcs;
#                                                skipped when that folder is missing)
#
# The consistency validator fails when the surefire reports are older than the
# validator sources or the registry: run with --tests after changing YAML or Java.
#
# Usage:
#   scripts/check.sh            # fast checks only
#   scripts/check.sh --tests    # mvn test + fast checks
#   scripts/check.sh --all      # alias for --tests
#
# Exit status is non-zero if any selected check fails.

set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

RUN_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --tests|--all) RUN_TESTS=1 ;;
    -h|--help)
      sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *)
      echo "Unknown argument: $arg (use --tests, --all, or --help)" >&2
      exit 2 ;;
  esac
done

# The Python scripts need Python >= 3.10 with PyYAML. Use $PYTHON if set, else the
# workspace venv (.scratch/venv) if present, else python3 from the PATH.
if [ -z "${PYTHON:-}" ]; then
  if [ -x .scratch/venv/bin/python ]; then
    PYTHON=.scratch/venv/bin/python
  else
    PYTHON=python3
  fi
fi

FAILED=0

run_step() {
  local label="$1"; shift
  echo "==> $label"
  if "$@"; then
    echo "    OK: $label"
  else
    echo "    FAIL: $label" >&2
    FAILED=1
  fi
  echo
}

if [ "$RUN_TESTS" -eq 1 ]; then
  if [ -f ae-pattern-validator/pom.xml ]; then
    run_step "ae-pattern-validator test suite" \
      bash -c "cd ae-pattern-validator && mvn -B -q test"
  else
    echo "==> ae-pattern-validator test suite" >&2
    echo "    SKIP: submodule not checked out (ae-pattern-validator/pom.xml missing)" >&2
    echo
  fi
fi

run_step "Consistency validator" \
  "$PYTHON" scripts/validate_consistency.py

run_step "Autogen tables up to date" \
  "$PYTHON" scripts/generate_status_tables_from_yaml.py --check

run_step "Cited locators exist in the source texts" \
  "$PYTHON" scripts/check_locators.py

if [ "$FAILED" -eq 0 ]; then
  echo "ALL CHECKS PASSED"
else
  echo "SOME CHECKS FAILED" >&2
fi
exit "$FAILED"

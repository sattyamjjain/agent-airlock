#!/bin/bash -eu
# Installs agent-airlock (the Pydantic-only core) and packages each fuzz/fuzz_*.py target.
# --paths: fuzz/_references.py reads two references from benchmarks/, which is not installed.
pip3 install .
for fuzzer in "$SRC"/agent-airlock/fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer" --paths "$SRC/agent-airlock"
done

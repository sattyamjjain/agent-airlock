#!/bin/bash -eu
# Installs agent-airlock (the Pydantic-only core) and packages each fuzz/fuzz_*.py target.
pip3 install .
for fuzzer in "$SRC"/agent-airlock/fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done

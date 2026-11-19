#!/bin/bash
set -euo pipefail

make clean
make server
make test-unit
make test-fuzz
python3 tests/test_integration.py

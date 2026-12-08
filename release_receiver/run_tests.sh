#!/bin/sh
# Build (if needed) and run the full integration suite.
set -eu

cd "$(dirname "$0")"

: "${CC:=gcc}"
FIXTURES="${RR_FIXTURES:-/tmp/rr-fixtures}"
LA_PREFIX="${LA_PREFIX:-$(cd ../.la-build && pwd)}"

python3 -I tests/make_fixtures.py "$FIXTURES" >/dev/null
make CC="$CC" all

export RR_FIXTURES="$FIXTURES"
export LD_LIBRARY_PATH="$LA_PREFIX/.libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

./rr_tests
./rr_channels_tests
./rr_sub_tests
./rr_gateway_tests
python3 -I tests/test_resilience.py
python3 -I tests/test_gateway_cutover.py

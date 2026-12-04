#!/bin/sh
# Upstream's offline tests, run through a driver of the project: each test of the corpus (harness/corpus/TESTS.md
# says which tests of upstream/tests/TESTLIST it holds) printed by the driver, and compared, byte for byte, with
# upstream's expected output. INSIDE THE SANDBOX ONLY: this runs project code.
#   sh bee/upstream-tests.sh <driver> <generate> [<root>]
# <driver>: the reference (/out/reference of bee/reference/build-reference) or a unit's driver (build-unit's
# /out/driver); <generate>: build-reference's /out/generate, which holds the corpus. It prints each test that
# differs, and a last line « upstream tests: P passed, F failed, of N »; it ends with 1 when one failed.
set -eu
driver="$1" generate="$2" root="${3:-.}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$generate" --tests > "$work/list"
pass=0 failed=0
while read -r number name out; do
    "$generate" --test "$number" > "$work/case"
    if "$driver" --one < "$work/case" > "$work/got" 2> "$work/err" && cmp -s "$work/got" "$root/upstream/tests/$out"; then
        pass=$((pass + 1))
    else
        failed=$((failed + 1))
        echo "differs: $name (upstream/tests/$out)"
    fi
done < "$work/list"
echo "upstream tests: $pass passed, $failed failed, of $((pass + failed))"
[ "$failed" -eq 0 ]

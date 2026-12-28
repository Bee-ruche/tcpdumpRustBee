#!/bin/sh
# The project's quick check of ONE unit, for who writes it: the judge's own scripts and drivers, on cases drawn now.
#   sh bee/check.sh <unit>          INSIDE THE SANDBOX ONLY (AGENTS.md says how): this builds and runs project code
# It builds the unit's driver twice (two nonces; the first before all else: what does not compile is told at once) and
# the reference; for each build it draws the manifest's count of cases anew and compares the unit's answers with the
# reference's, file against file; then it runs every upstream test of the corpus through the unit's driver and compares
# with upstream's expected output.
# What the judge does that this does not: it draws its own cases when it judges; it runs each build twice, on the
# cases in two orders of its own; it bounds each build and each run in time and memory (bee/reference/project.json);
# it builds with rustc 1.75, edition 2021 (use nothing newer: this check says which rustc it used).
set -eu
LC_ALL=C
export LC_ALL
unit="${1:?usage: sh bee/check.sh <unit>   (the units: harness/units.txt)}"
grep -v '^#' harness/units.txt | awk '{ print $1 }' | grep -qx "$unit" || { echo "check: harness/units.txt names no unit $unit" >&2; exit 2; }
[ -f "port/$unit.rs" ] || { echo "check: no unit port/$unit.rs" >&2; exit 2; }
for tool in cc rustc ld.lld; do
    command -v "$tool" >/dev/null || { echo "check: no $tool inside this sandbox: use the sandbox's image (AGENTS.md)" >&2; exit 3; }
done
count=$(grep "\"$unit\": *{" bee/reference/project.json | sed -n 's/.*"cases": *\([0-9]*\).*/\1/p')
[ -n "$count" ] || { echo "check: the manifest names no unit $unit" >&2; exit 2; }
work=$(mktemp -d)
trap 'wait; rm -rf "$work"' EXIT
mkdir "$work/ref" "$work/cases" "$work/answers"
build_unit() {  # build_unit 1|2 NICENESS
    mkdir "$work/unit$1"
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' | BEE_SRC="$PWD" BEE_OUT="$work/unit$1" nice -n "$2" sh bee/reference/build-unit "$unit"
}
echo "check: building unit $unit (build 1)"
build_unit 1 0
echo "check: building the reference (upstream's C, with AddressSanitizer), then unit $unit again (build 2)"
BEE_SRC="$PWD" BEE_OUT="$work/ref" sh bee/reference/build-reference
build_unit 2 10 &  # (it gives way to the cases where processors are few: the generator's time is bounded)
second=$!
# The drivers read /cases/cases and write /answers/answers (the judge's paths); here they read and write the same
# files below a folder of this check's own, which BEE_ROOT names.
for build in 1 2; do
    [ "$build" = 1 ] || wait "$second"  # (beside the first build's cases, which one processor draws)
    seed=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    (cd "$work" && printf '%s\n' "$seed" | BEE_ROOT="$work" "$work/ref/generate" "$unit" "$count")
    BEE_ROOT="$work" "$work/ref/reference" "$unit"
    mv "$work/answers/answers" "$work/expected$build"
    BEE_ROOT="$work" "$work/unit$build/driver" || { echo "check: the driver of $unit failed (build $build, seed $seed)" >&2; exit 1; }
    cmp "$work/expected$build" "$work/answers/answers" || {
        echo "check: $unit does not print as upstream's C (build $build, seed $seed); the first case that differs:" >&2
        BEE_ROOT="$work" "$work/ref/generate" --first-difference "$work/cases/cases" "$work/expected$build" "$work/answers/answers" >&2 || true
        exit 1; }
done
echo "check: $unit prints as upstream's C on $count cases, drawn anew for each of two builds"
sh bee/upstream-tests.sh "$work/unit1/driver" "$work/ref/generate" .
echo "check: $unit passes ($(rustc --version | cut -d' ' -f1-2); the judge: rustc 1.75)"

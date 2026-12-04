#!/bin/sh
# Writes the corpus (harness/corpus/tests.bin and TESTS.md) from upstream's tests, with the system's libpcap:
#   docker build -t bee-tcpdump-corpus bee/corpus
#   docker run --rm --network none --read-only --tmpfs /tmp:rw,exec --user 65534:65534 \
#     --mount type=bind,source="$PWD",target=/work,readonly --mount type=bind,source=<a folder>,target=/out \
#     bee-tcpdump-corpus sh /work/bee/corpus/make.sh /work /out
# then copy /out's two files to harness/corpus/. The check on each pull request does the same and compares.
set -eu
root="${1:-.}" out="${2:-harness/corpus}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc -O1 -std=gnu99 -Wall -Wextra -Werror -o "$work/mkcorpus" "$root/bee/corpus/mkcorpus.c" -lpcap
"$work/mkcorpus" "$root/upstream/tests" "$out/tests.bin" "$out/TESTS.md"

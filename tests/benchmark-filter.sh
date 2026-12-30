#!/bin/sh
# Separate processes make maximum RSS comparable across cases. RSS includes the
# Lisp runtime, input copies and transient allocations, not just filter overhead.
set -eu
: "${SBCL:=sbcl}"
: "${FILTER_BENCH_RUNS:=3}"
: "${FILTER_BENCH_BYTES:=16777216}"
: "${FILTER_BENCH_DENSE_HITS:=1024}"
export FILTER_BENCH_RUNS FILTER_BENCH_BYTES
for FILTER_BENCH_WORKERS in 1 6; do
    export FILTER_BENCH_WORKERS
    for FILTER_BENCH_HITS in 0 "$FILTER_BENCH_DENSE_HITS"; do
        export FILTER_BENCH_HITS
        /usr/bin/time -f 'process peak RSS: %M KiB' "$SBCL" --script tests/benchmark-filter.lisp
    done
done

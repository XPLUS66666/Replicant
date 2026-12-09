#!/bin/bash
# Run the built fuzzer pinned to CPUs 8-19. Usage: zf.sh <zfuzz args...>
DEST=${ZFUZZ_HOME:-/root/zfuzz}
cd "$DEST" || exit 1
exec taskset -c ${ZFUZZ_CPUS:-8-19} "$DEST/target/fuzz/zfuzz" "$@"

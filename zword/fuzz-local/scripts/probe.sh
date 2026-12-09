#!/bin/bash
# Reports which fuzzing tools are already installed. Installs nothing.
export PATH=$HOME/.cargo/bin:$PATH
echo "== cargo subcommands =="
cargo --list 2>/dev/null | grep -Ei "fuzz|afl|hfuzz"
echo "== toolchains =="
rustup toolchain list
echo "== binaries =="
which afl-fuzz honggfuzz cargo-fuzz
ls $HOME/.cargo/bin
echo "== machine =="
nproc
free -g | head -2
echo "== corpus =="
ls /root/zword-bench/
ls /root/zword-bench/corpus | wc -l
ls -laSr /root/zword-bench/corpus/ | head -60

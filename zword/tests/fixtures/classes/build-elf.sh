#!/bin/sh
# Rebuild the source-only GCC ELF analysis fixture with GCC 13 and Binutils 2.42.
set -eu
export LC_ALL=C

source_dir=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "${1:?usage: build-elf.sh OUTPUT_DIRECTORY}"
output_dir=$(cd "$1" && pwd -P)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

cxx=${ELF_CXX:-g++-13}
cc=${ELF_CC:-gcc-13}
linker=${ELF_LD:-ld}

cd "$source_dir"
"$cxx" -O2 -g0 -DZW_FREESTANDING -ffreestanding -fPIC -fno-stack-protector \
    -fno-exceptions -fno-threadsafe-statics -c hier.cpp -o "$scratch/hier.o"
"$cc" -O2 -g0 -ffreestanding -fPIC -fno-stack-protector \
    -c hier_elf_support.c -o "$scratch/hier_elf_support.o"

# Link only the two local objects. The three ABI anchor names remain undefined
# for the analysis tests to recover from their real dynamic relocations.
"$linker" -shared --emit-relocs --version-script=hier_elf.map --eh-frame-hdr \
    --hash-style=both --build-id=sha1 -z noexecstack -z relro -z now -z ibtplt \
    -e zw_entry -t -Map="$output_dir/hier-gcc-O2.link-map.txt" \
    "$scratch/hier.o" "$scratch/hier_elf_support.o" -o "$output_dir/hier-gcc-O2"

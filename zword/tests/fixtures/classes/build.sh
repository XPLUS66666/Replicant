#!/bin/bash
# Build the known hierarchies under a separate output directory on Linux.
# Use build-mingw.sh for the PE/Itanium fixture from MinGW GCC.
set -euo pipefail
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output_dir=${1:?usage: build.sh OUTPUT_DIRECTORY}
llvm_bin=${LLVM_BIN:-/usr/lib/llvm-18/bin}
msvc_timestamp=${MSVC_TIMESTAMP:-1795566245}
mkdir -p -- "$output_dir"
output_dir=$(cd -- "$output_dir" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd -- "$source_dir"

for opt in O0 O2; do
  g++ "-$opt" -g0 -o "$output_dir/hier-gcc-$opt" hier.cpp
  "$llvm_bin/clang++" "-$opt" -g0 -o "$output_dir/hier-clang-$opt" hier.cpp
  g++ "-$opt" -g0 -s -o "$output_dir/hier-gcc-$opt-stripped" hier.cpp
  g++ "-$opt" -g0 -fno-rtti -o "$output_dir/hier-gcc-$opt-nortti" hier.cpp

  # PE, MSVC ABI (RTTI as MSVC lays it out).
  "$llvm_bin/clang++" --target=x86_64-pc-windows-msvc -DZW_FREESTANDING \
    -fno-exceptions "-$opt" -c hier.cpp -o "$scratch/hier-msvc-$opt.obj"
  "$llvm_bin/clang" --target=x86_64-pc-windows-msvc -c msvc_support.c -o "$scratch/msvc_support.obj"
  "$llvm_bin/lld-link" /entry:zw_entry /subsystem:console /nodefaultlib \
    "/timestamp:$msvc_timestamp" \
    "/out:$output_dir/hier-msvc-$opt.exe" "$scratch/hier-msvc-$opt.obj" "$scratch/msvc_support.obj"

  # Mach-O arm64, Itanium ABI; the type_info vtables stay dyld binds as in real binaries.
  "$llvm_bin/clang++" --target=arm64-apple-macos13 -DZW_FREESTANDING \
    -fno-exceptions "-$opt" -c hier.cpp -o "$scratch/hier-macho-$opt.o"
  "$llvm_bin/ld64.lld" -arch arm64 -platform_version macos 13.0 13.0 -dylib \
    -undefined dynamic_lookup -install_name "@rpath/hier-macho-$opt.dylib" \
    -o "$output_dir/hier-macho-$opt.dylib" "$scratch/hier-macho-$opt.o"
done
ls -la -- "$output_dir"

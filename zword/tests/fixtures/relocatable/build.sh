#!/bin/sh
# Rebuild the relocatable test objects and their reference dumps (WSL Ubuntu
# 24.04: GCC 13, Clang 18, Binutils 2.42, MinGW-w64 GCC with the Win32 thread
# model, and LLVM 18). See README.md for the exact comparison procedure.
set -eu
cd "$(dirname "$0")"
mingw_cc=${MINGW_CC:-x86_64-w64-mingw32-gcc-win32}
gcc -c -O2 -fcommon -o demo-x86_64.o demo.c
clang --target=aarch64-linux-gnu -c -O2 -fcommon -o demo-aarch64.o demo.c
gcc -c -O2 -mcmodel=kernel -fno-pic -mno-red-zone -ffreestanding \
    -fno-asynchronous-unwind-tables -o module-x86_64.o module.c
"$mingw_cc" -c -O2 -o demo-mingw-x86_64.obj demo.c
clang --target=x86_64-pc-windows-msvc -c -O2 -o demo-msvc-x86_64.obj demo.c
clang --target=aarch64-pc-windows-msvc -c -O2 -o demo-msvc-arm64.obj demo.c
clang --target=arm64-apple-ios15 -c -O2 -o demo-arm64-apple.o demo.c
clang --target=x86_64-apple-macos12 -c -O2 -o demo-x86_64-apple.o demo.c
gcc -O2 -mcmodel=medium -c -o big-gcc-medium.o big.c
clang --target=aarch64-linux-gnu -O2 -c -o big64-clang-aarch64.o big64.c
rm -f libdemo.a libdemo-coff.a demo-import.lib
ar rcD libdemo.a demo-x86_64.o module-x86_64.o
x86_64-w64-mingw32-ar rcD libdemo-coff.a demo-mingw-x86_64.obj
llvm-lib /machine:x64 /def:demo.def /out:demo-import.lib
for f in demo-x86_64.o demo-aarch64.o module-x86_64.o big-gcc-medium.o big64-clang-aarch64.o; do
    readelf -W -S -s -r "$f" > "$f.readelf.txt"
    llvm-objdump -d -r "$f" > "$f.objdump.txt"
done
for f in demo-mingw-x86_64.obj demo-msvc-x86_64.obj demo-msvc-arm64.obj; do
    llvm-objdump -d -r -t -h "$f" > "$f.llvm-objdump.txt"
    llvm-readobj --sections "$f" > "$f.llvm-readobj.txt"
done
for f in demo-arm64-apple.o demo-x86_64-apple.o; do
    llvm-objdump -d -r --macho "$f" > "$f.llvm-objdump.txt"
    llvm-objdump --macho --private-header "$f" >> "$f.llvm-objdump.txt"
done
ar tv libdemo.a > libdemo.a.ar-tv.txt
x86_64-w64-mingw32-ar tv libdemo-coff.a > libdemo-coff.a.ar-tv.txt
llvm-nm demo-import.lib > demo-import.lib.llvm-nm.txt 2>&1
llvm-objdump -a demo-import.lib > demo-import.lib.llvm-objdump.txt 2>&1 || true

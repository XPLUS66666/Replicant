#!/bin/bash
# Build the PE/Itanium class-analysis fixture on Linux with MinGW GCC.
set -euo pipefail
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output_dir=${1:?usage: build-mingw.sh OUTPUT_DIRECTORY}
mkdir -p -- "$output_dir"
output_dir=$(cd -- "$output_dir" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd -- "$scratch"

# These three imported data symbols let the linker produce real MinGW
# pseudo-relocations. The analysis tests only read the PE. No DLL is needed.
cat > fixture-rtti.def <<'EOF'
LIBRARY fixture-rtti.dll
EXPORTS
    _ZTVN10__cxxabiv117__class_type_infoE DATA
    _ZTVN10__cxxabiv120__si_class_type_infoE DATA
    _ZTVN10__cxxabiv121__vmi_class_type_infoE DATA
EOF
x86_64-w64-mingw32-dlltool --deterministic-libraries -d fixture-rtti.def -l fixture-rtti.a

# Satisfy the entry that GNU ld references when it emits pseudo-relocations.
# The fixture is input to a static analysis test and has no runtime.
printf '%s\n' 'void _pei386_runtime_relocator(void) {}' |
  x86_64-w64-mingw32-gcc-posix -O2 -g0 -fno-ident -ffreestanding -x c -c - -o fixture-relocator.o

cp -- "$source_dir/hier.cpp" .
x86_64-w64-mingw32-g++-posix -O2 -g0 -fno-ident -fno-exceptions -ffreestanding \
  -DZW_FREESTANDING -c hier.cpp -o hier.o
x86_64-w64-mingw32-g++-posix -nostdlib \
  -Wl,--entry,zw_entry,--subsystem,console,--enable-auto-import,--enable-runtime-pseudo-reloc,--no-insert-timestamp \
  -o hier-mingw-O2.exe hier.o fixture-rtti.a fixture-relocator.o
cp -- hier-mingw-O2.exe "$output_dir/"

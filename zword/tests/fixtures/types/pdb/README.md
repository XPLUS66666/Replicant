# PDB reader fixtures

Small PE + PDB pairs for `src/types/pdb.rs`, built from the freestanding
sources here (no headers, no C runtime) with LLVM 18 on Ubuntu 24.04
(`Ubuntu clang version 18.1.3 (1ubuntu1)`, `lld-link` and `llvm-pdbutil`
from the same release).

| files | source | target |
|---|---|---|
| `t64.exe`, `t64.pdb` | `t.c` | x86_64-pc-windows-msvc |
| `t32.exe`, `t32.pdb` | `t.c` | i686-pc-windows-msvc |
| `ta64.exe`, `ta64.pdb` | `t.c` | aarch64-pc-windows-msvc |
| `c64.exe`, `c64.pdb` | `c.cpp` | x86_64-pc-windows-msvc (C++) |

## Build

Run these commands from the repository root on Ubuntu 24.04 with `clang-18`,
`lld-18`, and `llvm-18` at `1:18.1.3-1ubuntu1`. Use the specified build
directory so object paths in the PDB are reproducible and have no workstation
account names. Use the LF bytes from the Git source blobs for `t.c` and `c.cpp`.
On a Windows checkout that converts line endings, obtain these two files with
`git show HEAD:tests/fixtures/types/pdb/t.c` and
`git show HEAD:tests/fixtures/types/pdb/c.cpp` before running the commands.

```sh
set -eu
export LC_ALL=C
mkdir -m 700 /tmp/zword-pdb-fixtures
cp tests/fixtures/types/pdb/t.c tests/fixtures/types/pdb/c.cpp /tmp/zword-pdb-fixtures/
cd /tmp/zword-pdb-fixtures

build_pair() {
    stem=$1
    target=$2
    machine=$3
    source=$4
    shift 4

    clang-18 --target="$target" -c -g -gcodeview -O0 \
        -fdebug-compilation-dir=/zword/fixtures/pdb "$@" "$source" -o "$stem.obj"
    lld-link-18 /machine:"$machine" /entry:main /nodefaultlib /subsystem:console /debug \
        /timestamp:0 /pdb:"$stem.pdb" /pdbaltpath:"$stem.pdb" \
        /pdbsourcepath:/zword/fixtures/pdb /out:"$stem.exe" "$stem.obj"
}

build_pair t64 x86_64-pc-windows-msvc x64 t.c
build_pair t32 i686-pc-windows-msvc x86 t.c
build_pair ta64 aarch64-pc-windows-msvc arm64 t.c
build_pair c64 x86_64-pc-windows-msvc x64 c.cpp -fno-exceptions -fno-rtti
```

PDBs generated this way use neutral source and object paths. The PE CodeView
(RSDS) record embeds its sibling PDB basename. Keep each executable and PDB
together and verify the GUID and age match when replacing fixtures. Older
copies may carry the original build paths. The Rust tests read the matching
GUID and age from the executable and the PDB.

The documented LLVM 18 recipe reproduces all eight checked-in binaries from
LF source bytes. The ARM64 PE's final 16 bytes of `.text` raw alignment padding
are zero. They are outside its `0x1f0` virtual section and do not encode code.
An older fixture carried `0xcc` in those bytes, which made the PE differ from
the documented recipe while leaving its PDB identity and analysis unchanged.

## Checking facts

The expected values in the tests come from

```sh
llvm-pdbutil-18 dump -summary -types -symbols -modules -globals -publics -section-headers t64.pdb
```

(the same for the other three). What the fixtures exercise:

- `t.c`: an enum with a negative enumerator (stored as `LF_ULONG`), bitfields
  (`LF_BITFIELD`), a union, a struct with a nested anonymous struct
  (`Node::<unnamed-tag>`) and an anonymous union (flattened by clang),
  arrays (also two-dimensional), a function pointer, `const` and `volatile`
  (`LF_MODIFIER`), forward references (`fwdref`) with and without a
  definition (`struct Opaque`), typedefs (`S_UDT`) of base types and of a
  struct, globals (`S_GDATA32`, `S_LDATA32`), functions with parameters and
  locals (`S_LOCAL` + `S_DEFRANGE_FRAMEPOINTER_REL` on x64 and x86,
  `S_DEFRANGE_REGISTER_REL` on `ARM64_SP` and on the x86 `VFRAME`) and a
  nested `S_BLOCK32` scope, a static function (`S_LPROC32`).
- `c.cpp`: classes with single and multiple inheritance (`LF_BCLASS`), a
  vtable (`LF_VFUNCTAB`), static members (`LF_STMEMBER`), methods
  (`LF_ONEMETHOD`, `LF_MFUNCTION`), nested types (`LF_NESTTYPE`), a scoped
  enum with an `unsigned char` base, references (lvalue `&`, rvalue `&&`,
  reference to pointer), a namespace, unique (decorated) names, and public
  symbols (`S_PUB32`) that give the mangled linkage names.

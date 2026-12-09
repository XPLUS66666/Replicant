# Mach-O fixup fixtures

- `builder.rs`: assembles synthetic Mach-O images byte by byte for
  `tests/macho_fixups.rs`, `tests/hostile_inputs.rs` and the unit tests of
  `src/macho_fixups.rs`.
- `lld-arm64-chained.dylib`: built by a real toolchain from
  `lld-arm64-chained.c` (Ubuntu clang 18.1.3 and ld64.lld 18 in WSL Ubuntu
  24.04):

  ```text
  clang-18 -target arm64-apple-macos13 -c lld-arm64-chained.c -o a.o
  ld64.lld-18 -arch arm64 -platform_version macos 13.0 13.0 -dylib \
      -undefined dynamic_lookup -fixup_chains a.o -o a.dylib
  mv a.dylib lld-arm64-chained.dylib
  ```

  Link under `a.dylib` to reproduce the tracked install name and linker layout.

  lld 18 refuses `-fixup_chains` for `-arch arm64e` ("only supported on
  x86_64 and arm64 targets") and links an `-arch arm64e` object without it
  as plain arm64, so no arm64e fixture could be built here; the arm64e
  formats are covered by the synthetic images and by the real
  BootabilityBrain check. The independent reading the test compares against
  is `llvm-objdump-18 --macho --dyld-info` and `--chained-fixups`:

  ```text
  __DATA_CONST __got   0x4000  0x8000000000000000 bind   0x0    flat-namespace _puts
  __DATA       __data  0x8000  0x0010000000000450 rebase             0x450
  __DATA       __data  0x8008  0x00000000000004B8 rebase             0x4B8
  pointer_format = 2 (DYLD_CHAINED_PTR_64) for __DATA_CONST and __DATA
  dyld chained import[0]: lib_ordinal = -2 (flat-namespace), name _puts
  ```

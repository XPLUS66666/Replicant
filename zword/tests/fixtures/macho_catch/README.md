# Mach-O catch handler fixture

`lld-arm64-catch` is a thin arm64 macOS executable built by a real toolchain from
`lld-arm64-catch.cpp` (Ubuntu clang 18.1.3 and ld64.lld 18 in WSL Ubuntu 24.04). It has no
headers and no standard library: `libc++.tbd` is a hand-written stub that names
`/usr/lib/libc++.1.dylib` and the nine runtime symbols the object refers to, so the linker binds
`___gxx_personality_v0` to libc++ through chained fixups, as on macOS.

```text
clang++-18 -target arm64-apple-macos13 -O1 -fno-inline -nostdinc++ -fexceptions \
    -c lld-arm64-catch.cpp -o catch.o
ld64.lld-18 -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _main \
    catch.o libc++.tbd -o lld-arm64-catch
```

34,288 bytes, SHA-256 `0f001b8cc3d79b4f56db61d0a191cd6c8b6ef574722eb53dc22452d302d1c875`.

What the tests in `src/sweep/action_pad_tests.rs` rely on, read with `llvm-objdump-18 --macho -d`
and `--unwind-info`:

| Function | Address | Landing pad | Action | Calls made only behind the pad |
| --- | --- | --- | --- | --- |
| `_guarded` | `0x100000530` | `0x100000554` | catch | `bl _only_from_catch` at `0x10000055c` |
| `_cleaned` | `0x10000056c` | `0x1000005a4` | none (cleanup) | `bl __ZN5GuardD1Ev` at `0x1000005ac` |
| `_both` | `0x1000005bc` | `0x1000005f8` | catch, then cleanup | `bl _only_from_catch` at `0x100000614`, `bl __ZN5GuardD1Ev` at `0x100000628` |

`_only_from_catch` (`0x100000518`) has no other caller. The executable is never run.

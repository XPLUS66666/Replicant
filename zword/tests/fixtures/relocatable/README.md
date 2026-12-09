# Rebuild the relocatable fixtures

Run [the recipe](build.sh) from a disposable copy of this directory. The pinned
environment is Ubuntu 24.04 with x86-64 GCC 13.3, GNU Binutils 2.42, LLVM 18.1.3,
and MinGW-w64 GCC 13.2 with the Win32 thread model. Make the unversioned LLVM
commands in the recipe point to those LLVM 18 tools. The recipe's `gcc`, `ar`
and `readelf` commands use the x86-64 GNU tools. On an ARM64 host, map those
names to their x86-64 GNU cross equivalents.

```sh
x86_64-w64-mingw32-gcc-win32 -v
LC_ALL=C TZ=Etc/GMT-7 sh build.sh
```

The compiler should report `Thread model: win32`. Set `MINGW_CC` to an
alternate path if it identifies the same Win32-model compiler. The original
archive listings use UTC+07:00. The pinned time zone reproduces the displayed
timestamps in the two `ar tv` reports. The archive member bytes are
independent of this setting.

Expect the generated files to match the tracked files except for the two
Clang MSVC-target objects. LLVM 18 writes the current Unix time into bytes
4 through 7 of their COFF file headers, counting from zero. Compare the
bytes outside that field and retain the original object files for review.

```sh
python3 - /path/to/tracked-fixtures /path/to/rebuilt-fixtures <<'PY'
from pathlib import Path
import sys

tracked, rebuilt = map(Path, sys.argv[1:])
for name in ("demo-msvc-x86_64.obj", "demo-msvc-arm64.obj"):
    old, new = ((directory / name).read_bytes() for directory in (tracked, rebuilt))
    if len(old) < 20 or len(new) < 20 or old[:4] != new[:4] or old[8:] != new[8:]:
        raise SystemExit(f"COFF object differs outside the timestamp: {name}")
PY
```

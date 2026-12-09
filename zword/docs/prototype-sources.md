# Prototype database: sources, rules and regeneration

`src/decompile/protos` holds an embedded database of function prototypes that the
decompiler uses to name and type calls to imported functions. `src/decompile/abi.rs`
holds the calling-convention tables that turn a prototype into argument locations.

A row is a **declaration**: what a header says about a symbol name. It is not an
observation about any binary. A consumer that types a call from a row must label
the result as prototype-derived and carry the row ID, and must surface how the
name matched (`Lookup::basis`, `Lookup::name`).

## What is checked in

| File | Content |
| --- | --- |
| `src/decompile/protos/win32.rs` | generated table, family `windows` |
| `src/decompile/protos/libc.rs` | generated table, family `posix` |
| `src/decompile/protos/digest.rs` | generated: `PROTO_DB_DIGEST`, `PROTO_DB_ROWS`, `PROTO_DB_SOURCES` |
| `src/decompile/protos/mod.rs` | hand-written: encoding, type model, lookup |
| `src/bin/zword-protogen.rs` | generator and inspection tool |
| `scripts/prototypes/msdocs_windows.py` | writes `msdocs-windows.h` from Microsoft's API documentation |
| `scripts/prototypes/msdocs-windows.h` | generated: declarations that replace the Wine-derived (LGPL) rows |
| `scripts/prototypes/msdocs-windows-sources.tsv` | the documentation page behind each of those declarations |
| `scripts/prototypes/compare_rows.py` | row-by-row comparison of two `dump-resolved` outputs |
| `scripts/prototypes/msdocs-windows-diff.tsv` | that comparison for the replaced rows, old MinGW-w64 rows against the documentation rows |
| `scripts/prototypes/posix_sources.py` | prepares the `posix` inputs (musl release, FreeBSD headers); writes `posix-bsd.h` |
| `scripts/prototypes/posix-abi.h` | hand-written glibc ABI type definitions, prepended to the musl unit |
| `scripts/prototypes/posix-facts.h` | hand-written declarations: glibc-specific entry points and ABI corrections |
| `scripts/prototypes/posix-bsd.h`, `posix-bsd.version` | generated: declarations from FreeBSD's headers, and the FreeBSD release |
| `scripts/prototypes/posix-diff.tsv` | every `posix` row, old glibc-derived table against the new one |
| Locally retained benchmark import manifest | import names of the benchmark binaries |

Current database: 17,628 rows (15,561 `windows`, 2,067 `posix`),
`sha256:d404a20bdd2fed7d224dda223043559ab603817cd63b4a974c970d1cea2eb959`.
The table data is 1,577,470 bytes (1,463,221 + 114,249) of read-only statics with
no relocations. Before the glibc-derived `posix` rows were replaced (2026-12-07)
it had 18,779 rows (3,218 `posix`),
`sha256:7f567d92982b5112be7c4b338cb78177acea87b4e8de79fbf59fc9820ad49167`.
Before the Wine-derived rows were replaced (2026-12-06) the
database had 18,793 rows (15,575 `windows`),
`sha256:c12b3517221930559e0a629113787cf299b39065168f019b8d4cc441a87e8c3e`;
the binary sizes below are from that time. Measured on the release build for `x86_64-pc-windows-gnu`,
`zword.exe` is 20,301,142 bytes with `abi` and `protos` compiled in and 18,508,526
bytes when built from the commit before they were added (`eb1c2e4`), same
toolchain and flags: 1,792,616 bytes added (9.7%).

Typical use:

```rust
use zword::decompile::{abi::AbiId, protos};

let family = protos::Family::for_format("pe").unwrap();
let found = protos::lookup(family, Some("KERNEL32.dll"), "CreateFileW").unwrap();
let platform = AbiId::default_for("pe", "x86_64").unwrap();
let locations = found.prototype.assign(platform).unwrap();
// found.basis, found.name: how the library and the name matched
// found.prototype.row_id(): provenance of anything rendered from the row
// locations.params[i].place: register or stack slot of argument i
```

`PROTO_DB_DIGEST` is the digest of the whole database. A pipeline that uses the
tables pins it in its semantic profile, so regenerating the tables with different
content is a profile change. `tests/prototypes.rs` pins the three digests and
recomputes them from the compiled-in arrays.

## Only API facts are extracted

The generator keeps, per function: the symbol name, the return and parameter
types (as typedef names and their structure), the parameter names, the calling
convention keyword, whether the function is variadic and whether it is declared
`noreturn`, and the name of the declaring header. No comments, macros, inline
function bodies, structure layouts or other header text are copied.

## Sources

### Family `windows`

Header package: **MinGW-w64 14.0.0 (UCRT)** as shipped in the WinLibs build
`gcc-16.2.0-mingw-w64ucrt-14.0.0-r3` (packaged 2026-10-18), x86_64 target, installed
on the generation machine. Set `MINGW_ROOT` to your MinGW installation root.
The preprocessor is the package's `gcc.exe` 16.2.0 with `-E -std=gnu17`.

The header rows come from 281 headers. Their licence notices, counted over the
headers that contribute rows:

| Notice in the header | Headers | Rows |
| --- | ---: | ---: |
| mingw-w64 runtime, "no copyright assigned ... placed in the Public Domain" (`DISCLAIMER.PD`) | 187 | 9,029 |
| mingw-w64 runtime, "refer to the file DISCLAIMER" (Zope Public License 2.1) | 82 | 3,851 |
| ReactOS DDK / w32api, "THIS SOFTWARE IS NOT COPYRIGHTED ... public domain" (`ddk/*.h`, GDI+ flat API, HID, event tracing) | 10 | 2,198 |
| Zope Public License 2.1 named explicitly (`winusb.h`) | 1 | 31 |
| MIT-style notice (`pthread_time.h`) | 1 | 15 |
| Microsoft API documentation (`msdocs` unit, below) | - | 404 |
| manual rows (below) | - | 33 |

### Rows written from Microsoft's documentation (replacing the LGPL rows)

Twenty-nine MinGW-w64 headers come from Wine and carry a GNU LGPL 2.1-or-later
notice, in the header or in the IDL that WIDL generated it from (DirectX,
WinHTTP, WIC, Windows Web Services, UI Automation, XmlLite, `propvarutil.h`,
`mscat.h`, ...). They contributed 418 rows. `regen` no longer takes a function
declaration from any header whose text, or whose WIDL source IDL, contains
"Lesser General Public"; it checks every declaring header, so the set is not a
fixed list (the run reports 41 such headers, 558 declarations; only the 29
headers above had declarations that won a row).

The same functions are declared instead by the `msdocs` translation unit:
`scripts/prototypes/msdocs-windows.h`, written by
`scripts/prototypes/msdocs_windows.py` from Microsoft's public API
documentation, appended to a base of MinGW-w64 headers without an LGPL notice
(`WINDOWS_DOCS_BASE`; `regen` fails if the base reaches an LGPL header). Its
rows are flagged `RowSource::Manual`, and `Prototype::header` gives the
documented header (`winhttp.h`). They are listed first, so they win over any
other declaration of the same name.

| Source of a replaced row | Rows |
| --- | ---: |
| Learn reference page of a MicrosoftDocs/sdk-api topic (the syntax block on learn.microsoft.com; the repository Markdown has none) | 378 |
| Syntax block in MicrosoftDocs/win32 Markdown (`D3DPERF_*`, `CryptCATCDFEnumMembersByCDFTagEx`, `TF_InvalidAssemblyListCacheIfExist`) | 9 |
| Learn "previous versions" reference (XmlLite, DirectSound, `DirectInput8Create`) | 11 |
| Written from such a page that documents the generic or the DirectX 8 form (`DirectSoundEnumerateA/W`, `DirectSoundCaptureEnumerateA/W`, `DirectSoundCaptureCreate`, `DirectSoundFullDuplexCreate`) | 6 |
| Removed: no Microsoft documentation found (`DROPPED` in the script: nine undocumented WinHTTP proxy exports, `XInputGetStateEx`, `XInputGetCapabilitiesEx`, `XAudio2CreateWithVersionInfo`, `GetdfDIJoystick`, `CryptCATGetCatAttrInfo`) | 14 |

Types: a type name the base does not define is declared from the type's own
Learn page (`ns-`/`ne-` syntax block, `nc-` callback, or an `nn-` interface
page, which makes it a struct of that name), or from `HAND_TYPES` in the script,
each with its source page. Callback names become function types when a
declaration uses `NAME *`, pointer types otherwise. `REFIID`, `REFGUID`,
`REFPROPVARIANT` and the like are macros in C and are written expanded. The
documentation omits the calling convention: every replaced row was
`__stdcall` and the functions are WINAPI/STDAPI exports, so the rows are
`__stdcall`.

Microsoft's win32metadata was considered first. Its repository is MIT, but the
NuGet package (and the identical GitHub release asset) that carries
`Windows.Win32.winmd`, version 71.0.45-preview, declares the Windows SDK licence
terms (`sdk_license.txt`, `requireLicenseAcceptance`), and the repository states
that it does not change the licences of the SDK headers it is built from. It
was therefore not used.

Inputs of the last run: MicrosoftDocs/sdk-api `656e9656bfaef34dd29cd7ee9e1146aec17e924c`
(2026-10-09) and MicrosoftDocs/win32 `bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583`
(2026-11-11), blob-less sparse clones, and the Learn pages fetched on
2026-12-06. Both repositories license their code (syntax blocks) under MIT and
their prose under CC-BY-4.0; the MIT text is in
`licenses/prototypes/MicrosoftDocs-LICENSE-CODE.txt`. No page text other than
names and types is kept.

**Old against new.** `compare_rows.py` compares every replaced row of the
MinGW-w64 table with its documentation row after expanding all typedefs
(`scripts/prototypes/msdocs-windows-diff.tsv`). Each row is counted once, under
its strongest difference:

| Strongest difference | Rows | What differs |
| --- | ---: | --- |
| none | 20 | identical after typedef expansion, names included |
| parameter names only | 245 | the Wine headers leave most WinHTTP, web services and DirectX parameters unnamed or name them differently; the rows now carry the documented names (374 rows gain or change at least one name) |
| typedef spelling only | 123 | same type under another name, most often MinGW's `WINBOOL` / `BOOL`, then `const char *` / `LPCSTR`, `const void *` / `LPCVOID`, a UI Automation `enum X` / typedef `X`, `HUIANODE` as `HANDLE` typedef |
| struct tag only | 11 | `URL_COMPONENTS` / `_WINHTTP_URL_COMPONENTS` and four other WinHTTP structures; DirectSound `_DSBUFFERDESC` / `DSBUFFERDESC`; `IDirectSoundCapture` / `IDirectSoundCapture8` (`DirectSoundCaptureCreate8`); `IUnknown *` / `ISequentialStream *` (`CreateXmlWriterOutputWithEncodingCodePage`, `...EncodingName`, as documented) |
| pointee constness | 1 | `DirectSoundCreate`: `LPGUID` as documented, `LPCGUID` in the Wine header |
| pointee or enum | 2 | `PropVariantCompareEx` unit: `enum PROPVAR_COMPARE_UNIT` (the documented enumeration) for `int`; `TTLoadEmbeddedFont`: `READEMBEDPROC` is `void *`, as the page only says it points to the client's callback (was a `cdecl` function pointer) |
| value type | 2 | `D3DPERF_SetOptions` returns `int` as documented (`void` in the Wine header); `XAudio2Create`'s processor is a `UINT32` bit mask as documented (an `enum` in the Wine header); both 4 bytes |
| row removed | 14 | the undocumented exports listed above |

No row changed arity, calling convention, variadic or `noreturn` state. Where
the two disagree, the documentation is kept.

The translation units are listed in `WINDOWS_UNITS` in the generator: `win32`
(`windows.h`, Winsock, the shell, COM, crypto, networking, setup and the UCRT C
headers), `winhttp`, `win32-extra` (about 130 further SDK headers) and `ddk`
(`ddk/ntifs.h`, which pulls in `ntddk.h` and `wdm.h`). A later unit only
contributes names an earlier one did not declare.

Export lists: the symbol index of every MinGW-w64 import library
`x86_64-w64-mingw32/lib/lib*.a` (the `__imp_` entries). They decide which
`static`/`inline` definitions are kept and provide the `(library, symbol)` index.
The library key is the import library's stem (`libkernel32.a` gives `kernel32`),
except `msvcrt-os` gives `msvcrt`; `msvcrt`, `ucrt`, `ucrtapp`, `ucrtbased`,
`moldname` and `ntdllcrt` are skipped because they duplicate `ucrtbase` or are not
DLL export lists. 389 libraries have at least one row.

Export forwarders: `kernel32.dll`, `advapi32.dll`, `user32.dll` and `shell32.dll`
of the generation machine (Windows 10.0.26300.9711) are read for forwarder
entries. A forwarder `KERNEL32!EnterCriticalSection -> NTDLL.RtlEnterCriticalSection`
is the same entry point under another name, so when no header declares the target
and an import library exports it, the target gets a row with the forwarding
export's declaration, marked as an alias. This produced 82 rows.

### Family `posix`

Until 2026-12-07 this table was generated from glibc's headers (`libc6-dev`,
LGPL-2.1-or-later) and `libcrypt-dev` (LGPL); 2,848 of its 3,218 rows came from
them. Those rows were replaced so that the table carries no LGPL-derived data.
No glibc or libxcrypt header is read any more, and `zword-protogen regen`
refuses a POSIX unit whose line markers name a file outside the prepared inputs
or a file that carries an LGPL or "GNU C Library" notice.

The table now has 2,067 rows from these sources, in this order of precedence
(the first declaration of a name wins):

| Source | Licence | Rows | Where |
| --- | --- | --- | --- |
| Declarations written as facts from POSIX.1-2024, the Linux Standard Base Core 5.0 and the Linux man pages | project licence | 106 | `scripts/prototypes/posix-facts.h` |
| musl 1.2.6 release tarball, `include/` and `arch/{x86_64,generic}` (SHA-256 `d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a`, GPG signature checked) | MIT | 1,453 | prepared by `posix_sources.py prepare` |
| zlib (`zlib1g-dev 1:1.3.dfsg-3.1ubuntu2.3`), Expat (`libexpat1-dev 2.6.1-2ubuntu0.8`), libselinux (`libselinux1-dev 3.5-2ubuntu2.1`) headers, in the musl unit (as before) | Zlib / MIT / public domain | 88 / 68 / 189 | copied by `prepare` into `<inputs>/extra` |
| FreeBSD `release/15.1.0` (`96841ea08dcfa84b954a32dc5ae1a26c28966cf4`) headers, 118 named functions (117 rows; `fts_open` is written as a fact) | BSD-2-Clause / BSD-3-Clause / ISC | 117 | `scripts/prototypes/posix-bsd.h` |
| glibc ABI aliases (`__isoc99_*`, `__isoc23_*`, `__longjmp_chk`, `__xpg_sigpause`) given the row of their target | (derived) | 46 | `POSIX_ABI_ALIASES` |

Parameter names: musl's headers mostly omit them. Where a declaration has an
unnamed parameter, the name is taken from the definition of the same function
in musl's `src/` when its arity matches (`param-names.tsv`, written by
`prepare`).

ABI: the rows must describe glibc on x86-64, aarch64 and i386.
`scripts/prototypes/posix-abi.h` is prepended to the musl unit and defines,
before musl's own guarded definitions, every type where musl's x86-64 headers
differ from glibc's ABI: `int64_t`/`uint64_t`/`intmax_t` and `dev_t` as
`long long` (64 bits on i386 too), `rlim_t`, `pthread_t` and `thrd_t` as
`unsigned long`, `regoff_t` as `int`, the large-file types `off64_t`,
`ino64_t`, `blkcnt64_t`, `fsblkcnt64_t`, `fsfilcnt64_t`, `rlim64_t`, `loff_t`,
the opaque thread objects (`pthread_*_t`, `mtx_t`, `cnd_t`, `sem_t`) as unions,
`fpos_t` and `once_flag` as structs. `posix-facts.h` corrects the functions
whose glibc signature differs from musl's: `__assert_fail` (unsigned line),
`__fpurge` (void), `ioctl` (unsigned long request), the GNU `strerror_r` and
`basename`, `recvmmsg`/`sendmmsg` (unsigned int flags / vlen), and `splice`,
`readahead`, `sync_file_range`, `copy_file_range` (64-bit offsets). `signal`, `sigset` and `bsd_signal` are written with the
`sighandler_t` typedef of signal(2) (musl spells the function pointer out; a
named type keeps the pseudocode's handler declarations valid C; glibc's
headers used `__sighandler_t`), and `fts_open` with the comparator type of
fts(3) on Linux (FreeBSD's header adds a `const`). `qsort`, `bsearch`, `lfind`, `lsearch`,
`tsearch`, `tfind`, `tdelete`, `twalk`, `tdestroy`, `ftw` and `nftw` are
written with the callback typedef names of the LSB Core 5.0 data definitions
(`__compar_fn_t`, `__action_fn_t`, `__free_fn_t`, `__ftw_func_t`,
`__nftw_func_t`): musl spells the function pointers out, and the pseudocode
renderer needs a named type to declare a callback variable as valid C. FreeBSD
functions whose FreeBSD signature differs from glibc's (`profil`, `fcloseall`,
`sigreturn`, `iruserok`, `rcmd`, `rcmd_af`, `rresvport_af`, `sethostid`,
`setnetgrent`) are not taken.

glibc-specific entry points imported by the benchmark binaries (the
`__ctype_*_loc` functions, the fortify `__*_chk` and `__open*_2` functions,
`__getdelim`, `__overflow`, `__uflow`, `__sysconf`, `__sched_cpualloc`,
`__sched_cpufree`, `error`, `sem_clockwait`, the large-file `*64`
functions, and `_tolower` / `_toupper`, which musl does not declare and Mach-O
binaries import) are written as facts in `posix-facts.h`. Every one of the 563
glibc-derived names imported by a benchmark binary has a row.

Dropped: 1,160 rows of the old table have no permissive source and no
benchmark import (mostly `_Float128`/`_Float64x` math variants, the ISO
TS 18661 math functions, GNU-only `argz`, `envz`, `printf.h`, `fts64`, `obstack`
and resolver interfaces). They are listed in `scripts/prototypes/posix-diff.tsv`
with verdict `missing`.

Export lists: the dynamic symbol tables of `libc.so.6`, `libm.so.6`,
`libpthread.so.0`, `libdl.so.2`, `librt.so.1`, `libutil.so.1`, `libresolv.so.2`,
`libcrypt.so.1`, `libanl.so.1`, `libz.so.1`, `libexpat.so.1`, `libselinux.so.1`
and `libacl.so.1` in `/lib/x86_64-linux-gnu` (Ubuntu 24.04). They only select
names; a `posix` declaration is kept only if one of these exports the name. No
header text comes from them.

Old against new (`compare_rows.py --posix`, every row of either table, in
`posix-diff.tsv`): no arity, calling-convention, variadic or noreturn change.
Differences are of these kinds: parameter names only; typedef spelling (glibc's
`__pid_t`-style internal names against the public ones, `__gnuc_va_list`
against `__isoc_va_list`); struct tag names (`utmp`/`utmpx`, `ucontext`,
`stack_t`); `enum` against `int` for glibc's `_GNU_SOURCE` enum parameters
(`getrlimit`, `getpriority`, `ptrace`, `getrusage`, `getitimer`; enums are
sized as `int`); constness of `sigstack`'s parameter; and
two ABI-relevant corrections, `setjmp` and `siglongjmp`, whose `jmp_buf`
parameter now decays to a pointer as C requires (the old rows kept the array
type).

The `posix` rows describe glibc on x86-64. They are used for Mach-O imports too
(`Family::for_format("macho")`), where they are an approximation that holds for
ISO C and most of POSIX but not for Darwin-only or glibc-only functions.

### Manual rows

No header on the generation machine declares these, so they are written as C
declarations in `WINDOWS_MANUAL` in the generator and in
`scripts/prototypes/posix-facts.h`, parsed by the same parser and flagged
`RowSource::Manual` (header name `manual`). A Windows header declaration of the
same name wins; a `posix-facts.h` declaration wins over musl and FreeBSD, because
it records glibc's ABI where they differ (see Family `posix`).

| Symbols | Written from |
| --- | --- |
| `_CxxThrowException`, `__CxxFrameHandler3`, `__CxxFrameHandler4`, `__C_specific_handler`, `__current_exception`, `__current_exception_context`, `__processing_throw`, `__std_exception_copy`, `__std_exception_destroy`, `__std_terminate`, `terminate`, `_purecall`, `_callnewh`, `_set_new_mode`, `_query_new_mode`, `__p__commode`, `_seh_filter_exe`, `_seh_filter_dll`, `__security_init_cookie`, `__security_check_cookie`, `__report_gsfailure` | Microsoft Learn, C runtime library reference and "Exception handling in MSVC"; the declarations shown there for `vcruntime` and `ucrt` |
| `ResolveDelayLoadedAPI`, `DelayLoadFailureHook` | Microsoft Learn, `delayloadhandler.h` |
| `SetRestrictedErrorInfo`, `RoGetMatchingRestrictedErrorInfo`, `RoOriginateError`, `RoOriginateErrorW`, `RoTransformError` | Microsoft Learn, `roerrorapi.h` |
| `PropVariantToStringVectorAlloc` | Microsoft Learn, `propvarutil.h` |
| `RtlRaiseException`, `RtlRaiseStatus`, `NtQueryVirtualMemory` (and its `Zw` twin) | Microsoft Learn, `winnt.h` / WDK reference (`RtlRaiseException`, `RtlRaiseStatus`, `ZwQueryVirtualMemory`) |
| `__stack_chk_fail`, `__chk_fail`, `__memcpy_chk`, `__memmove_chk`, `__mempcpy_chk`, `__memset_chk`, `__stpcpy_chk`, `__stpncpy_chk`, `__strcat_chk`, `__strcpy_chk`, `__strncat_chk`, `__strncpy_chk`, `__libc_start_main`, `__cxa_atexit`, `__cxa_finalize`, `__gmon_start__` | Linux Standard Base Core 5.0, libc interface definitions; Itanium C++ ABI (`__cxa_*`) |
| `_ITM_registerTMCloneTable`, `_ITM_deregisterTMCloneTable` | GCC libitm ABI |
| `acl_delete_def_file`, `acl_free`, `acl_from_text`, `acl_get_file`, `acl_set_file`, `acl_to_text`, `acl_to_any_text` | POSIX.1e draft 17 and the `acl_*(3)` manual pages (the `libacl1-dev` header package is not installed) |

## noreturn list

A header `noreturn` attribute (`__attribute__((noreturn))`, `__declspec(noreturn)`,
`_Noreturn`) is taken as it is. `NORETURN_AUDIT` in the generator adds or pins the
following; `Prototype::noreturn_is_audited` says when the state comes from this
list instead of from a header.

| Symbol | State | Reason |
| --- | --- | --- |
| `ExitProcess`, `ExitThread`, `FreeLibraryAndExitThread` | never | documented as not returning; the calling thread ends |
| `TerminateProcess` | **returns** | asynchronous: it initiates termination and returns, also for the current process; code after the call can run |
| `TerminateThread` | returns | same, for a thread handle |
| `RaiseFailFastException` | never | terminates the process without running handlers |
| `RaiseException` | conditional | a continuable exception whose handler returns `EXCEPTION_CONTINUE_EXECUTION` resumes after the call |
| `RtlRaiseException` | **conditional** | same mechanism as `RaiseException`; returns for continuable exceptions |
| `RtlRaiseStatus` | never | raises a noncontinuable exception |
| `FatalExit` | never | transfers to the debugger and ends the process |
| `_CxxThrowException` | never | C++ `throw`; control continues in a handler, not after the call |
| `terminate`, `__std_terminate`, `__report_gsfailure`, `_invoke_watson`, `_invalid_parameter_noinfo_noreturn` | never | CRT fatal paths |
| `_endthread`, `_endthreadex` | never | end the calling thread |
| `_assert`, `_wassert` | **conditional** | the MinGW-w64 header marks them `noreturn`, but the UCRT headers MSVC-built binaries are compiled against do not: the debug runtime's assertion dialog has an Ignore button that returns to the caller, so the compiler emits reachable code after the call. The header attribute is overridden |
| `abort`, `exit`, `_exit`, `_Exit`, `quick_exit` (both families) | never | ISO C 7.22.4, POSIX `_exit` |
| `longjmp`, `_longjmp`, `siglongjmp`, `__longjmp_chk` | never | control resumes at the `setjmp` site, never after the call |
| `pthread_exit` | never | POSIX |
| `__stack_chk_fail`, `__chk_fail` | never | stack protector and fortify failure handlers abort |
| `__assert_fail` | never | assertion failure aborts (`__assert_perror_fail` and `__assert` are still listed but have no row since 2026-12-07) |
| `err`, `errx`, `verr`, `verrx` | never | BSD `err(3)`: print and exit |
| `error` | conditional | GNU `error(3)` exits only when its `status` argument is nonzero (`error_at_line`, same rule, has no row since 2026-12-07) |

A consumer must keep the fall-through edge of a `conditional` call.

The two states are not symmetric. A function wrongly listed as `never` makes a
consumer drop code that runs; one wrongly listed as returning only leaves an
unreachable tail in the output. A header attribute is therefore not enough on its
own for the `windows` family: the rows come from MinGW-w64 headers, while most
Windows binaries are built against Microsoft's. No Windows SDK is installed on the
generation machine, so this cannot be checked mechanically. The `never` rows of
that family (31 before the `_assert` / `_wassert` override, 29 after) were each
reviewed against the function's public documentation; `_assert` and `_wassert`
were the only ones whose documented behaviour includes returning. That review is
by hand and from documentation, not a comparison with the SDK headers.

## Rules the generator applies

- **Parser.** A restricted C declaration parser over preprocessed text: declaration
  specifiers, pointer/array/function declarators (including nested ones), typedefs,
  struct/union/enum tags (bodies are skipped), `__attribute__` lists and `__asm__`
  labels. A declaration it cannot parse is skipped and counted; the last run had 4
  parse errors in the Windows units (two C++-only declarations in `dcomp.h`, two
  typedefs of undeclared interfaces in `richole.h`) and none in the POSIX units.
- **Which declarations become rows.** A declaration whose name is in an export list
  is kept. In the `windows` family a plain `extern` declaration is also kept when
  no import library lists the name (the MinGW import libraries do not cover every
  DLL and API set), unless it is `static`/`inline` or ends in `_Proxy` / `_Stub`
  (MIDL marshalling code). The first declaration of a name wins, except that a
  prototyped declaration replaces an unprototyped one.
- **Aliases** (`RowSource::HeaderAlias`). An `__asm__("label")` redirect gives the
  label a row with the same signature (`strtol` and `__isoc23_strtol`). An `Nt*` or
  `Zw*` function that ntdll exports under both names gets a row for the undeclared
  twin. Export forwarders give the target a row (above). A forwarder row has the
  parameters of the entry point but the return type of the forwarding name, which
  is not always the documented one of the target: `RtlEnterCriticalSection`,
  `RtlLeaveCriticalSection`, `RtlDeleteCriticalSection` and
  `RtlInitializeCriticalSection` are `void` here (from `synchapi.h`) and return
  `NTSTATUS` in the native API. `Prototype::header` names the header the
  declaration came from, so a row for an `Rtl*`/`Tp*`/`Etw*` name whose header is a
  Win32 one is such a copy.
- **Typedefs kept by name.** `DWORD`, `LPCWSTR`, `size_t` stay in the row and
  resolve through a typedef chain.
- **Pointer-width integers.** `intptr_t`, `ptrdiff_t`, `ssize_t`, `INT_PTR`,
  `LONG_PTR`, `SSIZE_T` map to `IntKind::IntPtr`; `uintptr_t`, `size_t`, `UINT_PTR`,
  `ULONG_PTR` to `IntKind::UIntPtr` (and everything defined through them:
  `SIZE_T`, `DWORD_PTR`, `WPARAM`, `LPARAM`, `LRESULT`, `SOCKET`, ...). This is what
  lets one table generated from 64-bit headers serve ILP32. The generator checks
  that the header's own definition is pointer-sized.
- **Fixed 64-bit types.** The names in `POSIX_FIXED64_*` (glibc's `__int64_t`,
  `__off64_t`, ... from the old headers; now mostly defined as `long long` in
  `posix-abi.h` directly) are 64 bits in every data model and map to
  `long long`.
- **Handles.** `HANDLE` and a short list of documented `void *` handle typedefs
  (`WINDOWS_VOID_HANDLES`), and every `DECLARE_HANDLE(name)` typedef
  (`struct name__ *`), become `TypeKind::Handle`.
- **Transparent unions** (`__SOCKADDR_ARG`) are replaced by their first member, as
  the ABI passes them.
- **Parameters.** Array and function parameters decay to pointers; leading
  underscores are removed from parameter names (`__fd` becomes `fd`, `_Str`
  becomes `Str`).
- **Row IDs.** First four bytes, big-endian, of
  `SHA-256("zword-proto-row\0" family "\0" symbol)`. The generator fails on a
  collision; there is none in the current database.

## Known limits

- Struct and union layouts are not recorded. A by-value aggregate parameter or
  result has unknown size, and `abi::assign` reports the affected locations as
  unknown or uncertain instead of guessing. Among the benchmark binaries' covered
  imports 41 of 4,884 (0.8%) do not have every location determined for this reason or because the header declares them without a parameter list.
- Enums are sized as `int`.
- `long double` has no size in the type model; the assigner handles it per
  convention where the convention is unambiguous.
- The Windows table is generated from x86_64 headers. Functions that only exist
  on i386 (`InterlockedIncrement` as an export, `_except_handler3`, `_chkstk`) have
  no row. ILP32 widths of POSIX types follow from the rules above and were not
  checked against i386 glibc headers, which are not installed.
- C++ decorated names (`?name@@...`) are not demangled; they have no rows.
- `__imp__name` is ambiguous without the target: on i386 it is the import pointer
  of `name`, on x64 of `_name`. `lookup` prefers `name` when that is a row and
  sets both `import_pointer` and `leading_underscore`; a consumer for a 64-bit
  image should treat that pair as a miss and retry with the `__imp_` prefix
  removed by hand. The same holds for the plain leading-underscore step on ELF,
  where C symbols carry no underscore.
- Calling-convention corners that are reported as unknown or uncertain instead of
  assigned: a two-register argument of a Windows arm64 variadic call when only
  `x7` is left (Microsoft documents a split between `x7` and the stack, clang
  18.1 passes it whole on the stack); AArch64 aggregates of unknown composition
  up to 64 bytes (they may be homogeneous floating-point or vector aggregates);
  i386 `cdecl` aggregate results (System V and Microsoft differ); i386
  `__fastcall` arguments from the first register candidate that follows a 64-bit
  integer or a by-value aggregate (Microsoft's compiler keeps `ecx`/`edx` for
  later arguments, GCC counts the stack-passed one against them; the Microsoft
  placement is reported, marked uncertain, and the callee-pop size is withheld);
  System V AMD64 arguments from a 128-bit integer that arrives with exactly one
  integer register left (the psABI and GCC leave that register for the next
  integer argument, clang 17 and later never use it, clang 16 and earlier split
  the value between the register and the stack; the psABI placement is reported,
  marked uncertain).
- The i386 `__stdcall` / `__fastcall` / `__thiscall` tables follow Microsoft's
  rules for aggregate results (1, 2, 4 and 8 bytes in `eax` / `edx:eax`). An ELF
  image built with GCC's `stdcall` attribute returns every aggregate through
  memory instead; that combination is not modelled.
- The assigner's corner cases were compared with compiler output where a
  compiler for the target is installed (clang 18.1 for `x86_64-linux-gnu`,
  `x86_64-pc-windows-msvc`, `arm64-apple-macos`, `aarch64-linux-gnu`,
  `aarch64-pc-windows-msvc`, `arm-linux-gnueabihf`, `arm-linux-gnueabi` and
  `i686-pc-windows-msvc`; gcc 13.3 for x86-64 and `-m32`; MinGW gcc 16.2 with
  `-m32`); `tests/prototypes.rs` names the function and the observed code for
  each. This is a spot check of the cases the tests name, not a compiled
  fixture per convention: no MSVC is installed, so the Microsoft conventions
  were checked through clang's MSVC-compatible targets only, and the Go
  ABIInternal expectations are from the Go ABI document only.
- 32-bit Arm: `AbiId::default_for("elf", "arm")` returns the base (soft-float)
  variant because the pair does not say which one the image uses; a consumer
  must pick with `AbiId::aapcs32_for_elf_flags(e_flags)`.
- Undocumented interfaces have no rows: most of ntdll's `Rtl*`/`Nt*`/`Ldr*`
  exports, `win32u` system-call stubs, `kernelbase` internals, DirectUI.

## Regeneration

Build the tool, regenerate, rebuild and run the tests (PowerShell; the MinGW `bin`
directory must be on `PATH` for the gnu toolchain's linker):

```
cargo +stable-x86_64-pc-windows-gnu build --release --bin zword-protogen
target\release\zword-protogen.exe regen `
    --mingw $env:MINGW_ROOT `
    --wsl-distro Ubuntu-24.04 `
    --forwarders C:\Windows\System32\kernel32.dll `
    --forwarders C:\Windows\System32\advapi32.dll `
    --forwarders C:\Windows\System32\user32.dll `
    --forwarders C:\Windows\System32\shell32.dll `
    --out src\decompile\protos
cargo +stable-x86_64-pc-windows-gnu test --release --test prototypes
```

`--keep-posix` regenerates the `windows` table only and keeps the compiled-in
`posix` table, its digest and its recorded sources (WSL is then not needed).
`--keep-windows` does the reverse; the 2026-12-07 `posix` regeneration used it.

The `posix` table needs `--posix-inputs <dir>`, a directory prepared from the
musl release tarball (downloads are data: nothing in them is built or run, and
`alltypes.h`/`syscall.h` are produced by a Python reimplementation of musl's
`sed` rules):

```
curl -LO https://musl.libc.org/releases/musl-1.2.6.tar.gz   # into a new, empty directory
python -I scripts\prototypes\posix_sources.py prepare --musl <dl>\musl-1.2.6.tar.gz --work <dir>
python -I scripts\prototypes\posix_sources.py freebsd --root <freebsd> --fetch --out scripts\prototypes\posix-bsd.h
zword-protogen regen --keep-windows --posix-inputs <dir> --wsl-distro Ubuntu-24.04 --out src\decompile\protos
```

`prepare` checks the tarball's pinned SHA-256 and copies the zlib, Expat and
libselinux headers of the WSL machine into `<dir>/extra` after checking that
none carries an LGPL notice; `freebsd --fetch` downloads the pinned FreeBSD
headers and checks each SHA-256. The WSL machine needs the export-list packages
(`libc6`, `libcrypt1`, `libacl1`, `zlib1g`, `libexpat1`, `libselinux1` and the
matching `-dev` header packages for zlib, Expat and libselinux) and `gcc`, which
is used only as a preprocessor with `-nostdinc`.

Before `regen`, `msdocs-windows.h` is rebuilt when the documentation inputs
change (Python 3, standard library only; downloads go to a cache directory and
nothing is executed):

```
git clone --filter=blob:none --sparse https://github.com/MicrosoftDocs/sdk-api <sdkapi>
git clone --filter=blob:none --sparse https://github.com/MicrosoftDocs/win32 <win32>
git -C <win32> sparse-checkout set --no-cone /desktop-src/direct3d9/d3d9/ /desktop-src/DevNotes/ /desktop-src/SecCrypto/ /desktop-src/TSF/
zword-protogen msdocs-known --mingw $env:MINGW_ROOT > known.txt
python -I scripts\prototypes\msdocs_windows.py fetch --sources scripts\prototypes\msdocs-windows-sources.tsv --cache <cache> --sdkapi <sdkapi> --win32 <win32>
python -I scripts\prototypes\msdocs_windows.py build --sources scripts\prototypes\msdocs-windows-sources.tsv --cache <cache> --sdkapi <sdkapi> --win32 <win32> --known known.txt --out scripts\prototypes\msdocs-windows.h
```

`zword-protogen dump-resolved windows` prints every row with all typedefs
expanded; `compare_rows.py OLD NEW scripts\prototypes\msdocs-windows-sources.tsv`
compares two such dumps.

`regen` runs the two preprocessors itself (the POSIX one through `wsl.exe`), reads
the import libraries and shared objects, and prints per-unit declaration, typedef
and parse-error counts. Two runs on the same inputs produce byte-identical files
(checked: a run from cached preprocessor output and a fresh run gave identical
`win32.rs`, `libc.rs` and `digest.rs`). `--work <dir>` keeps the preprocessed
units; `--reuse` reads them back instead of running the compilers.

After a regeneration that changes the tables, the pinned digests and row count in
`tests/prototypes.rs` (`database_digest_is_stable_and_covers_every_table_byte`)
must be updated on purpose, and any semantic profile that pins `PROTO_DB_DIGEST`
gets a new version.

### Re-pinned identifiers after the 2026-12-06 database change

`PROTO_DB_DIGEST` feeds the callee-source digest (`decompile::callees::source_digest`),
which every native artifact manifest records under `dependencies.callee_sources`
and every non-legacy sweep profile key records as `callee_sources`. Replacing the
Wine-derived rows (`c12b3517…` to `7f567d92…`) therefore moved every such artifact
ID and sweep ID even where no row the code reads changed.

The commit that merged that change into `agent/rc-2` re-pinned **34 identifiers**
with content proven identical: the 31 artifact IDs of
`decomp_store::tests::profile_36_pins_the_artifact_of_every_fixture`, and the
three fixed sweep IDs of `sweep.rs` tests (v67 `0d8167ac…` to `3a36573f…`, v68
`613efcd9…` to `5fe6f372…`, v71 `af94ce9e…` to `1fa9e539…`). The proof: the
same tests built from the commit before (`a4144008`, old database) and after
(new database) dump every artifact's manifest, every stored blob byte, every
pseudocode page and every semantic document as served
(`ZWORD_ARTIFACT_DUMP`, and `ZWORD_SWEEP_DUMP` for
`sweep::tests::dump_pinned_sweep_profiles`, which finishes a fixture sweep under
v67, v68, v70, v71, v72 and the default profile and dumps its rows and 12
artifacts). `scripts/prototypes/compare_artifacts.py OLD NEW` walks both dumps
and found no difference outside the identifier and digest fields
(`artifact_id`, `decompilation_artifact_id`, `sweep_id`, `callee_sources`,
`proto_db_digest`): 6,818 leaves and 404,844 string bytes for the pins, 2,147
leaves and 44,119 string bytes for the sweeps. A request under these profiles
now computes the new IDs, so sweeps and artifacts stored by earlier builds under
the old IDs are not reused by it.

`benchmarks/replay/native-replay/shims/zword_types.h` was regenerated in the
same commit (`ZWORD_WRITE_TYPE_SHIM=1 cargo test --lib type_shim`).

### Re-pinned identifiers after the 2026-12-07 `posix` change

Replacing the glibc-derived `posix` rows (`7f567d92…` to `d404a20b…`) moved the
same identifiers again: the 31 artifact IDs of
`profile_36_pins_the_artifact_of_every_fixture` and the three fixed sweep IDs
(v67 `3a36573f…` to `e28ef21b…`, v68 `5fe6f372…` to `98a95319…`, v71
`1fa9e539…` to `8daf23c6…`). Proof as above, with dumps from `922da25f` (old
database) and the new tree, both built for x86_64 Linux:
`compare_artifacts.py` found no difference outside the identifier and digest
fields, over the same 6,818 leaves / 404,844 string bytes (pins) and 2,147
leaves / 44,119 string bytes (sweeps of v67, v68, v70, v71, v72 and the
default profile). The type shim was regenerated in the same commit.

Pseudocode, whole binaries: `zword sweep-export` from `922da25f` and from the
new tree over the scorecard's `elf-x64-tar`, `elf-x64-python3.12` and
`macho-arm64-BootabilityBrain` (27,190 functions) gives the same function set
and status for every function. 84 functions' texts differ (24, 53 and 7), and
in every one only through the spelling of a type that comes from a prototype:
glibc's internal names become the public ones (`__off64_t` 31 lines,
`__int32_t` 19, `__off_t` 19, `__sighandler_t` 10, `__gid_t` 7, `__sigset_t`
6, `__SOCKADDR_ARG` 6 and `__CONST_SOCKADDR_ARG` 4 become
`struct sockaddr *` / `const struct sockaddr *`, `__dev_t` 4, `__uid_t` 4,
`__ssize_t` 3, `__mode_t` 1, `__clockid_t` 1); in one python function the
local declarations, which are sorted by type, change order as a result.

Other subcommands:

```
zword-protogen imports <binary> [--resolve <dir>]   # kind, library, symbol per named import
zword-protogen exports <binary>                     # kind, symbol per named export
zword-protogen coverage <list.tsv> [--uncovered]    # score a name list
zword-protogen dump [windows|posix]                 # row ID, family, header, C declaration
zword-protogen digest                               # stored and recomputed digests, table bytes
zword-protogen bench                                # lookup latency
```

## Benchmark import list and measured coverage

The private development corpus contains a historical import-name manifest derived from installed system binaries. It is excluded from the proposed public source snapshot. Its old coverage percentages and lookup timings do not qualify the current release candidate or establish coverage for another operating-system build. [Corpus policy](../benchmarks/corpus-policy.md) · [Evidence status](../benchmarks/evidence-status.md)

To make a local manifest from binaries you are authorized to inspect, run `zword-protogen imports <binary>` for each input and `zword-protogen exports <binary>` where export names are relevant. Use `--resolve <dir>` when the exporting libraries are available. The command records a kind, library and symbol for each named import or export. Ordinal-only imports have no name. Data imports are identified separately and are not function-prototype coverage.

Run `zword-protogen coverage <list.tsv>` to count names with a prototype row, or add `--uncovered` to list the names that did not match. The uncovered output gives binary, family, kind, library and symbol. The result is specific to that exact manifest, operating-system build, prototype table, and alias policy; publish those identities and both covered and uncovered counts before making a coverage claim.

Some names match through inferred aliases, including `_o_name` imports from private CRT API sets and an `Nt`/`Zw` name swap. `NameMatch::ucrt_private` and `NameMatch::nt_zw_twin` flag these assumptions. Report alias matches separately from exact names; they do not verify an undocumented export signature.

The ordinary test suite exercises embedded tables and calling-convention behavior without a captured import inventory. To check a locally verified optional manifest, set `ZWORD_PROTOTYPE_BENCHMARK_IMPORTS` to its path and run:

```sh
cargo test --locked --test prototypes benchmark_import_coverage -- --ignored --exact
```

`zword-protogen bench` measures lookup latency on the local host. Record its executable and table digests, build profile, workload, CPU and competing load before comparing results; no public lookup speed result is claimed here.

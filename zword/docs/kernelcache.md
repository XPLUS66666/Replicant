# Apple kernelcaches

zword reads Apple kernelcaches directly from an IM4P wrapper (LZFSE or
`complzss`), from a raw decompressed kernelcache, or from a macOS kernel
collection. The modules are:

| Module | Role |
| --- | --- |
| `src/kernelcache.rs` | Layout: `MH_FILESET` collections, prelinked kernels with `__PRELINK_INFO`, standalone kernels; kext enumeration; address and pointer reads with a bounded page cache |
| `src/xnu_plist.rs` | Bounded XML plist reader for `_PrelinkInfoDictionary` (IDs, IDREFs, hex integers) |
| `src/kernel_fixups.rs` | Chained fixups of kernel collections: `DYLD_CHAINED_PTR_ARM64E_KERNEL` (7), `64_KERNEL_CACHE` (8), `X86_64_KERNEL_CACHE` (11) |
| `src/thread_starts.rs` | Threaded rebases of iOS 12 to 14 kernels (`__TEXT,__thread_starts`) |
| `src/xnu_tables.rs` | Public XNU tables: `syscalls.master`, `syscall_sw.c` Mach traps, MIG subsystem IDs and routine order, the `ptrauth_string_discriminator` hash |
| `src/kernel_symbols.rs` | Symbolication and cross-kext call resolution |
| `src/kernel_query.rs` | CLI and MCP queries, kext selection for the one-call tools, the per-kext sweep driver |

## Inputs and layouts

An IM4P input is decoded once into `<store>/objects` with the existing
`img4_decode` streaming decoder; a small record under
`<store>/kernel-inputs` keyed by the wrapper's size and edge digests lets
later calls reuse the decoded child.
Selecting a kext or starting a sweep from a fresh IM4P publishes the decoded
bytes directly as a verified input snapshot. Previously decoded inputs can
still be reopened through their existing records.

* **Kernel collections** (iOS 15+, macOS 11+ Boot/System/Aux KCs): every
  `LC_FILESET_ENTRY` member is an image with its bundle identifier,
  segments and UUID. Versions and `kmod_info` addresses come from the
  collection's `__PRELINK_INFO` plist when present.
* **Prelinked kernelcaches** (merged iOS 12-14 and older split layouts): the
  kernel is image 0; kexts come from `_PrelinkInfoDictionary`
  (`CFBundleIdentifier`, `CFBundleVersion`, `_PrelinkExecutableLoadAddr`,
  `_PrelinkExecutableSourceAddr`, `_PrelinkExecutableSize`,
  `_PrelinkKmodInfo`). A kext whose load and source addresses differ is
  reported with a warning. Without a usable plist, `__PRELINK_TEXT` is
  scanned for `MH_KEXT_BUNDLE` headers and the result is marked inferred and
  partial.

## Pointers

`Kernelcache::read_pointer` returns the stored raw value, the static (slide
0) target, the PAC key, diversity and address-diversity bit of signed
pointers, the collection level of cross-collection pointers, and the
provenance: `chained_fixup`, `threaded_rebase`, `unfixed_raw` (an image
without fixup metadata) or `not_a_fixup` (data that no chain visits). Fixup
slots are stored as 32-bit offsets (4 bytes per slot).

The general loader-fixup decoder `macho_fixups` (arm64e-fixups track,
merged) materializes one row per slot; collections can have many slots, so
`kernel_fixups` keeps a compact index and decodes on demand. A
test checks that both decoders agree on every slot of the synthetic
collection, and `AuthInfo` converts from `macho_fixups::PointerAuth`.
Formats other than 7, 8 and 11 are reported as unsupported.

## Names

Every name records its source and a confidence:

| Confidence | Sources |
| --- | --- |
| `observed` | `LC_SYMTAB` of the kernel and kexts; `kmod_info` start/stop pointers |
| `inferred_high` | `sysent` (validated by the argument counts and return types of syscalls 1-7), `mach_trap_table` (traps 0-9 share `kern_invalid`, 26-29 take no arguments, 31 takes 7), MIG routines of transcribed subsystems, OSMetaClass constructor calls, `getMetaClass`, vtable slots whose PAC diversity equals the discriminator of a known mangled method in the class's lineage |
| `inferred_medium` | other vtable slots (`Class::vmethod_N`, overrides keep the parent's label), MIG routines without a transcribed name, `nosys` (sysent entry 0) and `enosys` (the most shared handler; a handler shared by several numbers takes no per-call name), the OSMetaClass constructor itself |
| `inferred_low` | the function containing a call whose format argument starts with `%s:` and whose next argument is an identifier string, when no other function's panic prints the same name (an inlined helper's panic prints the helper's name in every function it was inlined into) |

`Class::getMetaClass` is found as the three-instruction function
`ADRP x0; ADD x0; RET` returning the class's metaclass; the vtable is the run
of code-pointer slots around the slot that holds it, preceded by two zero
words. Inherited slots (same target as the parent's slot) are not renamed:
each function is named once, by the class that introduces it.

The code scan reads executable memory in 1 MiB chunks and tracks constants
through `ADRP`, `ADR`, `ADD`, `MOVZ`, `MOVK`, `MOV`, `LDR` (immediate and
literal, resolved through fixups) so that a call's first four arguments
are known when they are addresses or small integers. Calls through
`ADRP x16; LDR x16; BR x16` stubs and arm64e `ADRP x17; ADD x17; LDR x16,
[x17]; BRAA x16, x17` stubs resolve to the GOT target, which is how kext
calls into the kernel and other kexts are attributed. x86_64 collections
get layout, fixups, symbols, `sysent`, Mach traps, MIG and `kmod_info`; the
code-pattern parts report `unsupported`.

The analysis is saved as JSON under `<store>/kernel-analysis-v1/`, keyed by
the collection size and the digests of its first and last MiB.

## Agent use

```
zword kernel <kc> --view summary|kexts|syscalls|mach-traps|mig|classes|names|find|pointer|callers [--kext ID] [--query TEXT] [--address 0x..]
zword decompile <kc> --kext com.apple.iokit.IOSurface <name-or-0xaddress>
zword xrefs|callers|callees|find-function|find-string|function-at <kc> --kext <ID> ...
zword kernel-sweep <kc> [--kext ID ...] [--workers N] [--time-budget S]
```

MCP: `kernelcache` (same views) and `kernelcache_select_kext`, whose
`binary_id` feeds every one-call tool. Kernel names enter the function
index of a selected kext with `inferred` confidence, so `find_function` and
`decompile` accept them. Each row gives the name's source and confidence as
`name_inferred_from` and `name_confidence`; name searches match the name
itself, never these.

`kernel-sweep` sweeps each fileset member as its own durable sweep under
its member ID. An interrupted run resumes; complete members are read back.
The report lists every kext with its candidate, complete, partial, failed
and pending counts.

## Limits and open work

* The decompiler does not yet print C++ virtual calls by method name, and
  the kernel-specific system-register, PAC and barrier helpers are not yet
  added to `include/zword.h`.
* MIG routine names are transcribed for `mach_port` and `mach_vm`; other
  subsystems get their subsystem name and message IDs.
* `ptrauth_string_discriminator` matches use a short list of OSMetaClassBase,
  OSObject, IOService and IOUserClient methods.
* Old-style split (pre-iOS 12) kernelcaches are read but not validated on a
  real artifact; macOS KCs and KDKs were not available.

## Verification scope

Synthetic collections in `tests/kernelcache.rs` exercise fileset layout,
fixups, names and member selection. Private iOS and tvOS inputs were also
used during development, but their acquisition, original-byte witnesses,
whole-collection sweep receipts and timing measurements are not in this
source proposal. This guide makes no whole-collection coverage or speed
claim. For your own artifact, record the input digest, selected members,
observed versus inferred names, complete/partial/failed/pending functions,
unassigned executable bytes and saved-result reopening after restart. See
[evidence status](../benchmarks/evidence-status.md) and
[corpus policy](../benchmarks/corpus-policy.md).

A fileset `LC_UNIXTHREAD` entry point outside the selected member is dropped
instead of being treated as code. An encrypted kernelcache without a
supported decoding path is reported as `unsupported`.

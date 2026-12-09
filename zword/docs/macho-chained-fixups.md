# Mach-O loader fixups and arm64e pointer authentication

zword decodes the writes dyld makes to a standalone Mach-O image when it
loads it: rebases (pointers into the image itself), binds (pointers to
imported symbols), and, on arm64e, the signing of authenticated pointers.
The decoder is `src/macho_fixups.rs`; dyld shared cache slide info is
decoded by `src/dyld_cache.rs`.

## Sources

| source | where | formats |
|---|---|---|
| `chained_fixups` | `LC_DYLD_CHAINED_FIXUPS` payload | every `DYLD_CHAINED_PTR_*` format 1 to 14, imports formats 1 to 3, symbol pools plain (`symbols_format` 0) or zlib (`symbols_format` 1) |
| `firmware_chain_starts` | `__TEXT,__chain_starts` (`dyld_chained_starts_offsets`) | any chained pointer format, rebases only |
| `dyld_info_opcodes` | `LC_DYLD_INFO[_ONLY]` rebase, bind, weak bind and lazy bind opcode streams | `REBASE_OPCODE_*`, `BIND_OPCODE_*` except `BIND_OPCODE_THREADED` |
| dyld cache slide info | `dyld_cache_mapping_and_slide_info` | `dyld_cache_slide_info` versions 2, 3, 4, 5 |

`BIND_OPCODE_THREADED` (the pre-chained-fixup arm64e binds of iOS 12) and
slide info version 1 are reported as `unsupported`, never guessed.

## Pointer formats

Bitfields are allocated from bit 0, as in `<mach-o/fixup-chains.h>`.
"vmaddr" targets are unslid addresses; "offset" targets are relative to the
image's `__TEXT` address (the Mach-O header). An authenticated rebase target
is always an offset.

| format | name | stride | plain rebase | auth | bind ordinal |
|---:|---|---:|---|---|---|
| 1 | ARM64E | 8 | target 43 (vmaddr), high8 8 | yes | 16 |
| 2 | 64 | 4 | target 36 (vmaddr), high8 8 | no | 24, addend 8 |
| 3 | 32 | 4 | target 26 (vmaddr); above `max_valid_pointer` a biased non-pointer | no | 20, addend 6 |
| 4 | 32_CACHE | 4 | target 30 (offset) | no | none |
| 5 | 32_FIRMWARE | 4 | target 26 (vmaddr) | no | none |
| 6 | 64_OFFSET | 4 | target 36 (offset), high8 8 | no | 24, addend 8 |
| 7 | ARM64E_KERNEL | 4 | target 43 (offset), high8 8 | yes | 16 |
| 8 | 64_KERNEL_CACHE | 4 | target 30, cacheLevel 2 | yes (isAuth) | none |
| 9 | ARM64E_USERLAND | 8 | target 43 (offset), high8 8 | yes | 16 |
| 10 | ARM64E_FIRMWARE | 4 | target 43 (vmaddr), high8 8 | yes | 16 |
| 11 | X86_64_KERNEL_CACHE | 1 | as 8 | yes (isAuth) | none |
| 12 | ARM64E_USERLAND24 | 8 | target 43 (offset), high8 8 | yes | 24 |
| 13 | ARM64E_SHARED_CACHE | 8 | runtimeOffset 34, high8 8 | IA or DA (keyIsData) | none |
| 14 | ARM64E_SEGMENTED | 4 | segOffset 28 + segIndex 4 | yes | none |

arm64e authenticated pointers carry `diversity` (16 bits), `addrDiv` (1) and
`key` (2: IA, IB, DA, DB). The modifier dyld signs with is the diversity
alone, or, with `addrDiv`, the slot address with the diversity in bits 48 to
63 (`ptrauth_blend_discriminator`); `PointerAuth::modifier` computes it.
arm64e bind addends are 19-bit signed; 64-bit and 32-bit bind addends are
unsigned. A kernel-cache rebase with a nonzero `cacheLevel` points into
another image of the collection and is kept as `other_image`.

## What is observed

Every row of a `FixupTable` is decoded from bytes of the file: the slot
address and width, the pointer format, the rebase target (and top byte) or
the import ordinal and addend, and for signed pointers the key,
discriminator and address-diversity flag. Imports carry the library ordinal
(1-based into the dylib load commands; 0 self, -1 main executable, -2 flat
lookup, -3 weak lookup), the install name, the symbol name, the weak flag
and the addend.

Inference stays separate:

- `macho_fixups::code_pointers` lists rebases whose target lies in a section
  whose attributes declare instructions (`S_ATTR_PURE_INSTRUCTIONS` or
  `S_ATTR_SOME_INSTRUCTIONS`) of an executable segment. The pointer is
  observed; that its target starts a function is inferred. The function
  index adds the `macho_fixup_pointer` evidence bit to a function that
  starts at the target, and adds a new `inferred` function there only when
  the image has no `LC_FUNCTION_STARTS`: that table lists linker-emitted
  function starts, while arm64e can also sign code pointers to internal
  labels. The code index records slots that do not establish a function
  start as data references. To verify an image, compare its original
  chained rebases with `LC_FUNCTION_STARTS` and inspect any indirect branch
  using a signed jump table. A private-artifact observation alone does not
  establish whole-image function coverage; see [evidence status](../benchmarks/evidence-status.md).
- `macho_fixups::bound_slots` names the slots that binds write. The function
  index adds them as import names when no symbol table row names them.

## States

`FixupStatus` is one of:

- `absent`: the image declares no fixups; its stored pointers are final.
- `complete`: every declared fixup decoded. A slot without a row is not
  written by dyld.
- `partial`: some chain, page, segment or opcode stream failed or a bound was
  reached; `warnings` says which (at most 32). A slot without a row may still
  be written.
- `unsupported`: an encoding this reader does not decode
  (`BIND_OPCODE_THREADED`).
- `failed`: the load commands or fixup header are malformed.

Static reads only trust exhaustive tables (`absent` or `complete`).

## Provenance of static reads

`macho_fixups::fixed_pointer(image, slot)` returns the raw stored bits, the
decoded fixup, its source (`chained_fixups`, `firmware_chain_starts`,
`dyld_info_opcodes`), the static value (a rebase target with its top byte;
for a signed pointer the value before signing) and, for a bind, the import.

Dispatch table reads of the unreleased sweep profiles (v46 and v47, through
`Image::read_static_dispatch_table`) accept a Mach-O image with chained
fixups or dyld info opcodes when the decoding is exhaustive: bytes a plain
rebase writes inside the table read as the rebase target, and a table that a
bind, a signed pointer or a slot crossing the table edge writes is refused.
The legacy `read_static_jump_table` used by released profiles keeps its old
behaviour (it refuses every image that declares fixups), so released profile
artifacts do not change.

## Architecture variant

`ImageInfo.architecture_variant` records arm64e for `CPU_TYPE_ARM64` with
`CPU_SUBTYPE_ARM64E`, with the raw subtype, whether the pointer
authentication ABI is versioned (`CPU_SUBTYPE_ARM64E_VERSIONED_ABI_MASK`),
its version (`CPU_SUBTYPE_ARM64E_PTR_AUTH_VERSION`) and the kernel ABI bit.
`architecture` stays `aarch64`, so existing consumers are unchanged. The
field is omitted for every other image.

## Bounds

At most 1,048,576 fixup rows and 524,288 imports per image; 64 MiB of
import and library name bytes kept in total over all import rows (later
rows keep no names, and the table is partial); 64 MiB of fixup payload or
opcode stream; 64 MiB of decompressed names; 256 MiB of bytes read in all;
16 MiB of load commands; 2^24 opcodes per stream; 255 segments; 2^21 chain
walks per image (a failing walk adds no row, so the row bound alone would
not end a table of failing starts); no more multi-start entries on a page
than the page holds slots. Chains only move forward and every element must
lie in its page (its segment for firmware chains) and in the segment's file
bytes, so a walk ends. Slide info pages are at most 64 KiB and 2^22 per
mapping; a slide chain must stay in its page; one `decode_slide_pages` call
visits at most 2^24 chain starts and elements, reads at most 256 MiB of
pages and keeps at most 32 problems.

One row per slot. Opcode tables legitimately describe some slots twice: a
lazy pointer is rebased (to its stub helper) and lazily bound, and a slot
may be in the bind and the weak bind tables. The bind is kept and the table
stays complete. Any other slot reached twice (two chains, or two different
rebases) leaves the table partial.

## Verification

- `tests/macho_fixups.rs`: synthetic images for every pointer format, every
  import format, zlib names, multi-start pages, non-pointers, high8, negative
  addends, weak imports, opcode tables, firmware chain starts, slide info
  v2, v3 and v5, and damaged tables.
- `tests/hostile_inputs.rs` (`macho_chained_fixups_survive_hostile_mutation`):
  structured mutation of a chained-fixup image.
- `tests/macho_fixups.rs` (`lld_built_arm64_image_matches_llvm_objdump`): a
  `DYLD_CHAINED_PTR_64` dylib built by clang 18 and ld64.lld 18, checked
  against `llvm-objdump-18 --dyld-info` (lld 18 cannot emit arm64e chained
  fixups; see `tests/fixtures/macho_fixups/README.md`).
- `tests/macho_fixups_real.rs` (ignored): dumps one line per fixup and import
  of a locally acquired image for comparison with an independent reader and
  the original image bytes. Keep the image identity, decoder version,
  matched counts and mismatches in a redistributable receipt before making
  a public correctness claim. [Corpus policy](../benchmarks/corpus-policy.md).

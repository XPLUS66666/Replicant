# Apple boot-chain, SEP and platform firmware

This page describes what zword reads from iBoot-family images, Secure
Enclave firmware, and the Apple formats around them. It also lists what is
still missing. Every result separates observed bytes and metadata from
inferred values.

## Agent access

The CLI command is `zword firmware <operation> <input> [options]`. The MCP
tool is `apple_firmware`. It takes `operation` and `binary_id`, plus the same
options as the CLI. Results are bounded and paged with `offset` and `limit`.

| operation | input | result |
|---|---|---|
| `inspect` | IM4P/IMG4 or raw image | Encryption state with keybags, payload kind, and the decoding transform. For iBoot-family images: banner, version, architecture, inferred base with its evidence, layout, and symbol counts. For SEP firmware: markers, the legion2 header, the app table, children, and cross-image calls. For DeviceTree and trust caches: a summary |
| `components` | IPSW (ZIP) or firmware directory | BuildManifest identities: chip/board IDs, board config, variant, and every component path and digest. Restore.plist DeviceMap. Filters: `product_type`, `board`, `chip_id`, `board_id`, `variant`, `component`. `verify_digests` checks the digests |
| `sep_apps` | SEP firmware | Children: the kernel region, apps and shared libraries. Each child has its offset, size, VM address, entry, UUID and segments. Direct calls from apps into a shared library are listed |
| `iboot_symbols` | iBoot-family image | `symbol_kind` selects the records: `commands`, `env`, `tasks`, `functions` or `source_paths` |
| `devicetree` | DeviceTree payload | Node paths, or the properties of one node (`node_path`) |
| `trustcache` | trust cache v0/v1/v2 | Entries with CDHash, hash type, flags and constraint category |
| `im4m` | IM4M, IMG4 or SHSH plist | MANP properties and per-component properties. With `against` (CLI) or `against_binary_id` (MCP), each digest is matched to a payload |
| `decrypt` | encrypted IM4P | Decrypts with the user's `iv_key` (IV followed by key, hex). The plaintext is published as a new store object |
| `select` | any of the above | Returns a raw firmware view `binary_id`. It works with `find-function`, `decompile`, `xrefs`, `callers`, `callees` and `sweep-*`. Optional `base`, `arch`, `child` (SEP child index) and `iv_key` |

## Observed and inferred

Observed values:

- Banner strings at 0x200 (family and target), 0x240 (build style) and
  0x280 (build tag).
- IM4P fields and keybags.
- Manifest properties and digests.
- DeviceTree properties.
- Trust cache entries.
- Mach-O load commands of SEP children.
- Strings and pointers that table records reach.

Inferred values, each labelled with its evidence:

- The **load base of raw images**. The state is `inferred`, `user_supplied`
  or `declared` (an embedded Mach-O declares it). Confidence is `high`,
  `medium`, `low` or `none`. The evidence kinds are:
  - `self_relocation_compare`: the reset path compares `ADR _start` with a
    literal that holds the link address.
  - `header_field`: a 64-bit iBoot header word at 0x300 or 0x318.
  - `string_pointer_vote`: page-aligned bases that make aligned words point
    at the starts of C strings.
  - `pointer_density`: the number of aligned words that fall inside the
    image at that base.
- The **code/data split**. Its state is `inferred_layout`. Each 4 KiB page
  is classified by counting words that are not zero, text, or pointers into
  the image.
- **Labels**:
  - `cmd_<name>` for console command handlers.
  - `panic`, and callers named from their `__func__` argument.
  - `printf`, `task_create`, and `task_<name>` routines.
  - `strlen`, `memset`, `bzero` and `memcpy`, recognized by shape. These
    have low confidence.

  A label never becomes an observed symbol.

A view's inferred base and layout are attached to its image as open
warnings. Discovery and sweeps therefore report them.

## Encryption

An IM4P whose payload is followed by a keybag (KBAG) is reported as
`encrypted`. Each keybag is shown with its type (1 production,
2 development), its GID-wrapped IV and key, and the key size.

zword never searches for, guesses, recovers or downloads keys. It decrypts
only with an IV and key the user supplies. Decryption uses AES-128/192/256
in CBC mode, implemented in safe Rust (`src/img4_crypt_aes.rs`) and checked
against the FIPS-197 and SP 800-38A vectors. No AES crate was available
offline.

The plaintext is accepted only if it has a recognized magic: complzss,
LZFSE, Mach-O, an iBoot-family banner, SEP firmware markers, a DeviceTree
root, or a trust cache. A compressed plaintext must also expand with its
own Adler-32 and size checks. Anything else, including a wrong key, is an
explicit `failed` state, and nothing is published.

In CBC mode an IV only affects the first 16 plaintext bytes. Every
recognized kind keeps its magic inside those bytes except iBoot-family
banners and SEP markers. For those two, a wrong IV with the right key would
corrupt the reset vector without detection, so the result carries
`iv_verified: false` and a `first_block_unverified` warning.

## SEP firmware layouts

The following are located and validated from the bytes:

- The `Built by legion2` marker, together with its subversion and header
  offset.
- Embedded Mach-O images at page boundaries. Their segments, UUID, entry,
  `LC_ID_DYLIB` name and symbols come from their own load commands.

The legion2 **application table** is decoded with a field layout that zword
reconstructed from public reverse-engineering notes:

- init name at +0x70
- app count at +0x9c
- 0x78-byte records from +0xa0, holding text and data offsets and sizes,
  VM base, entry, a 16-byte name and a UUID

A table is accepted only if every record passes the bounds, page-alignment,
name and entry checks. Otherwise it is reported as `unrecognized` with the
reason. No decrypted Apple SEP image was available to confirm the field
order.

## BuildManifest digests

Each component digest is compared with the SHA-1 or SHA-384 of the
referenced member, chosen by the digest length. Restore variants (`rdtr`,
`rkrn`, `rlgo`, `rsep`, ...) hash the same IM4P with its type field
replaced. A digest that matches only after the type is replaced is reported
as `matched_retagged` with the fourcc.

## Verification scope

Synthetic IPSW, IM4P and firmware fixtures in `tests/firmware.rs` and the
module tests exercise component listing, digest states, keybag parsing,
wrong-key refusal and supported payload layouts. Private Apple TV and iOS
IPSWs were also used during development, but their acquisition, original
bytes, per-component digest receipts and performance measurements are not
part of this source proposal. This guide makes no per-release completeness
or speed claim. For your own IPSW, inspect each component's `matched`,
`matched_retagged`, `not_checked` or failure state; an encrypted payload
without a usable key remains unsupported. See [evidence status](../benchmarks/evidence-status.md)
and [corpus policy](../benchmarks/corpus-policy.md).

SecureROM and SEP base inference, symbolication and splitting are covered by
synthetic fixtures only; no public real-artifact qualification is claimed.

## Not supported yet

- Device driver tables, Image4 callback tables, and the L4/sepOS syscall
  and IPC tables (reported in `unsupported`).
- Call-site and shape labels for ARM32 and Thumb images.
- IMG3 containers, binary plists, and verification of the IM4M signature
  and certificate chain.
- ARM32 functions other than the entry, unless discovery reaches them with
  a known mode.

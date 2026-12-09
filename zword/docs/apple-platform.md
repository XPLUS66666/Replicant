# Apple platform components

This page covers the parts of an IPSW, OTA or macOS install other than the
boot chain and SEP (see `docs/apple-firmware.md`): coprocessor firmware, the
APFS images that carry the OS, cryptexes, and OTA payload containers. Every
answer distinguishes observed bytes from inference and ends in an explicit
`complete`, `partial`, `unsupported`, `encrypted`, or `failed` state.

## Agent access

One MCP tool, `apple_platform`, takes a `binary_id` and an `operation`
(the CLI equivalent is `zword apple <path> <operation>`):

| operation | input | answer |
|-----------|-------|--------|
| `components` | IPSW/OTA ZIP | every member with its kind, peeked wrapper (IM4P four-character type, AEA, APFS, pbzx, Apple Archive, Mach-O, dyld cache, ftab), BuildManifest roles (`Cryptex1,SystemOS`, `RestoreRamDisk`, `OS`, ...) and boards, `Restore.plist` devices, related seal/trust-cache members, and the tool calls that open it |
| `identify` | any file | AEA profile and auth data, pbzx chunk table (and the Apple Archive inside), Apple Archive entries, UDIF block maps, or the firmware report |
| `firmware` | IM4P or raw firmware | RTKit report (below) |
| `volumes` | APFS container | volumes with roles, volume groups, encryption, case sensitivity, seal metadata and root-node check |
| `snapshots` | APFS container + `volume_oid` | snapshot names, transactions and superblock addresses |
| `list` / `stat` | APFS container + `volume_oid` + `path` (or `inode`) | a directory page, or the resolved inode, type, size, compression, symlink target and firmlinks crossed |
| `read` | APFS container + `volume_oid` + `path` or `inode` | the file streamed into the store; returns its `binary_id` |
| `decode_pbzx` | pbzx payload | the decoded payload as a child `binary_id` |
| `archive_entry` | Apple Archive or pbzx payload + `index` | that entry's data as a child `binary_id` |
| `aea_inspect` | AEA file, or IPSW + `member` | profile, auth data, `key_sources` (which user-supplied key opens it); with a key, the authenticated root header, cluster and segment counts and padding |
| `aea_decrypt` | AEA file or IPSW + `member` + `aea_key` or `aea_private_key` | the verified plaintext as a child `binary_id` |
| `aea_dmg_volume` | same + `index` | decrypts lazily and decodes UDIF block map `index` straight into an APFS child, without writing the disk image |
| `volumes`, `list`, `stat`, `read` with `member` + key | IPSW holding an AEA raw-APFS payload | the APFS operations on the verified plaintext, read lazily |

CLI: `zword apple IPSW_PATH aea_dmg_volume --member MEMBER_NAME
--aea-private-key key.pem --index 0`. `--aea-key` takes 64 hex digits,
base64, or a key file. zword never makes a network request: the
`com.apple.wkms.fcs-key-url` in the auth data is shown, never contacted.

`archive_entry` reads the decoded archive stream from its start to the selected
entry. `max_bytes` limits the child file; `max_scan_bytes` separately limits
all archive bytes read, including earlier entries and the selected entry's
data. The scan budget defaults to 1 GiB and can be set up to 64 GiB with the
MCP argument or CLI `--max-scan-bytes`. When the budget is too small, the
answer is `partial` with the actual `bytes_scanned` and retry guidance; no
child is published. Raising the budget can cost proportionally more decoding
and I/O. A child near the default 1 GiB `max_bytes` cap may need a larger scan
budget because entry headers and earlier blobs also count. An archive that
requires more than 64 GiB of sequential traversal cannot be extracted through
this route. For pbzx input, a read may decode one complete chunk (at most
64 MiB) even when the requested scan window is smaller.

Children are content addressed, so the same file always gets the same
`binary_id`, and every child opens with the existing tools (`inspect_artifact`,
`find_functions`, `decompile`, `xrefs`, `callers`, `start_sweep`). A path
through an IPSW is a short chain, for example:

1. `apple_platform(components)` on the IPSW: select a member whose manifest
   role is `Cryptex1,AppOS` and whose wrapper is `apfs`.
2. `materialize_member` on its index, then `apple_platform(volumes)` and
   `apple_platform(list, path=/usr/libexec)` on the child.
3. `apple_platform(read, path=/usr/libexec/...)` and decompile the child.

Restore ramdisks are IM4P (`rdsk`) wrapped APFS: use
`materialize_img4_payload` before `volumes`. UDIF disk images use
`materialize_dmg_volume`.

## APFS for OS images (`src/apfs.rs`, `src/apfs_file.rs`)

* File data: ordinary extents, sparse files (missing extents and zero
  physical addresses read as zeros; `hole_bytes` reports them), clones (data
  streams addressed by the inode's private ID, `cloned` reported), and
  decmpfs compressed files.
* decmpfs (`src/decmpfs.rs`): types 1, 3/4 (zlib inline and resource fork),
  7/8 (LZVN, `src/lzvn.rs`), 9 (a marker byte, observed `0xcc`, then the
  bytes; accepted only when the length is exactly size + 1), 11/12 (LZFSE),
  13/14 (LZBITMAP, `src/lzbitmap.rs`). Resource forks are read from inline
  attributes or attribute data streams. Type 10 and unknown types are
  `unsupported`.
* Sealed system volumes: the file-system tree is read through its hashed
  B-tree. In the supported layout, the root is a
  virtual object mapped with `OMAP_VAL_NOHEADER`, nodes have no object
  header, a hashed index entry holds the child OID relative to the root OID
  followed by the SHA-256 of the child block, and the root node's SHA-256 is
  the integrity metadata's root hash. Every traversed file-system tree node
  below a hashed parent is checked against that chain
  (`seal_verified_nodes` counts them); a mismatch fails the read. Nodes of
  the physical file-extent tree are not covered by the seal chain and are
  checked only by their object headers. A spec-sized 72-byte index value
  holds the digest in its first bytes and must be zero after it.
  `volumes` reports `root_node_matches_seal`. The signature over the root
  hash (the IPSW's `.root_hash` IM4P and manifest) is not verified here.
  File extents of sealed volumes come from the physical file-extent tree.
* Snapshots: the snapshot metadata tree is paged, and a snapshot's tree is
  opened from its superblock copy through the live object map.
* Volume groups and firmlinks: `com.apple.fs.firmlink` directories on a
  system volume are followed into the group's data volume when resolving
  paths; symlinks in intermediate components are followed within a volume.
* Encrypted volumes and encrypted extents report `encryption: encrypted`.
  Nothing is decrypted and no key recovery is attempted.

Memory stays bounded: catalog traversal is capped at 65536 nodes per lookup
(8 bytes each; the decoder does not assume a fixed number of entries),
file data is copied through a 1 MiB buffer, decmpfs decodes one 64 KiB chunk
at a time (inline zlib and LZFSE payloads stream into the output; inline LZVN
is decoded in memory up to 64 MiB), nothing is reserved from a declared size
alone, and xattr streams are capped at 16 MiB.

## Cryptexes, restore content and OTA payloads

* `src/cryptex.rs`: component discovery (above). Roles come from the
  BuildManifest identity mapping (`src/build_manifest.rs`) and
  `Restore.plist`; seal and trust-cache members are tied to their disk image.
* `src/aea.rs`: Apple Encrypted Archive prologue, profile (by its documented
  number and name), scrypt strength, authentication data and `key_sources`.
  Key URLs in the auth data are shown and never contacted.
* `src/aea_reader.rs`, `src/aea_crypto.rs`: AEA profile 1 decryption (below).
* `src/lzbitmap.rs`: LZBITMAP decoding (below).
* `src/pbzx.rs`, `src/pbzx_xz.rs`: pbzx chunk tables and decoding with a
  Rust `.xz` decoder (LZMA2 filter; CRC32, CRC64 and SHA-256 checks; branch
  filters reported unsupported). Memory is bounded by one chunk (64 MiB cap).
* `src/apple_archive.rs`: `AA01`/`YAA1` entry listing and extraction, read
  sequentially so pbzx payloads are listed while decoded.

## AEA profile 1 decryption (`src/aea_reader.rs`, `src/aea_crypto.rs`)

For supported profile 1, the layout after the prologue and auth data has a
32-byte key salt, the root-header MAC, the 48-byte encrypted root
header, the MAC of cluster 0's header, then clusters, then padding. Profile
1 has no signature and no encapsulated key in the file.

* Keys, all HKDF-SHA256: main key from the archive key with the key salt and
  info `AEA_AMK` + the 4-byte profile word; root header keys `AEA_RHEK`;
  cluster key `AEA_CK` + u32 index; cluster header keys `AEA_CHEK`; segment
  keys `AEA_SK` + u32 index in the cluster. Each 80-byte expansion is MAC
  key, AES-256 key and CTR IV (128-bit big-endian counter).
* MACs are HMAC-SHA256 over `salt || data || u64le(len(salt))`. The root
  header's salt is the cluster-0 MAC and the auth data; a cluster header's
  salt is its next-cluster MAC and its segment MACs; a segment has none. The
  cluster MACs form a chain from the root header to the last cluster.
* Root header: original size, container size, segment size, segments per
  cluster, compression (Apple Archive letter: `-`, `e` LZFSE, `f` LZVN,
  `b` LZBITMAP decoded; others `unsupported`), checksum mode. Segment
  headers: raw size, stored size and (mode 2) the SHA-256 of the decoded
  segment, which is checked. A segment stored at its raw size is not
  compressed.
* Opening an archive authenticates the root header and walks every cluster
  header through the MAC chain, keeping 40 bytes per cluster.
  Segments are read only when asked for, MAC-verified, decrypted,
  decompressed and checksum-verified before any byte is released. A wrong
  key or any altered authenticated byte is `failed` with
  `failure: authentication_failed` and `released_bytes: 0`; a decrypt
  stream is published only after the last segment verified.
* The padding after the last cluster is random fill that the format does not
  authenticate; its length is fixed by the authenticated container size,
  which must equal the bytes present.
* Key sources: `aea_key` (the 32-byte archive key), or `aea_private_key` (a
  PEM P-256 key) to open `com.apple.wkms.fcs-response`: HPKE base mode
  (RFC 9180) with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM,
  empty info and aad. The HPKE composition is checked against RFC 9180
  appendix A.3.1 and a generated-key round trip.
* Reads come straight from the stored IPSW ZIP member (`ByteWindow` over
  its data offset); nothing is copied out. `AeaPlainReader` gives
  Read + Seek over the verified plaintext with a 16-segment cache, so the
  UDIF and APFS readers open an inner image lazily. Memory: one segment
  stored and decoded, one cluster header and the cache, which holds at most
  16 segments and 16 MiB (one segment if segments are larger). Actual peak
  memory also includes the decoder and container readers.
* Key files are paths on the machine running zword. The MCP server confines
  `aea_private_key` and a key-file `aea_key` to its import root like every
  other client-named path; a literal hex/base64 `aea_key` is never read as a
  path. Keys are never echoed in results.
* Not supported: profiles 0 and 2 to 5 (signatures, ECDHE and scrypt) are
  identified and reported `unsupported`; Murmur64 segment checksums (mode 1)
  are not checked (the MAC still is).

## LZBITMAP (`src/lzbitmap.rs`)

Apple does not publish the bitstream. The decoder follows the structure
described by the open-source libzbitmap reader,
reimplemented independently: `ZBM\x09`, then chunks with a u24 length and a
u24 decoded length (at most 32 KiB; 0 ends the stream). A chunk whose
length is the decoded length + 6 is stored. Otherwise three u24 offsets
locate a period area, a bitmap area and a nibble opcode area, literals
follow the 15-byte header, and the last 17 bytes hold twelve 10-bit
(bitmap, period byte count) entries. Each opcode applies an 8-bit bitmap:
a set bit copies a literal, a clear bit copies the byte `period` back
(possibly in an earlier chunk of the same stream). Every area access is
bounds-checked, output never exceeds the declared size, and a back
reference never reaches before the stream start.

## Coprocessor firmware (`src/rtkit.rs`)

`firmware` unwraps IM4P (keybag payloads stop as `encrypted`; LZSS/LZFSE
payloads are decoded) and `rkosftab` tables (segments listed; the `rkos`
segment, or the largest one, is analysed). It reports the container, the
code kind (`macho`, `raw_arm64`, `raw_thumb`, `not_cpu_code`, `encrypted`),
the RTKit build token, endpoint/mailbox/task strings with offsets and
addresses, and inferred labels: functions that load an endpoint or RTKit
string via `ADRP`+`ADD` or `ADR`, and handlers found in name/handler pointer
tables. Labels are always marked `inferred`. Raw images use the raw-firmware
base inference (`src/firmware_base.rs`); labels are only produced for a
medium or high confidence base. Data payloads (plists, iBoot images, audio)
are `unsupported: not CPU code` with the format named.

## Verification scope

Private IPSW-derived inputs helped develop these readers, but the acquisition,
original-byte witnesses, per-member receipts and resource measurements are not
part of this source proposal. This guide makes no whole-release coverage,
throughput or peer-ranking claim. For an artifact you analyze, check the
observed byte sources, authentication result, `complete`/`partial`/
`unsupported` status and persisted child IDs. See [evidence status](../benchmarks/evidence-status.md)
and [corpus policy](../benchmarks/corpus-policy.md).

Synthetic evidence: `tests/apfs_platform.rs` builds a container from the
APFS reference layouts (every decmpfs form, sparse and cloned files, a
snapshot, a sealed volume fixture, a volume group with a
firmlink, an encrypted volume) and checks tampering of headerless sealed
nodes; `tests/ota_payloads.rs` decodes xz and pbzx fixtures made by Python's
liblzma and the `xz` tool (the Apple Archive fixture inside the pbzx payload
was written from the documented field layout by a test script, not by Apple's
`aa` tool, and no real Apple Archive or OTA was available to check against);
`tests/rtkit_firmware.rs` covers IM4P, keybag and `ftab` inputs;
`tests/hostile_inputs.rs` mutates supported formats,
including AEA archives built with a generated test key (any flipped byte
before the padding must fail with nothing released) and LZBITMAP streams.
`src/aea_crypto.rs` checks HPKE against RFC 9180 A.3.1.

## Not yet supported

UDIF runs other than raw, zero, zlib and LZFSE; AEA profiles other than 1;
AEA decryption without a user-supplied key (by design); decmpfs type 10;
signature verification of seal root hashes; per-file APFS encryption; OTA
patch application (`YOP` operations are reported, not applied).

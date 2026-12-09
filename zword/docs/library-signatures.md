# Library function signatures

A stripped or statically linked binary keeps the code of the library functions it links, but not their names. zword names them from signatures built out of the libraries themselves: `zword libsig-build` reads static libraries and object files, `apply_signatures` (CLI `zword libsig-apply`) matches the binary's function starts against them, and later answers show the names found as `library_match`.

## Workflow

```
zword libsig-build --store .zword --system                 # libraries installed here
zword libsig-build --store .zword /path/libfoo.a --set-version 1.2.3
zword libsig-build --store .zword --list
zword libsig-apply  --store .zword ./stripped-binary        # match and save
zword libsig-matches --store .zword ./stripped-binary --min-confidence medium
zword decompile --store .zword ./stripped-binary 0x401230   # sub_ names now show library names
```

Over MCP: `apply_signatures` and `signature_matches`. When the store has no set for the binary's architecture, `apply_signatures` first builds sets from the libraries installed on the server's machine (`build_system_sets: false` to refuse). No set is shipped with zword, and nothing is downloaded.

Sets are generated on the user's machine rather than shipped because the libraries installed there are the ones its binaries link, and because tables derived from some sources (glibc is LGPL; libstdc++ is GPL with the runtime exception) are not cleared for redistribution here.

## What a signature is

For each function symbol defined in an executable section of an object file (ELF `STT_FUNC` or `STT_GNU_IFUNC`, local and global; COFF function symbols):

- the code bytes, `len` long (ELF `st_size`; COFF: up to the next function of the section, or its end);
- a mask over every byte a relocation can change. On x86-64 the relocated field is masked whole; relocations that the linker may relax mask more: `GOTPCRELX` (2 bytes before the field), `REX_GOTPCRELX`, `GOTTPOFF` and `GOTPC32_TLSDESC` (3 bytes before), `TLSGD` and `TLSLD` (the whole call sequence), `TLSDESC_CALL` (the call). On AArch64 only the immediate bits are masked (`CALL26`/`JUMP26` the 26-bit displacement, `ADRP` immlo/immhi, `ADD`/`LDST` lo12 the imm12, branches and literal loads their imm19 or imm14, `MOVW` the imm16); GOT and TLS forms mask the whole instruction;
- the first 32 masked bytes (the lookup key) and the FNV-1a 64 hash of the whole masked body;
- up to 8 references (strings first, then calls, then data): a direct call or jump to a named symbol; on x86-64 also a named data symbol or a string (its first 64 bytes) the code addresses through a PC-relative operand;
- the other symbols naming the same code (aliases), and the archive member.

## Matching and confidence

Every function start of the function index is a candidate. A signature hits when the masked bytes at the start equal its prefix and the masked body hashes to its hash. Each reference of a hit is then checked against the binary: the string at the referenced address, and the names at a call or data target. Names come from the image's tables and from the starts other matches name (both can contradict), and from the references of shown matches (learned names, which only confirm: when two shown functions call or address one place, the second one's expectation is checked against what the first one's library code says lives there). Matching runs three passes so learned names reach other candidates. A contradicted reference drops the hit (`rejected`).

- `solid_bytes`: bits not masked, in bytes. A signature with fewer than 6 is never matched.
- `score` = solid bytes + 8 per confirmed reference. `high` from 32, `medium` from 16, otherwise `low`; a match with fewer than 12 solid bytes is `low` whatever its references (a stub that only calls `abort` is no evidence of one library function). On x86-64 a match is also `low` (`continues: true`) when the bytes after the signature's end are neither padding (`int3`, nop forms, zero fill), `endbr64`, nor another function start: the function is longer than the library function, whose code is only its prefix. A match whose bytes three or more library names share (an idiom such as a frame around one call) is `low` unless it has at least 32 solid bytes, even when references chose one name. A compiler-split cold path (a name containing `.cold`) is always `low`.
- `matched`: the hits name one function (names from several sets or versions, and aliases, count as one). `ambiguous`: identical code under several names; all are listed in `candidates` and none is chosen, unless exactly one has the most confirmed references.
- `rejected`: code matched, but every matching signature has a reference the binary contradicts; no name.
- `shown`: matched, medium or high, and the image's tables do not name the start. Only shown names appear in other answers.

Precedence in answers: an annotation, then a name from the image's tables, then a library name. Pseudocode replaces only the `sub_<hex>` placeholder of a shown start; lines are never added or removed.

## Set file format `zword-libsig` version 1

UTF-8 text, one record per line, fields separated by tabs. Free text is escaped: bytes outside `!`..`~` and the characters `% , ; : = TAB` become `%XX`.

```
zword-libsig	1
set	name=<n>	version=<v>	arch=x86_64|aarch64	object_format=elf|coff	source=<path>	source_sha256=<hex>	generator=<text>	functions=<count>
compiler	<text>                (0 or more: the objects' .comment strings)
skipped	<reason>	<count>        (0 or more: functions or members not described)
f	<name>	<len>	<hash>	<prefix>	<masks>	<aliases>	<refs>	<member>
```

- `len`: decimal, 1 to 1,048,576. `hash`: 16 hex digits. `prefix`: hex of the first min(len, 32) bytes, masked.
- `masks`: `-` or `offset:maskhex,...`, sorted, not overlapping, inside the function. A mask bit 1 keeps the bit.
- `aliases`: `-` or comma-separated names (at most 16).
- `refs`: `-` or `offset:kind:adjust:target;...` (at most 8), kind `call`, `data` (the address of a named symbol: a type_info, vtable, global, or a function whose address is taken) or `str`. The referenced address is the field's address plus the field's value plus `adjust`; on AArch64 the field is the instruction and its value the branch displacement in bytes.

A reader rejects the whole file on any malformed record, an unknown version, a count that differs from `functions`, or a prefix with bits its mask clears. A set's id is the SHA-256 of its file. Limits: 256 MiB per file, 1,000,000 functions.

## Stored data

- Sets: `<store>/libsig-sets/v1/<sha256>.zls`.
- Applied matches: `<store>/objects/<xx>/<binary id>/libsig/v1/rev-<n>.json`: a JSON document (`format: zword-libsig-applied`, `version: 1`), a newline, and its SHA-256. A revision is staged and published by hard link; the 8 previous revisions are kept. Stored graphs, pseudocode and indexes are never changed, and no sweep profile is involved.

# Changelog

The entries below are grouped by development batch for the `0.1.0` preview. The comparison batches used Borer v0.3.0 and the same eight input binaries. [Benchmark methods and selected results](docs/benchmark-results.md)

Older stores retain their saved artifacts and IDs. Sweep profiles v46 and v47 and semantic profile 36 can still change output before the first release. Pinned printed text and stored documents remain readable. Regeneration of an affected, unstored IR, SSA or HIR document can return `stale` when it would differ from the saved artifact. A new sweep uses the current analysis profile. The signed-comparison update resumed a previous ARM64 sweep with all 11 result pins matching and reopened the saved graph and semantic pages after input removal.

## Unreleased

The private `e2ba425` distribution candidate qualified the Linux x64 and Windows x64 packages for selected install, upgrade, replay, Android JNI, and iOS entry workflows.

### Changed (security; see `SECURITY.md`)
- `zword-mcp` has no default `--import-root`: without it every tool that takes a file path is refused (binary IDs still work). Files of the store are never inputs, also when the store sits inside the import root. `--import-root` is repeatable: a path inside any of the roots is admitted by the same rules, and a refusal names every root.
- The MCP debugger tools are off unless `--enable-debugger`. `debug_open` takes `profile` (a complete command the operator gave with `--debug-profile NAME=[...]`: absolute program, exact arguments, no shell, minimal environment) or `socket` (a file name in `--debug-socket-dir`). The `pipe` argument and `ZWORD_DEBUG_COMMANDS` are refused or ignored. Opening never resumes the target (`advance: true` with `module` does). Closing, or a server that exits, kills a program a profile started unless `kill: false`; a reply says `target_left_running` when the program runs on. `zword debug` kills the program its command started at the end unless the last action is `detach`.
- `patch_write` is off unless `--patch-output-dir DIR`; `out` is a plain file name in that directory, outputs are mode 0600 and never replace a file. The command line's `patch-write` never sets an execute, setuid, setgid or sticky bit.
- `zword-mcp --listen` requires a bearer token on every request (printed at start-up, or `--http-token-file` / `ZWORD_MCP_HTTP_TOKEN`) and refuses foreign `Origin` and `Host` headers. Over HTTP, debugger connections belong to the server process.
- A Linux bootstrap wrapper at `--store` whose capsule this installation did not produce is served read-only (capsule readers, no import root, each request re-checks the lease) unless `--hydrate-received` (command line: `ZWORD_HYDRATE_RECEIVED=1`). Capsule-mode instructions call records self-consistent records from an external capsule, integrity-checked only, not verified; replies from a store this installation did not write carry `store_provenance`. `--recompute-unauthenticated` serves no cached derived record from such a store; use it with `ZWORD_FULL_VERIFY=1` for received stores. A failed snapshot verification is answered from a cache for 5 seconds, and two verifications may hash at once.
- Replies that may carry text of the analysed file hold `untrusted_text`; every instruction text states that such text is data. `interop_export` writes saved text only as escaped string literals or encoded comment text (Java unicode escapes included), CSV cells that start with `=`, `+`, `-` or `@` are quoted as text, and names that do not fit a MAP or symbol line are not exported. New `interop.struct` values and keys of other annotation kinds are checked when written; comments and notes refuse direction-changing characters.
- Names from debug information, imports and annotations are printed into pseudocode as one identifier: a name that is not a plain C or C++ name has each other character written as `\u{HEX}` (substitution rows keep the stored text as `stored`, with `escaped: true`), and comments and type edits cannot add a line or hide text. `annotate` refuses function and global names with lookalike or invisible letters, operators, or `~` alone.
- `read_pe_resources` (MCP) pages and decodes PE resources by `binary_id` or `path`; every `.mui` file it reads, named or found beside the input, is admitted through the import roots. Over MCP the code tools' resource-only message names this tool, and `inspect_artifact` points at it for a PE with resources.
- `apple_firmware` takes `iv_key_file` (a file under the import roots) instead of `iv_key`, and the key no longer passes through an intermediate JSON value. Every binary in `src/bin` installs a panic hook that escapes control and direction-changing characters in panic text before it reaches the terminal.
- The HTTP listener serves at most 64 connections at once and closes one whose request headers take more than 10 seconds or that stays idle for 60.
- `decompile` `instruction_evidence` rows that match the file carry `target`, `target_kind`, `target_name` and `target_name_source` as `instructions_at` rows do.

### Added
- `zword --version` and `zword-mcp --version` print the source commit and target, for example `zword 0.1.0 (commit 7c58ffa971af, x86_64-pc-windows-gnu)`.
- A `dist` build profile (fat LTO, one codegen unit, stripped) for release archives.
- Continuous integration checks dependency advisories, formatting, Clippy, the minimum Rust version, and tests on Linux, Windows and macOS. The release workflow stages archives for six targets with `SHA256SUMS` and verification receipts.
- User documentation: a rewritten README, [agent quickstart](docs/quickstart-agents.md), [install guide](docs/install.md) and [security policy](SECURITY.md).
- Kernelcaches: `zword kernel`, `zword kernel-sweep` and the `kernelcache` and `kernelcache_select_kext` MCP tools read IM4P, raw and fileset kernelcaches, list kexts, decode kernel fixups and name functions from sysent, Mach traps, MIG subsystems, OSMetaClass and vtables. One-call commands accept `--kext`.
- Dyld shared caches: `zword dyld-cache` and the `dyld_cache` MCP tool read split caches with `.symbols` files, slide info v1-v5, cross-image stubs and calls, and ObjC tables. One-call commands accept `--image` (not together with `--kext`).
- Boot-chain firmware: `zword firmware` and the `apple_firmware` MCP tool inspect iBoot, SecureROM, SEP, DeviceTree, trust caches and IM4M, infer a load base with evidence, and select images for analysis. Keybag IM4P payloads are decrypted only with a user-supplied IV and key.
- Apple platform: `zword apple` and the `apple_platform` MCP tool read APFS OS volumes (sealed volumes, snapshots, firmlinks, decmpfs including LZVN and LZBITMAP), pbzx, xz, Apple Archive and AEA containers, and RTKit firmware. AEA profile 1 is decrypted only with a user-supplied key, after every segment is verified.
- Snapshot inputs now carry `.verify` records (version 2) next to `input*.bin` in the store.
- One-call answers say where a name comes from. `named_by` on the rows of `find_function` and `function_at` and on the `function` of a `decompile` answer lists the tables of the file that name the start (`symbol`, `pe_export`, `go_runtime_function`, `objc_metadata`, `swift_metadata`, `import_table`), so one call answers whether a PE function is exported. A name zword inferred carries `name_inferred_from` wherever it is shown: in the brief `decompile` answer, on the rows of `callers`, `callees`, `xrefs` and `find_string` and on their subject; `import_thunk` marks a thunk named after its import there. Full `find_function` rows carry `evidence`.
- A `decompile` answer names the instructions whose semantics are not modeled: `decompilation.unmodeled_instructions` (the first four, address and disassembly) and `unmodeled_instruction_count`.
- A name spelled as pseudocode prints it (`main_gofmtMain`, `main___reporter__Write`) is found by every one-call tool; `find_function` answers with `match: "pseudocode_spelling"`.
- `callers` and `callees` list conditional branches that leave a function (`via: "conditional_branch"`), the way a function enters a block the compiler split out of it, beside calls and tail jumps; a row whose sites transfer in more than one way has `via_counts`, and `subject.fragment_of` names the function a split-off block belongs to.
- `zword-mcp setup` prints the number of tools and the bytes of tool descriptions it configures, offers `--tools core`, and refuses a `--tools` list the server would refuse.
- Selecting an image of a dyld shared cache reports what the store holds and what the call copied: `image_selection.store_copy` over MCP, `cache_files`, `cache_bytes` and `imported_bytes` from `dyld-cache select`, and `select_copies_into_store` from `dyld-cache info`, which copies nothing.

### Changed
- ARM64 call analysis retains the guarded write in the documented `codesign` method and reports `partial` where the stored error value remains uncertain. The signed-comparison rules recover a direct signed comparison from the corresponding ARM64 addition flags. [Observed case](docs/benchmark-results.md#arm64e-conditional-store-regression) · [Matched results](docs/benchmark-results.md#matched-signed-comparison-builds)
- Updated the XML and P-256 dependencies to versions that resolve the reported RustSec advisories.
- DEX sweeps record a retry attempt for every method already processed in a batch, even when more than one method encounters a temporary error.
- Source snapshot reads on macOS use kernel flags to guard against final-component symbolic links and blocking special files. AEA key readers enforce byte limits while reading and accept raw 32-byte key files that happen to be valid UTF-8.
- Over MCP, `decompile` returns 32 KiB of pseudocode unless `max_bytes` asks for more (it was 256 KiB, more than MCP clients accept as one tool result), and the decompilations attached to one `callers`, `callees`, `xrefs` or `find_string` answer hold 48 KiB together unless `decompile_bytes` is given. Text that is left is named by `next_call`, the exact `decompile` call that returns it. The CLI default is unchanged.
- `zword sweep-run --all` no longer holds its whole input in memory. The snapshot (up to 8 MiB) is hashed once and then read from the store a 4 KiB page at a time; every page is checked against the SHA-256 the verification recorded for it, and at most 1 MiB of pages per worker stays in memory. A snapshot that changes during a run now ends the run with an error that names the page and the cause, instead of the run finishing from the bytes it had loaded. The same holds for a page that is cut short or fails three reads. Nothing analyzed after the failed read is recorded, those functions stay pending for the next run, and the rows recorded before it were computed from verified bytes only.
- The tables a sweep reads from an image (function extents, PE unwind owners and exception scopes, import slots, the Go function table, the PE import index) are read once per run instead of once per worker. Callee summaries no longer keep a copy of each callee's code, and string literals are read from the verified input when asked for. A publication group is bounded at 1 MiB of staged packs as well as at four result batches. Result rows and artifact IDs are unchanged.

### Fixed
- The `apple_firmware` MCP tool no longer fails when the client leaves out `limit`.
- Kernelcache names keep their confidence and source in `name_inferred_from` and `name_confidence` instead of the demangled text, so name searches no longer match them (function index v4). A panic-string name is given only to the one function that prints it.
- Dyld shared caches: calls through the Objective-C selector stubs outside every image resolve to `objc_msgSend$<selector>`.
- Decrypting an iBoot-family or SEP payload reports `iv_verified: false` and a `first_block_unverified` warning, and load-base inference no longer keeps registers that a load pair, call or ARM32 load overwrote.
- The text check records an `else if` line's hidden statements from its own arm, and the memory operand of one read-modify-write instruction (such as `lock cmpxchg`) is printed as one read.

## Batch 4

In that batch, zword won 171 rows and Borer won 38. The remaining 66 were ties or lacked a comparable result. Native replay passed 543 and 549 of 800 sampled functions over two seeds, against Borer's 450 and 435.

### Added
- Mach-O loader fixups: chained fixups, including arm64e authenticated and tagged pointers, are decoded and used to resolve pointers in Objective-C and Swift metadata.
- Objective-C and Swift metadata: classes, categories, protocols, selectors, method implementations, Swift types, protocols and conformances, and Swift symbol demangling. Methods get names from the metadata, and `objc_msgSend` calls print with their selectors. New `metadata` command and MCP tool.
- Switch statements recovered from jump tables, and indirect tail calls.
- Stub, delay-load and Go runtime transfers are resolved; PE tail-jump, thunk and funclet entries are discovered.

### Changed
- Stored reads no longer need the original input: graphs and pseudocode reopen from the store alone after the input snapshot is gone.
- Shorter output: tail jumps to known function starts print as tail calls, call arguments are joined, and resolver thunks stay jumps.
- AArch64: return-address signing pairs, exclusive load/store loops and Go register results are modelled.
- MCP: whole-function decompilation pages, cancellation of abandoned calls, and callers found through chained unwind records.

### Known regressions
- shell32: `find_function_by_name` answered in one call but with the wrong function in the gate.
- The AArch64 fixture export omits instruction evidence, so the fixture replay scores 0 of 3,936 vectors although all 97 functions decompile complete.

## Batch 3

Gate: zword wins 151 rows, Borer 55, 68 tie or not comparable.

### Added
- Call targets named from the binary's own tables (imports, exports, symbols, Go runtime tables) and an MSVC demangler.
- Native replay: decompiled C is compiled and run against the original machine code on the real corpus.
- More dispatch tables recovered; AArch64 pointer authentication, atomics and division are lifted.

### Changed
- The structured emitter produces far fewer `goto`s and prints condensed C.
- Sweep storage uses columnar batch containers with derived graphs and documents and compact line encoding, which cut retained disk.
- Finished one-call answers are served by ID from memory.

### Known regressions (fixed in batch 4)
- Stored v47 graphs were re-derived from the input snapshot, so reads failed once the input was removed.

## Batch 2

Gate: zword wins 108 rows, Borer 64, 52 tie or not comparable.

### Added
- One-call tools: `find-function`, `function-at`, `decompile`, `xrefs`, `callers`, `callees` and `find-string` (MCP: `find_function`, `function_at`, `decompile`, `xrefs`, `callers`, `callees`, `find_string`) answer from a file path in one call, from a cold store, with no sweep.
- Native decompiler pipeline: calling-convention tables, an embedded prototype database, HIR and pruned SSA, branch-condition recovery and C-like pseudocode with recovered calls (semantic profile 36, sweep profile v47).
- Sweep profile v46: function discovery at whole-binary scale, sealed plans and a code index.
- Sweep results published in batch containers with one group commit per batch.

### Changed
- Code reads stop at ciphertext; damaged Mach-O tails stay openable; allocations are bounded.
- Return values survive stack-cookie checks; registers set up for a call are shown.

## Batch 1

Gate: zword wins 84 rows, Borer 131 (baseline before batch 1: 94 and 137).

### Added
- Task-shaped navigation: string index and search, function lookup by name or address, symbol tables, store catalog, and one-call `decompile-at`.
- x86-64 core lifter coverage (IR schema 32, sweep profile v45).
- In-engine run-to-completion sweeps (`sweep-run --all`) with isolated candidates, so one bad function cannot stop a sweep.
- Hostile-input and store-corruption harnesses. Encrypted and unparseable native images are reported as such.

### Changed
- Sweep failures are classified; navigation tools are hardened against hostile inputs and mislabelled states.

## Beta 3 (baseline)

The starting point: content-addressed store, CLI and MCP server with concurrent clients, native analysis and decompilation for x86-64, i386, AArch64 and ARM32, managed and bytecode decompilers (CIL, DEX, JVM, WebAssembly), Rust source indexing, and container support for ZIP, IPSW, IMG4, UDIF, HFS Plus, APFS, Mach-O universal binaries, filesets and dyld shared caches.

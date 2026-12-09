# Private preview readiness

This page defines the public launch bar and records historical preview results with their original candidate identities. See the [install guide](install.md) for package qualification commands.

## Public launch bar

The launch candidate passes when all four gates below are green for one frozen source revision and the exact archives intended for distribution. Keep a private register of each gate's owner, status, evidence, and remaining blockers. A missing result leaves its gate open. Public release requires separate approval.

### 1. Beat the peers on the core workflows

- **Freeze the comparison first.** Include Borer, stock Ghidra, IDA Pro with Hex-Rays, Binary Ninja, Hopper, and RE Argo. Add the relevant radare2, Rizin, RetDec and Kuna routes where they overlap, plus REA on behavior-qualified AArch64 and angr on repeated live lookup. Record the stable release or public build available at the freeze, required edition, documented route, and host for each peer. Register comparable routes and the corpus before scoring. A missing license or an unmeasured comparable workflow leaves the gate open. Record unsupported workflows with evidence and exclude them from speed rankings.
- **Keep the tasks that exposed losses.** Measure cold file-to-cited-answer agent turns, cold transient answers, cold saved answers with verified offline reopen, whole-binary analysis and export, and warm evidence retrieval. Score clue-to-code and known-entry requests separately, and compare transient and durable requests only with the same deliverable. Retain task types that exposed losses: Windows C++ clue-to-code, macOS native agent routing, ARM64 Go discovery, iOS arm64e, contested multi-worker export, and AArch64 saved answers. If a historical prompt is unavailable, document the gap and register an independently graded task on the same artifact that exercises the same behavior. Keep the original result in the record. Cover real Windows C++ PE, Linux ELF, and macOS Mach-O with relevant x86-64 and AArch64 workloads. Add the appropriate real-artifact gate for every additional workflow named in the launch claims. [Evidence status](../benchmarks/evidence-status.md)
- **Make correctness a prerequisite.** Grade against reference answers, original-byte evidence, independent disassembly and reference function inventories as applicable. Required cases must pass. Check Windows C++ virtual calls, arguments and types, and exception flow specifically. Record semantic accuracy, completeness, false positives, and explicit partial states. Zword must match or exceed each peer on these measures in the workflows where the peer supports them, with zero false behavior or byte claims on required cases. A faster incomplete answer cannot count as a win. Score crashes, timeouts, and denied calls as failures and keep every attempted case in the evidence.
- **Require a repeatable win.** For each peer on each preregistered comparable workflow and host, require a median paired Zword-to-peer end-to-end latency ratio of 0.90 or lower, a paired 95% confidence interval for that median entirely below 1.00, and Zword p95 latency at or below the peer's. Use at least 40 paired runs per scored comparison with balanced order, fixed case weights, and documented cache and concurrency conditions. Score previously losing matched workloads separately from broader cohorts. For required workflows without a comparable peer route, require no latency or correctness regression from the most recent reproducible Zword baseline. Use the stock tool catalog, same model, same prompts and permissions for live agents, and each shipping tool's documented best supported route. Record tool calls, provider tokens, peak RSS, and output size where applicable. Median peak RSS and median provider token cost must each stay within 110% of the peer where comparable. Report individual case results alongside aggregates.

### 2. Close every confirmed security finding

- **Obtain an independent audit.** Have a qualified security reviewer independent of implementation review the release source, dependency lock, build pipeline and shipping configuration. Cover untrusted file and container parsing, input and resource limits, MCP import and output authorization, OS path and link handling, local HTTP and concurrent access, store integrity and upgrade, shipped unsafe code and dependencies, and release integrity. Include any shipped debugging, emulation and patching paths. The written report records the reviewer, independence, dates, exact scope, methods, findings, and limitations against the documented trust model.
- **Collect candidate-specific evidence.** Record the commit, lockfile hash, build toolchain and features, platform matrix, archive hashes and executable hashes. Run a fresh dependency advisory scan, record the scanner and advisory database revision and date, and validate any advisory disposition against the shipped build. Run the full security regression suite and record coverage-guided fuzzing of parser/container, MCP/CLI input and path handling, and store decoding and recovery. Budget at least 24 aggregate CPU-hours per boundary, record per-target time, corpus and coverage, and disposition every crash, hang and limit violation. Cover Windows, Linux and macOS platform-specific controls with packaged tests. Keep untriaged findings and raw crash inputs private.
- **Require closure and retest.** Zero open confirmed findings at any severity. Zero unresolved security triage items or known applicable dependency vulnerabilities. Track every confirmed finding through exact-candidate native retests and independent closure, including MCP admission, snapshot verification, HTTP limits, patching, and parser bounds. A local WSL pass does not close Windows or six-host archive gates. Obtain the reviewer's written retest and sign-off linked to the exact release commit and archive digests. Changes after sign-off require independent review of the delta and fresh package checks for affected targets.

### 3. Qualify the packages a user will download

Pass clean CLI and MCP install, first-use clue-to-byte verification with ordinary agent permissions, out-of-scope import rejection, interrupted analysis recovery, source-free offline replay, previous-store upgrade, malformed-input bounds, and concurrent-client checks for every advertised host target. Use the final downloaded archives. Require verified checksums, signed provenance, and a qualification receipt tied to every archive digest. Document supported behavior and partial or unsupported states in the shipping guides. [Package qualification](install.md)

### 4. Clear the release and substantiate the claims

Approve the exact public source tree, reachable history, binary contents, fixtures, benchmark evidence, and embedded prototype data for distribution. Verify that the private vulnerability reporting channel works and has an owner. Keep the full comparison record, including losses and exclusions. Publish only scoped claims backed by the exact candidate's reproducible results, with enough conditions and coverage for a reader to check them. [Artifact provenance](release-artifact-provenance.md) · [Prototype provenance](release-prototype-provenance.md) · [Security policy](../SECURITY.md)

## Historical evidence

Prepare one exact Zword developer preview candidate for launch approval. A first-time user must be able to install it, start from a file and a question, locate the right code, verify the recovered behavior against the source bytes, and reopen the evidence. For inputs that exceed the verified scope, the user needs the affected member or address range, the reason analysis stopped, and an available next step. Keep this work private pending explicit approval. Zword's own code is Apache-2.0; redistribution clearance for the embedded prototype tables, fixtures, benchmark material, and each package remains open.

Private peer experiments identified useful regression tasks, but they do not establish a speed or completeness rank for the release candidate. Rerun cold first answer, durable whole-artifact export, warm retrieval, and restart checks with matched deliverables and original-byte, answer, coverage, CPU, RAM, and token gates. Publish qualified losses and unsupported cases alongside wins. [Evidence status](../benchmarks/evidence-status.md)

## Historical qualification plan

1. Start with a Windows C++ PE where the analyst has a question and a string or import as a clue. Withhold function names, addresses, and saved IDs. Verify the route through cross-references to the right function, at least one indirect call or exception path, and the final claim against original instructions and an independent reference. If a prerequisite stays unresolved, require the CLI and MCP to show the precise gap and its evidence.
2. Run a clean Codex session starting with the unpacked package and an input file. Verify the documented setup, import scope, a correct byte-backed answer, and pinned evidence after restart. Use the normal approval policy. Keep prepared, saved-pin comparisons as a separate measurement.
3. Exercise one ordinary and one limiting case per advertised workflow. Include stripped native code, mobile apps with multiple ABIs or slices, managed code with unresolved bodies or targets, and console containers with a readable catalog and inaccessible payload. Check what the user can still inspect or export in each limiting case.
4. Freeze and qualify the same source revision and the final archive for each of the six advertised native host targets. Include store upgrade, interruption recovery, bounded malformed-input handling, and offline replay. Stage the verified archives, documentation, and benchmark evidence for approval.

## Where analysis can stop or mislead

| User workflow | Historical evidence and planned checks |
| --- | --- |
| Install Zword and import the first file | Verify host package selection, clean MCP setup, an import outside the allowed root, and the transition from `preparing` to a usable result on each final archive. Prior package checks are historical. [Agent quickstart](quickstart-agents.md) |
| Find a function in a stripped or optimized binary | Locate a name-free target in an indexed file, expose unexplored ranges in a bare file, and exercise the known-address fallback. Check the function boundary and original bytes independently on the final archive. [Evidence status](../benchmarks/evidence-status.md) |
| Navigate from a clue to a defensible answer | Existing exact-package checks use a known target or a saved result. Give a new session only the input and a behavioral question with a string or import as a clue. Verify the cross-reference chain, selected function, and original instruction bytes. Include an unresolved indirect edge and require the user to be able to locate it and explain what remains unknown. |
| Understand a Windows C++ routine | Check a real Windows C++ binary for partial results, virtual dispatch, argument and type recovery, and exception flow against original instructions. The public source snapshot makes no whole-binary coverage claim for a vendor binary. [Evidence status](../benchmarks/evidence-status.md) |
| Follow behavior across an iOS or Android app | On the final Mac build, select the correct IPA member and architecture slice and reopen one saved method. On Android, select both a DEX method and ABI-specific ELF library from a mixed APK. Check dynamic-call uncertainty, original bytes, partial bodies, and interrupted recovery. [Apple support](apple-platform.md) · [Evidence status](../benchmarks/evidence-status.md) |
| Inspect a PlayStation game package | Distinguish observed container metadata and clear assets from encrypted or unsupported payloads. Analyze a separately supplied supported executable, keep its parent coordinates, and qualify each advertised media format independently. [Evidence status](../benchmarks/evidence-status.md) |
| Trace managed code to its implementation | Test a method with a local body and a neighboring absent, partial, or unresolved case on each advertised managed runtime. Require an explicit reason and bounded next step. [Evidence status](../benchmarks/evidence-status.md) |
| Ask Codex for a byte-backed answer | Verify ordinary tool registration, import scope, discovery, a cited answer from an input file, and saved evidence after restart using the final package. [Agent quickstart](quickstart-agents.md) |
| Reopen work after interruption or update | Repeat a committed-slice interruption, remaining-row recovery, restart without source copies, previous-store upgrade, and a damaged-batch read on the exact final archives. [Store and agent workflow](agent-workflow.md) |

Three targeted acceptance cases remain: an address inside an inferred but untraversed symbol range must not claim observed body ownership; a call graph with a known direct site and an unresolved indirect site must preserve that distinction; and a healthy saved result must remain readable when an unrelated batch is damaged. Verify each against the exact packaged CLI and MCP, original bytes, and independent reference checks. [Address ownership](../src/onecall.rs#L1534) · [Call references](../src/quick_refs.rs#L1761) · [Saved function lookup](../src/lookup.rs#L211)

The older private runs below identify required regression tasks. They do not qualify the next downloadable archive, a public speed rank, or redistribution of their inputs and raw receipts. [Evidence status](../benchmarks/evidence-status.md)

### Saved function lookup

CLI `functions` and MCP `find_functions` use published result statuses for lookup summaries and automatic sweep selection. Retest a requested healthy batch with an unrelated damaged batch, then compare the returned pin, explicit fault, page boundary, and assumption counts after restart. Measure cold and warm lookup costs on the exact candidate without including private historical timings here.

### ARM64 AES and the combined candidate

The AArch64 native profile models supported AES operations and retains original instruction evidence. Verify effects against independent execution, check which functions stay partial, and compare saved graph and pseudocode pages before and after restart. Repeat the PE SIMD regression and cross-profile replay on the candidate that ships.

### Verified ownership for inferred function extents

An inferred function extent is metadata, not proof that every address inside it was decoded. A query in an untraversed gap must return partial ownership or an explicit known-entry assumption, while a verified interior instruction can resolve to its observed graph. Exercise both CLI and MCP on paired indexed and bare fixtures and inspect the original bytes.

### Packaged client and app workflows

A fresh agent must register the packaged server, discover the necessary tools, reject an out-of-root import, answer from the file rather than a prepared pin, and reopen the cited result after restart. On Android, test DEX and ABI-specific native members in one APK. On iOS, test a clear app member, architecture selection, original parent offsets, and an encrypted control that remains unsupported without a key. Console checks must separate outer metadata from readable code.

### Selected encrypted Mach-O diagnostic

A Mach-O encryption declaration is observed metadata. The analysis must not present encrypted code bytes as decoded instructions; it should identify the affected range and give a bounded next step. Recheck the clear and encrypted controls with original-byte reads on the exact archive.

### Concurrent MCP soak

Run multiple independent clients against one packaged server while sweeps publish and readers page saved results. Record requests, failures, latency distribution, CPU, peak memory, retained disk, and abandoned staging. Interrupt a writer, restart, and verify committed and remaining rows against a control. The final candidate needs a fresh receipt on every advertised host.

### Linux x64 distribution PGO package

Record the build profile, training corpus digest, Rust toolchain, target, source commit, archive checksum, executable hashes, and glibc requirement. Verify first use, interrupted recovery, detached replay, and a previous-store upgrade from the unpacked archive in a clean Linux environment. An older PGO package cannot qualify a later candidate.

### Ordinary build speed checks

Compare the exact ordinary candidate to a reproducible previous Zword baseline on fresh stores for cold answers and exports, and on detached saved results for warm retrieval. Use balanced pairs, pinned inputs, wall and process-tree CPU, peak RAM, equal output, and explicit regressions. Retain losses and inconclusive cases.

### Exact ordinary archive against stock Borer

The older Borer comparison is a regression target, not a current release result. Rerun the preregistered matched tasks on the final archive and a pinned stock Borer build. Qualify original bytes, independently witnessed function starts, complete and partial output, saved reopen, and resource use before making a speed claim. [Evidence status](../benchmarks/evidence-status.md)

### Exact ordinary archive against stock Ghidra

The older Ghidra comparison is also historical. Use the final archive and a pinned stock Ghidra route on the same original files and equal deliverables. Include its analysis settings, timeouts, discovered and missed starts, complete and partial output, CPU, RAM, and saved result checks. Report unsupported or incomplete routes explicitly. [Evidence status](../benchmarks/evidence-status.md)

### Native Windows x64 MSVC archive

Verify the downloaded MSVC archive on a clean native Windows host with its runtime prerequisite, checksum, executable provenance, private store ACL, CLI and MCP startup, interruption recovery, detached replay, concurrent clients, and previous-store upgrade. Earlier local Windows checks do not qualify the final archive.

### Windows clue-to-code qualification

Start with a real Windows C++ PE and a string or import clue, without giving the agent a function address or saved pin. Follow byte-backed references into the relevant routine and inspect virtual dispatch, argument width, inferred types, and exception flow. Preserve partial graph and pseudocode states and verify each report-grade claim against original instructions and an independent reference. A correct saved-pin lookup alone does not pass this task.

## Completion gates

- [ ] Qualify each final archive on its native host. Cover Windows, Linux, and macOS on x86-64 and ARM64 with the advertised toolchains. Pin the source, binary and archive digests. Run the installed CLI and MCP through clean setup, first sweep, interruption and resume, restart, detached replay, and a previous-store upgrade.
- [ ] Run the first-user acceptance cases above on pinned files using the exact candidate. Cover stripped native code, clean agent setup, Android and iOS app paths, console metadata and executables, and a real Windows C++ clue-to-code task. Require each advertised path to yield a byte-backed answer or correctly report its observed limit.
- [ ] Tie the release suite, concurrent MCP soak, and matched agent workflows to the final archived binaries. Use the stock tool catalog and the same model and tasks in agent comparisons. Score first correct answer, cited evidence, tool selection, total time, and tokens. Review startup, durable export, and warm retrieval against the accepted baseline.
- [ ] Stage the exact archives, checksums, tested quickstart, coverage limits, third-party notices, and support instructions. Verify bounded handling of invalid inputs, report recovery and resource limits, and confirm the private security reporting path before any public launch. [Security guidance](../SECURITY.md)

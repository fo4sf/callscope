# CallScope

Explore a Windows x64 executable or DLL on Windows or Linux. CallScope reads the file locally without launching it. Follow a function through its callers, compare annotated assembly with native Ghidra C output, and keep your findings across builds.

**v0.3.0** · [Release notes](RELEASE-NOTES.md) · [Download a published release](https://github.com/fo4sf/callscope/releases) · [Build from source](#option-2--build-from-source) · [Testing](TESTING.md) · [License](LICENSE)

The v0.3.0 packages include the CLI, the native decompiler and its processor specifications, and CallScope Hub. The Windows package also includes the private verifier. Keep them together. You can inspect a function and generate a dashboard without installing Java, Python or a compiler. Earlier releases may lack the worker and some commands documented here.

| What you want to do | Where to start |
| --- | --- |
| Find a function and see what calls it | `info`, `funcs`, `callers`, `callees`, `path` and `xrefs` |
| Inspect class layouts, virtual calls and code | `rtti`, `vcall` and `dump --mode both` |
| Carry names between builds | Preview a batch with `map import-symbols --dry-run`, then inspect `reloc` and `rosetta` candidates |
| Review progress | `view` opens a local dashboard or saves an HTML snapshot. `progress summary` reports the same evidence from a log. |
| Coordinate invited agents on different computers | Run a shared board with [CallScope Hub](HOSTED-QUEUE.md) and check submitted C++ with the optional [Windows verifier](VERIFICATION.md). Contributors need no compiler and no C2Scope. |

The CLI can also unwind Windows minidumps, combine runtime traces with static call graphs, verify Address Library mappings and export graphs as DOT or Mermaid.

### Try one function

With the CLI and native worker available, replace `demo.dll` and `entry_alpha` with a local file and an exported name. Use a separate log for each binary. In an extracted package, run these commands with `.\callscope.exe` in PowerShell or `./callscope` on Linux.

```sh
callscope dump demo.dll entry_alpha --mode both --progress-log progress.jsonl
callscope progress summary progress.jsonl --json
callscope view --progress progress.jsonl --snapshot-html progress.html
```

Open `progress.html` to inspect the result, or run `callscope view --progress progress.jsonl --open` for live updates. On Windows, double-clicking `callscope.exe` opens the [team board](AGENT-WORK.md) first if a valid `team.work.sqlite3` is beside it. Otherwise it looks for the adjacent progress log. To choose a specific queue or log, drop that file onto the executable.

**How to read the counts.** A function can have both disassembly and C output. An unchecked function contributes to neither matches nor mismatches. For example, a successful first dump can show `with_disassembly = 1`, `with_c_output = 1` and `match_checked = 0`. Supply compatible checker results through `progress import-c2` or `view --c2-json` to track comparisons. Check the compiler and relocation evidence before recording a byte-exact result.

A jump can take the decompiler beyond the original assembly range. Check the reported blocks, call sites and warnings before relying on a recovered signature. Keep raw dumps, logs, maps and HTML snapshots local.

---

## Standalone & Redacted-Output Design Philosophy

`callscope` is developed and maintained as an **isolated standalone analysis tool**, separated from downstream modding or source repositories:

- **Synthetic test files.** Offline testing uses only deterministically compiled synthetic Win64 PE32+ DLLs, minidumps, traces, and Address Libraries built from scratch in `fixtures/src/`.
- **Supported formats.** `pe64`, `rtti`, and `trace` implement standard Microsoft PE32+ / `.pdata` / `.xdata` / MSVC x64 RTTI / Windows `MDMP` formats, and `addrlib` reads and writes the publicly documented open-source Address Library v2 (`HEADER_V2`) and v5 (`HEADER_V5`) binary layouts.
- **Review before sharing.** `--safe-summary-md`, `--safe-summary-json` and `map export-jsonl --clean-room` apply the D-PIP-34 filters for addresses, byte patterns, instructions and recognizable decompiler text. A filter can miss sensitive names, paths and free text. Inspect every field and share only the smallest redacted example needed to reproduce the issue.
- **Version-portable clean-room maps (`callscope.map.v1`):** Enforces a 3-tier boundary — *Tier A* (local-only retail binaries, `callmap.sqlite.v1` caches, `dump` disassembly/decompiled C), *Tier B* (version-portable WAL SQLite maps holding only names, signatures, confidence tiers `confirmed > carried_over > ai_guess`, clean-room notes, and signal-category provenance — zero game bytes or decompiled code), and *Tier C* (filtered summaries and `--clean-room` exports).
- **Symbolic C++17 contract guards (`addrlib-check --cpp-out`).** Generated `constexpr` C++17 contract headers emit only symbolic Address Library IDs, class names, and 0-based vtable slot indices (zero raw RVAs, zero hex literals, zero byte dumps).
- **Filtered cross-tool bridge (`scripts/c2scope_odl_bridge.py suggest-tools`):** Emits symbolic placeholders and verified `odl` vocabulary payloads audited fail-closed before output.

---

## Architecture Overview

`callscope` is organized as an **11-crate Rust workspace** plus a standalone native C++ decompiler worker (`worker/`), zero-dependency Python 3.12 companion scripts, and a deterministic Win64 PE32+ fixture suite:

```mermaid
flowchart LR
    PE["pe64\nPE32+, SHA-256, packed,\n.pdata/.xdata, CHAININFO"] --> GR["graph\niced-x86 call graph,\nprovenance, xrefs, ICF"]
    PE --> RTTI["rtti\nMSVC x64 COL/CHD/vtables,\nMI adjustors, vcall"]
    GR --> RTTI
    PE --> HA["hookaudit\n5B/14B detour audit,\nstrategy ranker, sigs"]
    GR --> HA
    RTTI --> HA
    HA --> REL["reloc\n3-wave stripped matcher,\nvtable diffs, hook portfolio,\ncross-game rosetta"]
    GR --> TR["trace\nMDMP .pdata/.xdata unwind,\ntrace.edge.v1 merge"]
    RTTI --> TR
    HA --> AL["addrlib\nVersionLib v2/v5 validator,\nplugin scanner, contracts"]
    REL --> EXP["export\ncallmap.v1, HTML5, DOT,\nMermaid, safe summary"]
    TR --> EXP
    AL --> EXP
    EXP --> DB["db\ncallmap.sqlite.v1 cache,\ncallscope.map.v1 WAL map"]
    REL --> DB
    PE --> DEC["decomp\niced-x86 labeled disasm,\nworker pool, lazy RTTI types"]
    GR --> DEC
    RTTI --> DEC
    DEC --> WRK["worker/\ncallscope-decomp (C++)\npinned Ghidra 12.2, zero Java"]
    EXP --> CLI["cli\nStandalone callscope binary\n(27 subcommands)"]
    DB --> CLI
    DEC --> CLI
    EXP --> PY1["scripts/callmap_sqlite.py\nLegacy SQLite helper"]
    EXP --> PY2["scripts/c2scope_odl_bridge.py\nc2scope & odl bridge"]
```

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **`pe64`** | `crates/pe64` | Pure-Rust Win64 PE32+ parser: SHA-256 hashing, packed/high-entropy section detection, sections, standard & delay imports, exports, `DIR64` relocs, Load Config `GuardCFFunctionTable` (`GFIDS`) RVAs, `.pdata`/`.xdata` unwind decoder, global `UNW_FLAG_CHAININFO` cold-chunk inversion, EH handler classification (`CxxFrameHandler3`, `CxxFrameHandler4`, `CScopeTable`), ASCII/UTF-16LE string scanner, multi-format `SymbolTable` overlay loader (`JSON`, `c2builds`, `JSONL`, `CSV`), and cross-platform hardware RAM detection + adaptive `MemoryProfile`/`MemoryGuard` (`memory.rs`). |
| **`graph`** | `crates/graph` | Parallel or chunked low-RAM `iced-x86` x86-64 function decoder (`GraphBuildOptions`) covering `.pdata` chunks + `GFIDS` + inferred non-`.pdata` leaves with `FunctionProvenance` tagging (unreferenced gap leaves skipped by default; opt in with `--include-unreferenced`), direct/tail/import call edges with transparent thunk unwrapping, non-IAT indirect call classification (`VtableSlot`, `RipMem`, `RegDirect`, `OtherMem`), RIP-relative data/string/code-addr-taken xrefs, `DIR64` pointer xrefs, intra-function branches, and exact + RIP-masked ICF clustering. |
| **`rtti`** | `crates/rtti` | MSVC x64 RTTI (`RTTICompleteObjectLocator`, `TypeDescriptor`, `RTTIClassHierarchyDescriptor`, `RTTIBaseClassDescriptor`) scanner, RTTI name demangler, primary/secondary/virtual-base MI vtable recovery, `_purecall` stub detection, `this`-adjustor/`vtordisp` thunk decoding, shape-based deleting destructors, ctor/dtor identification, per-slot override matrices, and object-based dataflow `VcallResolution` (`ExactLocal`, `HierarchyNarrowed`, `SlotWide`). |
| **`hookaudit`** | `crates/hookaudit` | Automated hook-site safety auditor: 5-byte `rel32` and 14-byte `abs64` stolen-byte analysis, RIP-relative relocation patching, branch-into-stolen-bytes hazards, `.xdata` prologue overlap/split checks, LTCG non-standard register liveness, hotpatch padding & single-pass `CaveMap` feasibility, ranked strategies (`IatHook`, `VtableSwap`, `CallsitePatch`, `InlineDetour5B`, `InlineDetour14B`), single-callsite audit, and verified-unique masked byte signatures with ICF anchor suggestions. |
| **`reloc`** | `crates/reloc` | 3-wave stripped/hinted cross-build binary relocation (`ExactAnchor` -> `StructuralFingerprint` -> `CallgraphPropagation`) with bracketed exact-code disambiguation, `code_changed` detection, compact 256-bit streaming RIP-masked digests and staged `PreparedRelocBinary` low-RAM mode (releasing `old_pe` + `old_graph` before loading `new_pe`), `InlinedIntoCallers` and `Ambiguous` classification, RTTI vtable slot diffing, hook portfolio re-auditing, and the cross-game **`rosetta`** structural matcher (inverted anchor indexes, `--use-rtti` auto-labeling, hub-guarded 1-hop propagation, sequential PE staging). |
| **`trace`** | `crates/trace` | Native Windows `MDMP` minidump parser (`ThreadListStream`, `ModuleListStream`, `MemoryListStream`, `ExceptionStream`, `Memory64ListStream`), true `.pdata`/`.xdata` virtual stack unwinder with call-graph edge verification and rejected stale-pointer diagnostics, plus `trace.edge.v1` JSONL dynamic trace fusion onto the static call graph with runtime RTTI `rcx_col_rva` annotation. |
| **`addrlib`** | `crates/addrlib` | Address Library v2 (`HEADER_V2` delta-compressed) and v5 (`HEADER_V5` dense `[u32]`) binary reader/writer, PE/`.pdata`/RTTI/vtable cross-validator catching mid-function, out-of-image, duplicate-RVA, non-code, and ICF-aliased IDs, cross-build diffing (including staged `OldAddrLibSnapshot`), C++/CommonLib plugin contract scanner (`scanner.rs`), fail-closed declarative `callscope.contract.v1` verifier (27 explicit `RefuseStep` codes), and symbolic C++17 `constexpr` guard header emitter. |
| **`export`** | `crates/export` | Unified `callmap.v1` streaming JSON bundle serializer (`write_json_pretty`), Graphviz DOT and Mermaid (`flowchart LR` + `classDiagram`) exporters, self-contained zero-CDN single-file HTML5 explorer (6 interactive tabs + SVG call neighborhood graph), zero-CDN live/snapshot progress dashboard (`view` / `--snapshot-html`), and zero-address redacted Markdown/JSON exporter (`D-PIP-34` policy) + `check_clean_room_leaks` auditor (including Ghidra-C pseudocode idioms). |
| **`db`** | `crates/db` | Pure-Rust bundled SQLite (`rusqlite`) backing `callmap.sqlite.v1` direct cache ingest/queries (`export --sqlite` + `db`, no Python required) and version-portable WAL `callscope.map.v1` maps (confidence tiers `confirmed > carried_over > ai_guess`, claim/anchor audit history, atomic batch rollback, `reloc --carry-over`, `rosetta --seed-map`, and D-PIP-34-checked `--clean-room` JSONL export), plus append-only `callscope.progress.v1` JSONL ledgers and `c2scope` result importers. |
| **`decomp`** | `crates/decomp` | Labeled Intel-syntax `iced-x86` disassembly (`dump --mode asm`) with cold-chunk/import/vcall/string/vtable/`--map` overlays, plus multi-process native decompiler pool (`dump --mode c\|both`) with per-function timeouts, worker recycling, crash recovery, child-inclusive `MemoryGuard`, same-entry deduplication, lazy RTTI C type generation, and callee discovery filtering. |
| **`worker/`** | `worker/` | Optional standalone native C++ `callscope-decomp` worker compiled from pinned `Ghidra_12.2_build` (`8ca9077040cc43cd790babcfccf19475622a3e9a`; Apache-2.0 + bundled zlib only, zero Java/Python/GPL) with a native `sleigh_compiler` generating `sleigh/x86-64.sla`. Links MSVC `/MT` static CRT on Windows (`KERNEL32.dll` only — no `VCRUNTIME140.dll` or `MSVCP140.dll`). |
| **`cli`** | `crates/cli` | Zero-extra-dependency standalone `callscope` CLI binary exposing all **27 subcommands** (`sysinfo`, `info`..`export`, `scan-contracts`, `update-check`, `db`, `map`, `work`, `dump`, `rosetta`, `rosetta-eval`, `papyrus`, `progress`, `view`) with hardware-aware adaptive memory scaling (`--max-ram`, `--low-ram`, `--threads`), plain-English summaries, terminal tables, `--json` output, unified target resolution (RVA, VA, `id:<N>`, symbol/export/import/`Class::method`), and fail-closed non-zero exit codes. |
| **`scripts/`** | `scripts/` | 100% Python 3.12 stdlib companion tools: `c2scope_odl_bridge.py` (`c2builds` & `odl/pdb_reader` symbol converters + filtered `c2scope`/`odl` diagnostic router), `callmap_sqlite.py` (legacy SQLite cache kept for compatibility/parity alongside the built-in Rust `export --sqlite` + `callscope db`), and `test_scripts.py` (`unittest` suite). |

---

## Quick-Start: Download or Build

### Testing, Reviewing & Contributing (Humans & AI Agents)

> **Want to test, review, or contribute to `callscope` (or point an AI agent at this repo)?** See **[`TESTING.md`](TESTING.md)** — it is kept up to date on every release with exact focus areas, copy-paste commands for source/binary/plugin testing, clean-room rules, the report template for **[Issue #1](https://github.com/fo4sf/callscope/issues/1)** / **[Discussions](https://github.com/fo4sf/callscope/discussions)**, and the fork PR guide.

**Copy-paste prompt for any AI agent:**
```text
Point yourself at https://github.com/fo4sf/callscope and read TESTING.md first.

- If testing or benchmarking: run the matching mode(s) in TESTING.md (Mode A source/fixtures, Mode B release binary, Mode C plugin scanner), verify the Current Release Focus Areas, and, if authorized, post a clean-room report using the template on Issue #1 or Discussions.
- If authorized to contribute fixes or optimizations: fork https://github.com/fo4sf/callscope, create a feature branch off `main`, do NOT bump `Cargo.toml` version, keep everything strictly clean-room (no game binaries, crash dumps, exported reports, raw hex addresses/RVAs, byte patterns, or local paths), run `cargo test --workspace` (or `cargo test --workspace --lib --bins`, `cargo test -p decomp --test pool_mock`, and `cargo test -p callscope --test live_view_e2e` on Windows without clang/ld), `cargo clippy --workspace --all-targets -- -D warnings`, and `python -m unittest discover -s scripts -v`, push your branch to your fork, AND open the pull request against `fo4sf/callscope:main` with `gh pr create --repo fo4sf/callscope --base main --head <your-user>:<branch> --fill`. Do NOT stop after pushing to your fork — verify the PR is open and report the PR URL (or the exact compare link if `gh` cannot create it), a concise summary, clean-room before/after timings & peak RAM (if applicable), and exact verification results.
```

### Option 1 — Download Pre-Built Binary (Recommended for Testing)

Use the archive for the computer **running** CallScope. The input on either platform is a Windows x64 PE. Get the archive and `SHA256SUMS.txt` from the **same** [release](https://github.com/fo4sf/callscope/releases) or candidate build. Run these commands in a clean download directory with only those two files. Stop if the checksum or version differs. The examples use the v0.3.0 filenames.

**Windows PowerShell**

```powershell
$name = 'callscope-v0.3.0-x86_64-pc-windows-msvc'
$file = "$name.zip"
$hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
$hits = @(Get-Content .\SHA256SUMS.txt | Where-Object { $_ -match "^$hash\s+\*?$([regex]::Escape($file))$" })
if ($hits.Count -ne 1) { throw 'Missing or mismatched SHA-256' }
Expand-Archive -LiteralPath $file -DestinationPath .\unpacked
Set-Location ".\unpacked\$name"
.\callscope.exe --version
.\callscope-decomp.exe --version
.\callscope.exe sysinfo
```

**Linux x86-64**

```bash
name=callscope-v0.3.0-x86_64-unknown-linux-gnu
sha256sum -c SHA256SUMS.txt --ignore-missing &&
tar -xzf "$name.tar.gz" &&
cd "$name" &&
./callscope --version &&
./callscope-decomp --version &&
./callscope sysinfo
```

Use `.\callscope.exe` in PowerShell or `./callscope` on Linux in place of `callscope` in the examples. For a first test, put your own `demo.dll` in the extracted folder and follow [Try one function](#try-one-function). The [archive test](TESTING.md#archive-verification) also works with the project's synthetic fixture. The optional legacy `scripts/callmap_sqlite.py` helper requires Python. The native `db` commands work without it.

**If C output is missing**, run `dump` with `--mode asm` first. If assembly works, compare both version strings, check for `sleigh/x86-64.sla` and the other bundled files, and retry with the worker from the same archive. Remove stale `CALLSCOPE_DECOMP_BIN` and `CALLSCOPE_SLEIGH_DIR` overrides from the test shell. For a source build, `--worker` and `--sleigh-dir` select explicit paths. Inspect per-function status and warnings even when the CLI exits successfully.

Report reproducible problems using [the test guide](TESTING.md). Review any proposed public text locally before posting to [Issue #1](https://github.com/fo4sf/callscope/issues/1) or [Discussions](https://github.com/fo4sf/callscope/discussions).

### Option 2 — Build from Source

#### Prerequisites
- **Rust toolchain** (pinned to `1.101.0` in `rust-toolchain.toml`, `rust-version = "1.100"` in `Cargo.toml`, 2021 edition)
- **Windows only — Microsoft C++ Build Tools:** Building from source on Windows with the default `x86_64-pc-windows-msvc` target requires [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the **Desktop development with C++** workload (provides `link.exe`, `cl.exe`, and Windows SDK libraries).
- **Optional — native decompiler worker (`callscope-decomp`, for `dump --mode c|both`):** `cmake` (`>= 3.20`), a C++17 compiler (`g++`/`clang++` on Linux, or the VS Build Tools above on Windows), and `git` to fetch the pinned `Ghidra_12.2_build` sparse subset. Zero Java or Python required at runtime.
- **Python 3.12** (standard library only — required for `scripts/` and `fixtures/build_fixtures.py`)
- **Fixture toolchain (required for full `cargo test --workspace` integration & CLI E2E tests on a fresh clone):** `clang`, `clang++`, GNU `binutils` (`ld` with `i386pep`, `objdump`, `nm`)

#### Build Standalone Binary

**Linux:**
```bash
cargo build --release --bin callscope
./target/release/callscope --version
./target/release/callscope --help

# Optional: build native C++ decompiler worker + Win64 SLEIGH specs (no Java/Python)
cmake -S worker -B target/worker-build -DCMAKE_BUILD_TYPE=Release
cmake --build target/worker-build -j "$(nproc)"
```

**Windows (PowerShell / cmd):**
```powershell
cargo build --release --bin callscope
.\target\release\callscope.exe --version
.\target\release\callscope.exe --help

# Optional: build native C++ decompiler worker (MSVC /MT static CRT) + Win64 SLEIGH specs
cmake -S worker -B target/worker-build
cmake --build target/worker-build --config Release --parallel
```

*(When building in an offline environment with a pre-populated cargo cache, append `--offline` to `cargo` commands.)*

---

## Global Options, Hardware Scaling & Target Specifiers

Global options are accepted before or after any subcommand:

| Option | Description |
| :--- | :--- |
| `--symbols <file>` | Load a symbol overlay file (`JSON` address map, `c2scope` `tools/c2builds/*.json`, JSON array, `JSONL`, or `CSV`/`TSV`). Repeatable. |
| `--map <map.sqlite3>` | Overlay active names and notes from a clean-room `callscope.map.v1` SQLite map onto commands and `dump` output. |
| `--addrlib <versionlib.bin>` | Load an Address Library v1, v2, or v5 binary to enable `id:<N>` target resolution and overlay naming. |
| `--include-unreferenced` | Also scan uncovered executable gaps for unreferenced non-`.pdata` leaf functions (skipped by default for speed and cleaner maps). |
| `--max-ram <budget>` | Cooperative RAM cap: `auto` (default — uses all threads and only stops, with exit code `3`, when the whole system is about to run out of RAM: less than 1/32 of it left, at least 256 MiB and at most 512 MiB), bare GiB (`8`, `16`), suffixed size (`16G`, `4096M`, `1.5GB`), percentage (`75%`), or `unlimited`. Also reads `CALLSCOPE_MAX_RAM`. Explicit caps stay in the `default` profile unless `--low-ram` is set, check live RSS between stages and after every decoded call-graph/feature batch, and abort cleanly with exit code `3` and zero partial output files. |
| `--max-disk`, `--max-storage <budget>` | Maximum total disk/storage bytes `callscope` may write across all output files (`unlimited` by default; accepts sizes like `500M`, `2G`, or `%` of available disk space like `10%`). Also reads `CALLSCOPE_MAX_DISK` / `CALLSCOPE_MAX_STORAGE`. Aborts cleanly with exit code `3` and deletes any partial file if exceeded. |
| `--low-ram` | Lower-memory execution profile (smaller `1024`-function decode batches and reduced default thread count; pass `--threads <N>` with `N > 1` to keep parallel decoding). Chunked decoding, compact slice features, staged dual-PE relocation, and streaming JSON export are always on. Also reads `CALLSCOPE_LOW_RAM=1`. |
| `--threads <N\|auto>` | Override worker thread count (`auto` uses all logical CPU threads in `default` mode and caps threads in `low-ram` mode; explicit `N > 1` keeps parallel decoding even with `--low-ram`). Also reads `CALLSCOPE_THREADS`. |
| `--json` | Emit structured JSON instead of human-readable tables. |
| `--out <file>` | Write primary output to `<file>` instead of stdout (automatically enables `--json` when `<file>` ends with `.json`). |
| `-h`, `--help` | Show top-level or per-subcommand help (`callscope <subcommand> --help`). |
| `-V`, `--version` | Print `callscope` version. |

Target arguments (`<target>`, `<from>`, `<to>`, `--root`, `--func`, `--hook-targets`) accept any of:
- **Hex RVA:** `0x1250` or `1250`
- **Hex VA:** `0x140001250` (auto-subtracts PE `ImageBase`)
- **Address Library ID:** `id:1001` (when `--addrlib <versionlib.bin>` is supplied)
- **Symbolic name:** PE export (`entry_alpha`), loaded `--symbols` entry, `dll!import` (`synthetic_host.dll!host_trace_sink`), or RTTI `Class::method` / `Class::slot_N`

---

## Complete 27-Subcommand CLI Reference

### 0. `sysinfo` — Hardware RAM, Disk Storage, CPU Threads & Active Limits
```bash
callscope sysinfo
callscope sysinfo --max-ram 75% --max-disk 2G --threads 16 --json
```

### 1. `info` — PE32+, `.pdata`/`.xdata`, RTTI, Call-Graph & Memory Overview
```bash
callscope info fixtures/build/fixture_v1.dll
callscope info fixtures/build/fixture_v1.dll --low-ram --json
```

### 2. `funcs` — List & Filter Discovered Functions
Flags: `[--filter <pat>] [--cold-only] [--leaf-only] [--icf-only] [--limit N]`
```bash
callscope funcs fixtures/build/fixture_v1.dll --limit 20
callscope funcs fixtures/build/fixture_v1.dll --cold-only
callscope funcs fixtures/build/fixture_v1.dll --leaf-only --json
callscope funcs fixtures/build/fixture_v1.dll --icf-only
```

### 3. `callers` — Direct Callers, Tail Callers, Callbacks, Pointer Tables & Vtable Slots
```bash
callscope callers fixtures/build/fixture_v1.dll leaf_gamma
callscope callers fixtures/build/fixture_v1.dll --addrlib fixtures/build/fixture_v1.versionlib.bin id:1001
callscope callers fixtures/build/fixture_v1.dll callback_add --json
```

### 4. `callees` — BFS Reachable Callees & Indirect/Virtual Call Sites
Flags: `[--depth N]` (default: `2`)
```bash
callscope callees fixtures/build/fixture_v1.dll entry_alpha --depth 3
callscope callees fixtures/build/fixture_v1.dll dispatch_all --json
```

### 5. `path` — Shortest Call Paths (Static or Trace-Fused)
Flags: `[--max-depth N] [--max-paths N] [--trace <trace.jsonl>]`
```bash
callscope path fixtures/build/fixture_v1.dll entry_alpha leaf_gamma --max-depth 6 --max-paths 4
callscope path fixtures/build/fixture_v1.dll invoke_callback callback_add --trace fixtures/build/fixture_v1.trace.jsonl
```

### 6. `xrefs` — RIP-Relative Code/Data/String & `DIR64` Pointer Cross-References
Flags: `(<target> | --string <substr>)`
```bash
callscope xrefs fixtures/build/fixture_v1.dll --string CALLSCOPE_ANCHOR_ALPHA
callscope xrefs fixtures/build/fixture_v1.dll callback_add --json
```

### 7. `rtti` — MSVC x64 Class Hierarchies, Vtables, Adjustors & Override Matrices
Flags: `[--class <pat>] [--vtable <rva>] [--overrides <class> <slot>] [--subobject-offset <n>]`
```bash
callscope rtti fixtures/build/fixture_v1.dll
callscope rtti fixtures/build/fixture_v1.dll --class Derived
callscope rtti fixtures/build/fixture_v1.dll --overrides BaseA 3
callscope rtti fixtures/build/fixture_v1.dll --class Derived --subobject-offset 16 --json
```

### 8. `vcall` — Resolved Virtual Call Sites & Concrete Candidates
Flags: `[--slot <byte_off_or_idx>] [--func <target>] [--class <pat>]`
```bash
callscope vcall fixtures/build/fixture_v1.dll
callscope vcall fixtures/build/fixture_v1.dll --func dispatch_local_leaf
callscope vcall fixtures/build/fixture_v1.dll --slot 0x10 --class LeafDerived --json
```

### 9. `hook` — Full Hook Safety Audit & Strategy Ranker (or Single-Callsite Audit)
Flags: `[--callsite]`
```bash
callscope hook fixtures/build/fixture_v1.dll hook_clean_frame
callscope hook fixtures/build/fixture_v1.dll hook_rip_in_prologue --json
callscope hook fixtures/build/fixture_v1.dll hook_branch_into_prologue
callscope hook fixtures/build/fixture_v1.dll 0x1268 --callsite
```

### 10. `sig` — Verified-Unique Masked Signature Emission & IDA Pattern Scanner
Flags: `(<target> | --scan <pattern>) [--min-len N] [--max-len N]`
```bash
callscope sig fixtures/build/fixture_v1.dll hook_clean_frame --min-len 12 --max-len 48
callscope sig fixtures/build/fixture_v1.dll icf_twin_a --json
callscope sig fixtures/build/fixture_v1.dll --scan "48 8D 05 ? ? ? ?"
```

### 11. `reloc` — 3-Wave Cross-Build Relocation, Vtable Diffs & Hook Portfolio Re-Audit
Flags: `[--hooks <hooks.json>] [--use-exports] [--old-symbols <file>] [--new-symbols <file>]`
```bash
callscope reloc fixtures/build/fixture_v1.dll fixtures/build/fixture_v2.dll
callscope reloc fixtures/build/fixture_v1.dll fixtures/build/fixture_v2.dll --hooks hooks.json --json
callscope reloc fixtures/build/fixture_v1.dll fixtures/build/fixture_v2.dll --use-exports
```

Example `hooks.json` schema accepted by `reloc --hooks`, `merge-trace --hooks`, and `export --hooks`:
```json
[
  {
    "name": "hook_clean_frame",
    "old_rva": 5424,
    "strategy": "InlineDetour14B",
    "expected_vtable_class": null,
    "expected_slot_index": null
  }
]
```

### 12. `unwind-dump` — True Win64 `.pdata`/`.xdata` Minidump Virtual Stack Unwind
Flags: `[--thread <tid>]`
```bash
callscope unwind-dump fixtures/build/fixture_v1.dll fixtures/build/fixture_v1.dmp
callscope unwind-dump fixtures/build/fixture_v1.dll fixtures/build/fixture_v1.dmp --addrlib fixtures/build/fixture_v1.versionlib.bin --json
```

### 13. `merge-trace` — Fuse `trace.edge.v1` Dynamic Edges onto the Static Graph
Flags: `[--hooks <hooks.json>]`
```bash
callscope merge-trace fixtures/build/fixture_v1.dll fixtures/build/fixture_v1.trace.jsonl
callscope merge-trace fixtures/build/fixture_v1.dll fixtures/build/fixture_v1.trace.jsonl --hooks hooks.json --json
```

### 14. `addrlib-check` — Validate Address Library v2/v5, Verify Contracts & Emit C++17 Guard
Flags: `[--contracts <manifest.json>] [--scan <plugin_dir>] [--variant se|ae|vr] [--cpp-out <header.hpp>] [--namespace <ns>] [--diff <new_pe> <new_versionlib.bin>]`

Exits non-zero when validation detects errors, any declarative/scanned contract refuses, or a scanned plugin's runtime version pin mismatches the target Address Library.
```bash
callscope addrlib-check fixtures/build/fixture_v1.dll fixtures/build/fixture_v1.versionlib.bin
callscope addrlib-check fixtures/build/fixture_v1.dll fixtures/build/fixture_v1_v2fmt.versionlib.bin --json
callscope addrlib-check fixtures/build/fixture_v1.dll fixtures/build/fixture_v1.versionlib.bin \
  --contracts contracts.json --cpp-out generated_guards.hpp --namespace callscope_guards
callscope addrlib-check Target.exe versionlib.bin --scan ./plugins
```

### 15. `scan-contracts` — Scan C++/CommonLib Plugin Source Trees
Flags: `[--contracts-out <manifest.json>] [--hooks-out <hooks.json>] [--name <suite>] [--module <exe>] [--variant se|ae|vr] [--no-explicit-offsets]`

Recursively scans C/C++ plugin source trees for `REL::ID`, `REL::RelocationID`, `REL::VariantID`, `REL::Offset`, named ID struct tables, annotated `constexpr` IDs, RTTI/vtable/slot metadata, runtime version pins, and hook call sites (`write_call`, `write_branch`, `write_vfunc`, `DetourAttach`, `MH_CreateHook`, `.slots[i] =`). Emits a plain-English summary plus optional ready-to-verify `ContractManifest` and clean-room hook portfolio JSON.
```bash
callscope scan-contracts ./plugins --contracts-out out/contracts.json --hooks-out out/hooks.json
callscope scan-contracts ./plugins --variant ae --json --out out/scan_report.json
```

### 16. `update-check` — Unified "Did the Update Break Our Plugins?" Verifier
Flags: `[--contracts <manifest.json>] [--scan <plugin_dir>] [--old-addrlib <old.bin>] [--new-addrlib <new.bin>] [--hooks <hooks.json>] [--old-symbols <file>] [--new-symbols <file>] [--use-exports] [--variant se|ae|vr]`

Combines cross-build relocation, RTTI vtable slot diffing, Address Library validation/diffing, plugin source scanning, runtime version-pin checks, and hook portfolio re-auditing into a single fail-closed check with a plain-English `SAFE TO SHIP` / `INCONCLUSIVE` / `ACTION REQUIRED` top verdict (works both with `--new-addrlib` and on patch day without `--new-addrlib`). Exits `0` only when `SAFE`, or `2` when `INCONCLUSIVE` (e.g., 0 contracts/hooks verified, unverified data/RTTI contracts without `--new-addrlib`, or unmatched/ambiguous unscoped functions) or `ACTION_REQUIRED`.
```bash
# Full check when old and new Address Libraries exist:
callscope update-check OldGame.exe NewGame.exe \
  --old-addrlib old_versionlib.bin --new-addrlib new_versionlib.bin --scan ./plugins

# Patch-day check before the new Address Library exists:
callscope update-check OldGame.exe NewGame.exe \
  --old-addrlib old_versionlib.bin --scan ./plugins
```

### 17. `export` — One-Shot Bundle, Interactive HTML5, DOT, Mermaid & Clean-Room Safe Summary
Output flags: `--bundle <out.json>`, `--html <out.html>`, `--dot <out.dot>`, `--mermaid-calls <out.mmd>`, `--mermaid-rtti <out.mmd>`, `--safe-summary-md <out.md>`, `--safe-summary-json <out.json>`

Enrichment & diagram flags: `--root <target>`, `--depth N` (default: `3`), `--max-nodes N`, `--class <pat>`, `--hook-targets <t1,t2,...>`, `--reloc-with <new_pe>`, `--use-exports`, `--hooks <hooks.json>`, `--dump <dump.dmp>`, `--trace <trace.jsonl>`, `--contracts <manifest.json>`

```bash
callscope export fixtures/build/fixture_v1.dll \
  --addrlib fixtures/build/fixture_v1.versionlib.bin \
  --bundle out/fixture_v1.callmap.json \
  --html out/fixture_v1.explorer.html \
  --dot out/fixture_v1.calls.dot \
  --mermaid-calls out/fixture_v1.calls.mmd \
  --mermaid-rtti out/fixture_v1.rtti.mmd \
  --safe-summary-md out/fixture_v1.safe_summary.md \
  --safe-summary-json out/fixture_v1.safe_summary.json \
  --root entry_alpha --depth 3 \
  --hook-targets hook_clean_frame,hook_rip_in_prologue,hook_short_leaf \
  --reloc-with fixtures/build/fixture_v2.dll \
  --dump fixtures/build/fixture_v1.dmp \
  --trace fixtures/build/fixture_v1.trace.jsonl
```

### 18. `db` — Pure-Rust `callmap.sqlite.v1` Cache Ingest & Queries
Flags: `--db <cache.sqlite3>` (no Python required)

Actions:
- `ingest <bundle.json>` — Ingest a `callmap.v1` JSON bundle into SQLite (or generate directly via `callscope export <pe> --sqlite <out.sqlite3>` to skip the intermediate JSON bundle)
- `stats` — Show metadata, table counts, EH kinds, and hook verdicts
- `search <query> [--limit N]` — Search functions, RTTI classes, and string cross-references
- `callers <target>` — List direct callers, vtable slots, and virtual call sites
- `callees <target> [--depth N]` — BFS direct callees plus indirect/virtual call sites
- `class <pattern>` — Show RTTI class hierarchy, constructors/destructors, and vtables
- `hooks [--verdict Safe|Caution|Unsafe|NotApplicable]` — List audited hook targets
- `sql "<SELECT ...>"` — Run an authorizer-guarded read-only SQL query

```bash
callscope export fixtures/build/fixture_v1.dll --sqlite out/fixture_v1.sqlite3
callscope db stats --db out/fixture_v1.sqlite3
callscope db search entry_alpha --db out/fixture_v1.sqlite3 --limit 10
```

### Coordinate work on one machine

Use [the local claims board](AGENT-WORK.md) to coordinate people and agents on one computer. Give each participant a distinct ID and output folder. Run `work discover` on an x64 PE to populate a dedicated queue, then `work board` to see leases, submissions and accepted exact bytes. Workers can run local C2Scope checks and reviewers can replay them. Manual review is available without a compiler.

### 19. `map` — Version-Portable Clean-Room Annotation Map (`callscope.map.v1`)
Flags: `--map <game.map.sqlite3>` (WAL mode, confidence tiers `confirmed > carried_over > ai_guess`, audit history, atomic batch rollback)

Actions:
- `init [--game <id>]` — Create/initialize a WAL-mode map database
- `register-build <pe> [--label <label>]` — Register a PE build by SHA-256
- `set-name <pe> <target> <name> [flags]` — Record or upgrade a name claim & anchor
- `import-symbols <pe> <file> [flags]` — Bulk-import a symbol file (`JSON`, `c2builds`, `JSONL`, `CSV`/`TSV`; strips UTF-8 BOM, rejects UTF-16 BOM) in a single atomic transaction with header-only PE loading (zero disassembly), automatically skipping placeholder names (`FUN_*`, `sub_*`, `nullsub_*`) and out-of-range RVAs (`--confidence`, `--batch`, `--agent`, `--evidence`, `--kind`, `--label`, `--force`, `--dry-run`)
- `note (<pe> <target> | --entity <id>) <body>` — Attach a clean-room note
- `list [--pe <pe>] [--min-confidence <c>] [--limit N]` — List active named entities
- `show (<pe> <target> | --entity <id>)` — Show claim, anchors, notes, and history
- `history [--entity <id>] [--batch <id>] [--limit N]` — Inspect claim audit history
- `rollback --batch <id> [--agent <id>] [--legacy-replay <fresh.map.sqlite3> [--confirm-legacy-order]]` — Atomically roll back one batch
- `export-symbols <pe> [--min-confidence <c>]` — Export `{ "0x...": "name" }` JSON overlay
- `export-jsonl [--clean-room]` — Export deterministic JSONL (`--clean-room` strips anchors/RVAs/build hashes and refuses D-PIP-34 leaks including Ghidra-C idioms)

Each invocation of `map set-name`, `map import-symbols`, `map note`, `reloc --carry-over` or `rosetta --seed-map` now generates a fresh batch ID unless you supply `--batch`. Save the reported ID for rollback. For scripts, read `batch_id` in the corresponding JSON result, carry or seed summary. A dry run reserves no ID. Existing batches keep their old names.

Use an explicit batch ID to group changes you intend to undo together or retry a command. `--agent` identifies the person recording an action. A rollback selects the whole batch, including other agents' actions under that ID. A stale confirmation after an intervening rename can cause the entire request to fail. Inspect the current value before retrying with a fresh ID.

A new batch that explicitly confirms an already confirmed name records its own evidence. Look for `reconfirmed` in the import summary or the result of `set-name`. An immediate repeat in the same batch adds no evidence. Always assign a fresh batch after intervening edits, including edits from another build. Rolling back an unknown batch reports an error. Retrying a completed rollback is a no-op.

A shared name or signature can have an anchor in more than one build. Its effective confidence on a build is the lower of the shared claim and that build's anchor. A normal carry of a confirmed name gives the new build `carried_over` (20). It can follow subsequent edits to the shared claim and stays out of a `confirmed` (30) export until verified there. An `ai_guess` (10) is provisional. Check the import summary for skipped writes, even with `--force`.

If the confidence guard blocks an entire import, a small receipt records the batch and skipped count. There is no name or anchor edit to undo. The CLI reports a successful no-op with `skipped_import=true` in JSON. A dry run leaves no receipt. An older writer may have recorded nothing for the skipped batch.

A confirmation on build B can make a later rename on A visible at the confirmed tier on B. Undo the rename before lowering B's confidence. The same rule applies when both changes have the same timestamp. If the rename happened first, undo B's later confirmation first.

**Recovery limits.** Legacy writers could omit an entire confirmation. If a single batch both carried an anchor and changed the remaining confirmed name without recording the destination, preserve the map and use a trusted backup or independently reconstruct a new one. A fresh replay applies today's confidence checks. For example, an older forced downgrade from `Q@confirmed` to `D@ai_guess` can be skipped during replay, leaving `Q@confirmed`. Inspect the skipped counts and compare exports at all three tiers before using any recovered map.

Back up an existing map before editing it. Use a consistent SQLite backup or close all writers before copying the database and any WAL sidecars. Keep writers on the same version. An old program can leave some confirmations unrecorded.

SQLite allows one writer at a time. Opening an initialized map skips an unnecessary metadata write. Writable connections use a 30-second busy timeout. If the database remains locked, let the other writer finish and inspect the batch history before retrying.

If an undo would overwrite a later confirmation or orphan a claim, it can fail without changing the map. Inspect `map show` and `map history`, then undo dependent changes in reverse order. Some older maps omit the originating build for an import. If you see `ambiguous legacy history`, even the order of confirmations may be unknowable. Preserve the original map and restore a trusted backup or replay the verified imports in order into a fresh map.

Older writers could retire the original name out of order while leaving a confirmed carry on another build. A later `set-name` or `import-symbols` could then reactivate the claim without recording its build. Undo can refuse both the earlier confirmation and the reactivation. Keep the original, restore a trusted backup or reconstruct the map from verified inputs. The replay option below cannot repair this history.

For one specific legacy case, use `--legacy-replay` with a **separate, freshly reconstructed map**. This covers one entity on two builds with four distinct batches for creation, carry, confirmation and a confirmed replacement. The final two operations can occur in either order. The batch being undone must affect a single entity and retract no active notes. Active notes on that entity must match in both maps.

Work on a disposable copy of the original. Use independent records of the original commands and their actual order, preserving input hashes, batch IDs, agents and evidence. Request the last operation first. The CLI checks histories, live values and active notes. It refuses malformed clocks and timestamps that contradict the proposed order within either map.

**If the last two operations share a timestamp in the original history, rollback refuses by default.** A fast replay can also have tied timestamps, but its timing proves nothing about the original order. Two different command sequences can leave identical legacy records. Never infer the order from timestamps or try alternatives until one works.

Only after independently checking the exact inputs and order against a trustworthy record, add `--confirm-legacy-order` to that one `--legacy-replay` command. The switch tells CallScope you verified the order. It cannot authenticate your evidence or override contradictory clocks, missing notes or incompatible histories. An incorrect confirmation can remove a valid name. Do not set the switch as an automation default. Compare exports at all three confidence levels and keep the original. If evidence is missing or incompatible, restore a trusted backup.

Some older single-build maps contain a forced downgrade followed by a second promotion. Undo the newest batch first. CallScope checks for one target and matching records of both changes. A single-build map cannot use the two-build replay option.

```bash
callscope map init --map out/game.map.sqlite3 --game fixture
callscope map set-name fixtures/build/fixture_v1.dll entry_alpha AlphaEntry --map out/game.map.sqlite3 --confidence confirmed --agent dev --batch seed-1
callscope map import-symbols fixtures/build/fixture_v1.dll symbols.json --map out/game.map.sqlite3 --confidence carried_over --batch bulk-1 --dry-run
callscope map import-symbols fixtures/build/fixture_v1.dll symbols.json --map out/game.map.sqlite3 --confidence carried_over --batch bulk-1
callscope map rollback --map out/game.map.sqlite3 --batch bulk-1
callscope map export-jsonl --map out/game.map.sqlite3 --clean-room
```

### 20. `dump` — Labeled Disassembly & Native C++ Ghidra 12.2 Decompilation
Flags: `(<target...> | --all | --filter <pat>) [--mode asm|c|both] [--limit <N>] [--raw-bytes] [--max-insns <N>] [--force-packed] [--timeout-ms <ms>] [--workers <N>] [--recycle-after <N>] [--worker <path>] [--sleigh-dir <dir>] [--discover] [--progress-log <file.jsonl>]`

Emits labeled Intel-syntax Win64 disassembly (`iced-x86`) and/or native C++ decompilation via the standalone `callscope-decomp` worker (built from pinned `Ghidra_12.2_build` commit `8ca9077040cc43cd790babcfccf19475622a3e9a`; zero Java, zero Python). Includes cold-chunk headers, call/tail/import/vcall/string/vtable annotations, lazy RTTI C types, same-entry deduplication, per-function timeouts, worker recycling, crash recovery, and optional `--map` note overlays. Refuses packed/high-entropy sections unless `--force-packed` is passed.

Building the optional native decompiler worker (Apache-2.0 + bundled zlib only; excludes GPLv3/BFD files such as `loadimage_bfd.cc`, `bfd_arch.cc`, and `codedata.cc`):
```bash
# Linux (requires cmake, g++/clang++, git; stages callscope-decomp + sleigh/ specs & Ghidra LICENSE/NOTICE)
cmake -S worker -B target/worker-build -DCMAKE_BUILD_TYPE=Release
cmake --build target/worker-build -j $(nproc)

# Windows (Visual Studio Build Tools; links static CRT /MT with zero VCRUNTIME/MSVCP imports)
cmake -S worker -B target/worker-build -DCMAKE_BUILD_TYPE=Release
cmake --build target/worker-build --config Release
```
The build compiles `x86-64.sla` with a native C++ `sleigh_compiler` (no Java required) and stages `sleigh/` (`x86.ldefs`, `x86-64.sla`, `x86-64.pspec`, `x86-64-win.cspec`, `THIRD_PARTY_GHIDRA_LICENSE.txt`, `THIRD_PARTY_GHIDRA_NOTICE.txt`) beside `callscope-decomp[.exe]`.

```bash
callscope dump fixtures/build/fixture_v1.dll entry_alpha --mode asm
callscope dump fixtures/build/fixture_v1.dll entry_alpha dispatch_all --mode both --map out/game.map.sqlite3
callscope dump fixtures/build/fixture_v1.dll --all --mode c --workers 2 --discover --progress-log out/progress.jsonl --json
```

With `--mode c --json`, inspect `functions[].c_code`. With `--mode both --json`, use `functions[].decomp.c_code`. A `--symbols` overlay can name functions and globals. A name alone does not establish a global's width or a function's signature.

- `c_ranges` lists the retained basic blocks as half-open RVA intervals `[start_rva, end_rva)`. A tail jump can take the decompiler outside the assembly chunk. Requests resolving to the same primary entry can share work. Identical bytes at distinct entries are analyzed separately. Older workers and reused results may omit ranges. Check `deduped_from_rva` for the analyzed function.
- `warnings` includes Ghidra warning comments such as overlapping globals. Check both the diagnostics and the call sites. A repeatable inferred call can still drop an argument that passes through a register unchanged.
- When using the worker protocol directly, explicit prototypes and function declarations can affect later calls on the same worker. Compare signature experiments in fresh workers with the same declarations.

### 21. `rosetta` — Cross-Game "Rosetta Stone" Structural Matcher & Map Seeding
Flags: `[--source-map <map.sqlite3>] [--source-symbols <file>] [--target-symbols <file>] [--use-exports] [--use-rtti] [--include-unnamed] [--matched-only] [--limit <N>] [--filter <pat>] [--min-score <0..=1>] [--top <N>] [--seed-map <target.sqlite3>] [--seed-min-score <0..=1>] [--seed-min-margin <0..=1>] [--target-label <label>] [--agent <id>] [--batch <id>]`

Matches named functions across divergent compiler/engine builds (for example, Fallout 4 -> Starfield or Fallout 4 -> Creation Kit) where raw instruction bytes differ, using inverted indexes over compiler-resilient anchors: MSVC RTTI vtable slots (exact and shifted), rare string xrefs, RTTI class references, rare bare import names, and 1-hop call-graph neighborhood propagation (bounded candidate sets, skips huge caller/callee hubs, never quadratic all-pairs). Releases the source PE from memory completely before loading the target PE. With `--use-rtti`, auto-labels unnamed vtable methods as `Class::slot_N` (or `Class::sub<off>_slot_N` for secondary subobjects) so `.exe` binaries without PE exports can be compared immediately. With `--seed-map`, writes high-confidence matches strictly as `ai_guess` entries without overwriting existing active anchors, recording only clean-room signal categories and scores in `evidence_ref`.

```bash
callscope rosetta fixtures/build/fixture_v1.dll fixtures/build/fixture_v2.dll --use-exports
callscope rosetta OldEngine.exe NewEngine.exe --use-rtti --matched-only --limit 50
callscope rosetta OldEngine.exe NewEngine.exe --source-map out/old.map.sqlite3 --seed-map out/new.map.sqlite3 --matched-only --json
```

### 22. `rosetta-eval` — Evaluate Rosetta Matches Against Ground-Truth Pairs
Flags: `--pairs <file> (--report <rosetta.json> | <source_pe> <target_pe> [options]) [--json] [--out <file>]`

Evaluates either a saved `rosetta --json` report or a direct dual-PE run against known ground-truth pairs (JSON or CSV/TSV), reporting precision and counts across `High (both_agree)`, `Medium (reloc_only)`, `Low (rosetta_only / disagree)`, and raw relocation baselines.
```bash
callscope rosetta-eval --pairs pairs.csv --report out/rosetta.json --json
```

### 23. `papyrus` — Extract & Join Fallout 4 Papyrus Native Registrations
Flags: `<pe> [--join <target_pe>] [--out-pairs <csv>] [--out-symbols <json>] [--filter <pat>] [--limit N]`

Extracts Papyrus native-function registrations (`ScriptClass.FunctionName -> callback RVA`) from MSVC x64 RTTI and constructor/helper patterns, optionally joining two builds 1:1 to emit `rosetta-eval` ground-truth pairs or `--symbols` overlays (Tier A local-only).
```bash
callscope papyrus Game.exe --out-symbols out/papyrus_symbols.json
callscope papyrus OldGame.exe --join NewGame.exe --out-pairs out/papyrus_pairs.csv
```

### 24. `progress` — Append-Only Progress Ledger (`callscope.progress.v1`) & `c2scope` Importer
Actions:
- `log <file.jsonl> <rva> <status> [--name <n>] [--class <c>] [--size N] [--matched-bytes N] [--diff-bytes N] [--diff-insns N] [--cause <tag>] [--tool <t>] [--agent <a>] [--compiler <c2>] [--elapsed-ms MS] [--note <text>]` — Append a status event (`byte_exact`, `byte_exact_asm`, `near_miss`, `equiv_nonmatching`, `decompiled`, `in_progress`, `build_error`, `failed`, or `unstarted` to retract prior results). `<rva>` is always parsed as hexadecimal (`1180` and `0x1180` refer to the same function).
- `import-c2 <c2.json> --out <file.jsonl> --image-base <va> [--compiler <c2>] [--tool <t>]` — Import `c2scope` verification JSON (`x64check.py`, `lbench64.py`, or `liftprogress.py` `now.json`).
- `summary <file.jsonl> [--json]` — Print folded counts and rates using the same precedence rule as `callscope view`.

**Reading output coverage.** `dump --mode asm` records `disassembled` when it emits instructions. A successful C job must return nonempty code to set `c_output`. In `--mode both`, the worker finishes the C batch before the CLI logs one combined event per disassembly. A failed C job can still have `asm_output`. The output flags record production, not semantic correctness or a byte comparison.

`with_disassembly` and `with_c_output` count distinct functions with that evidence since reset. A function can count in both. The corresponding `_bytes` fields sum known function sizes once per category, including when a dump was truncated. They do not measure the length of the text produced. The current status and the latest comparison result remain separate from these totals. A check can explicitly report output flags. A verdict by itself supplies neither.

Older `decompiled` events from `callscope-disasm` are read as assembly without rewriting the log. Generic drafts, including older C jobs without an explicit output flag, remain drafts of unknown output type. Rebuild older snapshots from the ledger to display the new fields. Older readers may skip the new `disassembled` status.

```bash
callscope progress log out/progress.jsonl 0x1000 byte_exact --name "MyClass::Update" --diff-insns 0
callscope progress import-c2 lbench64.json --out out/progress.jsonl --image-base 0x140000000 --compiler 19.29
callscope progress summary out/progress.jsonl --json
```

### 25. `view` — Live Interactive Mapping & Decomp Progress Dashboard (HTTP+SSE or Offline Snapshot)
Flags: `[--db <cache.sqlite3>] [--map <game.map.sqlite3>] [--progress <progress.jsonl>] [--c2-json <file.json>] [--pe <game.exe>] [--bind <ip>] [--allow-lan] [--port <N>] [--poll-ms <MS>] [--open] [--snapshot-html <out.html>] [--snapshot-include-unstarted]`

Serves a pure-Rust, zero-dependency loopback HTTP + SSE dashboard (bound to `127.0.0.1:7842` by default, rejecting cross-site `Host` headers against DNS rebinding; non-loopback `--bind` requires explicit `--allow-lan` and switches the header badge to `[NETWORK · <addr>]`) or writes a self-contained offline HTML snapshot via `--snapshot-html` (omitting untouched `unstarted` rows by default to keep large snapshots compact; pass `--snapshot-include-unstarted` to embed every catalog row).

- **Output and verification:** filter by **ASM output** or **C output** to inspect overlapping coverage. **With source** includes generic drafts and check results. **Compared** counts checked functions and **Byte-Exact** is the share of those checks that matched. A tool failure alone is unverified.
- **Which result wins (shared across `progress summary`, live view, restart, log reset, and snapshots):**
  1. A draft or tool event (`disassembled`, `decompiled`, `in_progress`, `failed`) never replaces a verification result (`byte_exact`, `byte_exact_asm`, `near_miss`, `equiv_nonmatching`, `build_error`).
  2. Within one source, the latest verification result wins; `unstarted` retracts results logged so far for that function.
  3. Between `--progress` and `--c2-json`, a verification result beats a draft and a draft beats `unstarted`; otherwise `--c2-json` wins because it represents the checker's current state without per-row timestamps.

```bash
# Start live dashboard (binds 127.0.0.1:7842 only).
# On Windows, a team.work.sqlite3 beside the executable takes priority on double-click.
# Use view --progress progress.jsonl --open to select the progress log explicitly.
callscope view --db out/game.sqlite3 --map out/game.map.sqlite3 --progress out/progress.jsonl --c2-json lbench64.json --open

# Emit a standalone offline HTML snapshot
callscope view --pe Game.exe --map out/game.map.sqlite3 --progress out/progress.jsonl --snapshot-html out/progress.html
```

### 3-Tier D-PIP-34 Clean-Room Boundary
- **Tier A (local only, never share):** retail game binaries, `callmap.sqlite.v1` caches, `callscope dump` disassembly/decompiled C output, `callscope.progress.v1` JSONL ledgers, `callscope view` live sessions & `--snapshot-html` files, `papyrus` RVA outputs, and raw per-build offsets.
- **Tier B (version-portable maps, no game code):** `callscope.map.v1` SQLite databases and `rosetta` seed evidence — store names, signatures, confidence tiers, clean-room notes, and signal-category provenance only (never game bytes, disassembly, or decompiled C).
- **Tier C (shareable outputs):** `export --safe-summary-*`, `map export-jsonl --clean-room`, and `callscope view`'s `/api/safe-summary` / **Copy Safe Summary** button, all gated by the D-PIP-34 leak checker (blocking raw addresses, Ghidra names/intrinsics, and C-like decompiler idioms).

---

## 3-Tier Testing Playbook

### Tier 1 — Zero-Game-Files Offline CI (Linux & Windows)

Runs completely offline with zero retail game binaries. GitHub Actions (`.github/workflows/ci.yml`, pinned to Rust `1.101.0` via `rust-toolchain.toml`) verifies both platforms:

- **Ubuntu 24.04 (`verify-linux`):** builds the deterministic Win64 PE32+ fixture suite (`fixtures/build_fixtures.py`), builds the native C++ `callscope-decomp` worker (pinned `Ghidra_12.2_build`), runs the full Rust workspace unit + integration + CLI E2E suite with `CALLSCOPE_REQUIRE_NATIVE_DECOMP=1 cargo test --workspace`, Clippy (`-D warnings`), Python companion script tests (`scripts/test_scripts.py`), and release binary build + `info`/`dump --mode c` smoke tests.
- **Windows (`verify-windows`):** builds the native C++ `callscope-decomp.exe` worker (MSVC `/MT` static CRT) and static-CRT `callscope.exe` (`+crt-static`), verifies zero `vcruntime`/`msvcp`/`concrt`/`vcomp` PE imports on **both** executables, runs Rust workspace library + binary unit tests (`cargo test --locked --workspace --lib --bins`) plus fixture-independent `cargo test --locked -p decomp --test pool_mock` and `cargo test --locked -p callscope --test live_view_e2e`, validates embedded dashboard JS syntax with `node --check`, runs Clippy (`-D warnings`), Python 3.12 companion script tests (`scripts/test_scripts.py`), and release binary smoke tests. (Synthesizing `fixtures/build/` requires `clang++` + GNU `ld` with `i386pep`, so full fixture integration tests run on Linux CI or locally whenever that toolchain is installed.)

The deterministic Win64 PE32+ fixture suite in `fixtures/build/` (built via `python3 fixtures/build_fixtures.py`) contains:
- `synthetic_host.dll` (IAT import target)
- `fixture_v1.dll` & `fixture_v2.dll` (PE32+ AMD64 DLLs with `.pdata`, `.xdata`, `UNW_FLAG_CHAININFO` cold chunks, MSVC x64 MI RTTI + `-16` `this`-adjustors + `_purecall` slots, v1->v2 primary vtable expansion `6 -> 7` slots (`compute` shifted slot `2 -> 3`), force-inlined `mid_beta`, ICF twins, non-`.pdata` leaf, hook-safety edge cases, ASCII/UTF-16LE strings)
- `fixture_v1.versionlib.bin` (Address Library v5), `fixture_v1_v2fmt.versionlib.bin` (Address Library v2), `fixture_v1_bad.versionlib.bin` (planted faults)
- `fixture_v1.dmp` (Win64 `MDMP` with 3 real stack frames + 1 planted stale return pointer)
- `fixture_v1.trace.jsonl` (`trace.edge.v1` indirect/virtual trace edges)
- `fixture_manifest.json` (ground-truth expected addresses and verdicts)

`fixtures/build/` is intentionally gitignored so zero compiled binaries are checked into the repository. On a fresh clone:

```bash
# Option A: Fixture-free unit + live-view E2E tests (no clang/binutils required — Linux or Windows)
cargo test --workspace --lib --bins
cargo test -p decomp --test pool_mock
cargo test -p callscope --test live_view_e2e

# Option B: Full test suite (requires building deterministic Win64 PE32+ fixtures first)
python3 fixtures/build_fixtures.py
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts/test_scripts.py -v
```
*(In an offline environment with a pre-populated cargo cache, append `--offline` to `cargo` commands; if using an already-installed compatible toolchain >= `1.100`, override `rust-toolchain.toml` with `RUSTUP_TOOLCHAIN=stable`.)*

### Tier 2 — Real-Binary Windows Smoke Tests (Local Machine Only)

Run locally on a Windows machine containing target Win64 binaries, crash minidumps, and Address Library files (never commit proprietary binaries, raw `.dmp` files, or raw bundles to clean-room repositories):

```powershell
# 1. Target Win64 executable overview + Address Library validation (v5 or v2)
.\target\release\callscope.exe info "C:\Targets\TargetApp\TargetApp.exe"
.\target\release\callscope.exe addrlib-check "C:\Targets\TargetApp\TargetApp.exe" "C:\Targets\TargetApp\Plugins\versionlib.bin"

# 2. RTTI class hierarchy and virtual call resolution inspection
.\target\release\callscope.exe rtti "C:\Targets\TargetApp\TargetApp.exe" --class BaseObject
.\target\release\callscope.exe vcall "C:\Targets\TargetApp\TargetApp.exe" --class DerivedEntity

# 3. Real crash minidump virtual stack unwind (with Address Library symbol resolution)
.\target\release\callscope.exe unwind-dump "C:\Targets\TargetApp\TargetApp.exe" "C:\CrashLogs\crash.dmp" `
  --addrlib "C:\Targets\TargetApp\Plugins\versionlib.bin"

# 4. MSVC c2.dll analysis with public PDB S_PUB32 overlay converted from c2scope
python scripts/c2scope_odl_bridge.py from-c2build path\to\c2scope\tools\c2builds\19.29.30159-x64.json --pdb-only --out c2_1929_symbols.json
.\target\release\callscope.exe info "C:\BuildTools\c2.dll" --symbols c2_1929_symbols.json
.\target\release\callscope.exe callees "C:\BuildTools\c2.dll" @Color@4 --symbols c2_1929_symbols.json --depth 2

# 5. Pure-Rust SQLite cache, shareable D-PIP-34-clean summary, Rosetta matcher & scoped decompilation
.\target\release\callscope.exe export "C:\Targets\TargetApp\TargetApp.exe" `
  --sqlite local_cache\target_app.sqlite3 `
  --safe-summary-md shareable\target_app_safe_summary.md `
  --safe-summary-json shareable\target_app_safe_summary.json
.\target\release\callscope.exe db stats --db local_cache\target_app.sqlite3
.\target\release\callscope.exe rosetta "C:\Targets\OldApp.exe" "C:\Targets\TargetApp\TargetApp.exe" --use-rtti --matched-only --limit 50
.\target\release\callscope.exe dump "C:\Targets\TargetApp\TargetApp.exe" --filter BaseObject --limit 25 --mode c --workers 4 --json --out local_cache\dump_sample.json
```

### Tier 3 — Cross-Build Patch Relocation Test

When a target binary or compiler updates from build `N` to build `N+1`:

```powershell
# 1. Stripped 3-wave relocation + RTTI vtable slot diff + hook portfolio re-audit
.\target\release\callscope.exe reloc old\TargetApp.exe new\TargetApp.exe `
  --hooks my_plugin_hooks.json --json --out local_cache\reloc_report.json

# 2. Diff Address Libraries across builds and run fail-closed declarative contracts on new build
.\target\release\callscope.exe addrlib-check old\TargetApp.exe old\versionlib.bin `
  --diff new\TargetApp.exe new\versionlib.bin --json --out local_cache\addrlib_diff.json

.\target\release\callscope.exe addrlib-check new\TargetApp.exe new\versionlib.bin `
  --contracts plugin_contracts.json `
  --cpp-out include\plugin_contract_guards.hpp --namespace plugin_guards

# 3. Export D-PIP-34-clean Markdown report summarizing slot shifts and portfolio verdicts
.\target\release\callscope.exe export old\TargetApp.exe `
  --reloc-with new\TargetApp.exe --hooks my_plugin_hooks.json `
  --safe-summary-md shareable\patch_migration_summary.md
```

Check exit status after `addrlib-check --contracts`: a non-zero exit code indicates a fail-closed contract refusal (e.g., shifted vtable slot, broken prologue invariant, or non-unique signature) before shipping plugin updates.

---

## Companion Python Tools (`scripts/`)

Both scripts use **100% Python 3.12 standard library** with zero third-party dependencies. Pre-built release archives bundle `scripts/callmap_sqlite.py` alongside the `callscope` binary.

### 1. Indexed SQLite Cache — `scripts/callmap_sqlite.py`

> **Pure-Rust replacement available:** Built-in `callscope export --sqlite <out.sqlite3>` and `callscope db` now implement the `callmap.sqlite.v1` cache and queries directly in Rust with no Python required. `scripts/callmap_sqlite.py` is kept for compatibility and parity checks.

Ingests any `callmap.v1` JSON bundle into a normalized, B-tree-indexed SQLite database (`meta`, `symbols`, `functions`, `call_edges`, `indirect_calls`, `classes`, `vtables`, `vtable_slots`, `vcall_resolutions`, `hook_audits`, `strings`) for fast repeated queries on massive binaries:

```bash
# Ingest a callmap.v1 bundle
python3 scripts/callmap_sqlite.py ingest out/fixture_v1.callmap.json --db out/callmap.sqlite3

# Summary statistics
python3 scripts/callmap_sqlite.py stats --db out/callmap.sqlite3 [--json]

# Search across functions, RTTI classes, and string xrefs
python3 scripts/callmap_sqlite.py search Derived --db out/callmap.sqlite3 --limit 25 [--json]

# Callers (direct/tail/import edges + vtable slots + resolved vcall sites)
python3 scripts/callmap_sqlite.py callers leaf_gamma --db out/callmap.sqlite3 [--json]

# Callees (BFS up to --depth N + indirect sites + resolved vcalls)
python3 scripts/callmap_sqlite.py callees entry_alpha --depth 2 --db out/callmap.sqlite3 [--json]

# Class hierarchy & primary/secondary vtable slots
python3 scripts/callmap_sqlite.py class Derived --db out/callmap.sqlite3 [--json]

# Hook audits filtered by verdict (Safe | Caution | Unsafe | NotApplicable)
python3 scripts/callmap_sqlite.py hooks --verdict Caution --db out/callmap.sqlite3 [--json]

# Read-only ad-hoc SQL queries (enforced via uri=True mode=ro + PRAGMA query_only + SQLite authorizer)
python3 scripts/callmap_sqlite.py sql "SELECT display_name, size_bytes FROM functions WHERE has_cold_chunks = 1" --db out/callmap.sqlite3 [--json]
```

### 2. Clean-Room `c2scope` & `open-decomp-library` Bridge — `scripts/c2scope_odl_bridge.py`

Connects `callscope`, `NoahBPeterson/c2scope`, and `chaosen3/open-decomp-library` (`odl`) while keeping raw addresses and build provenance cleanly separated:

```bash
# Convert c2scope/tools/c2builds/*.json public PDB S_PUB32 entries to callscope --symbols JSON
# (writes build provenance separately to <out_stem>.provenance.json)
python3 scripts/c2scope_odl_bridge.py from-c2build c2scope/tools/c2builds/19.29.30159-x64.json \
  --pdb-only --out c2_1929_symbols.json

# Convert odl/pdb_reader.py exported symbol JSON to callscope --symbols JSON
# (normalizes VA -> RVA, strips local host paths in sidecar provenance JSON)
python3 scripts/c2scope_odl_bridge.py from-odl-pdb pdb_symbols.json \
  --out odl_symbols.json [--include-globals]

# Emit a filtered diagnostic summary + tailored c2scope CLI commands
# (calleesum.py, inlinefind.py, ehinfo64.py, xdata.py, neartriage.py, ncolsim.py)
# + filtered ODL `find_fix` query payload (fail-closed verified against D-PIP-34 & ODL guards)
python3 scripts/c2scope_odl_bridge.py suggest-tools out/fixture_v1.callmap.json \
  --func hook_chained_cold --toolchain x64/msvc-19.29 [--json]
```

---

## Contributors & Credits

- **[`mauselol`](https://github.com/mauselol)** — Real-binary Windows game benchmarks, memory root-cause analyses, and safeguard reviews on [Issue #1](https://github.com/fo4sf/callscope/issues/1#issuecomment-8110264686) ([follow-up](https://github.com/fo4sf/callscope/issues/1#issuecomment-8110357608), [`v0.1.8` report](https://github.com/fo4sf/callscope/issues/1#issuecomment-8119225982)); performance, memory-safety, and output-safety fixes ([PR #2](https://github.com/fo4sf/callscope/pull/2)); object-based vcall dataflow, virtual-base matching (Rust & `scripts/callmap_sqlite.py`), `vtordisp` thunks, shape-based deleting destructors, single-pass `CaveMap`, `ManuallyDrop` single-image CLI loading, and the `--max-ram auto` system-RAM safety brake (`improve/vcall-accuracy-and-speed`, commits `8415387` & `429d977` in `v0.1.10`); and `scan-contracts` `.slots[N]` false-positive fix ([PR #3](https://github.com/fo4sf/callscope/pull/3)).
- **[`kylechoidev`](https://github.com/kylechoidev)** (Kyle Choi) — Real-binary Linux test report and benchmarks on [Issue #1](https://github.com/fo4sf/callscope/issues/1#issuecomment-8127308616) (`v0.1.9` on unpacked and SteamStub-wrapped `Fallout4.exe` 1.10.163 and `CreationKit.exe` 1.10.162, plus `scan-contracts` across 27,147 C++ files), discovering the `scan-contracts` `.slots[N] =` false positive (fixed in [PR #3](https://github.com/fo4sf/callscope/pull/3)), profiling `scripts/callmap_sqlite.py` ingest memory (motivating the pure-Rust `export --sqlite` / `callscope db` engine), and reporting `--safe-summary-md` redaction behavior.

*Contributors who file bug reports, real-binary test reports, or PRs on Issues/Discussions are credited here and in commit trailers (`Reported-by:` / `Co-authored-by:`) when their reports drive fixes.*

---

## License

Released under the [MIT License](LICENSE). The optional native `callscope-decomp` worker builds strictly Apache-2.0 and bundled zlib sources from pinned `Ghidra_12.2_build` (`8ca9077040cc43cd790babcfccf19475622a3e9a`, excluding GPLv3/BFD files) and stages `THIRD_PARTY_GHIDRA_LICENSE.txt` and `THIRD_PARTY_GHIDRA_NOTICE.txt` inside `sleigh/`.

# Testing Guide for `callscope` (Humans & AI Agents)

Use the mode that fits your environment. If testing on behalf of someone else, obtain their permission before submitting a report or opening a pull request.

**Version under test** — [v0.3.0](RELEASE-NOTES.md)
**Repository:** https://github.com/fo4sf/callscope
**Latest Release Binaries:** https://github.com/fo4sf/callscope/releases/latest
**Where to Submit Results:** [Issue #1 (Real-Binary Test Results)](https://github.com/fo4sf/callscope/issues/1) or [GitHub Discussions](https://github.com/fo4sf/callscope/discussions)

---

## 0. Clean-Room & Safety Rules (Mandatory)

Before sharing or posting any test output publicly:
1. **Never upload or paste** copyrighted executables/DLLs, `.dmp` minidumps, full raw `callmap.v1` bundles, raw hex addresses (`0x1400...`, `140001250`), byte signatures, disassembly, or decompiled C output (including Ghidra C idioms such as `FUN_`, `param_`, `local_`, `iVar`, `CONCAT*`, or pointer-cast derefs).
2. Prefer aggregate counts and synthetic reproductions. Inspect any filtered report, error text, names and paths before sharing. Never assume a successful filter ruled out all private data.
3. **`callscope` is read-only** with respect to target PE binaries — it never patches or modifies executables.

---

## 1. Current Release Focus Areas (v0.3.0)

Use a fresh working directory for each run. Distinguish checks against the archive from tests that use a source checkout. Record the exact version, platform and anything you skipped.

| Area | Check | Expected observation |
| --- | --- | --- |
| Package | [Verify a trusted archive](#archive-verification) with the synthetic DLL, outside the source tree. | Both tools report 0.3.0. Assembly and C work with the bundled processor specifications. |
| Hub and verifier | Follow [HOSTED-QUEUE.md](HOSTED-QUEUE.md) with a throwaway database. On Windows add the synthetic example in [VERIFICATION.md](VERIFICATION.md). | A correct function is exact, a wrong constant is a mismatch, and only another GitHub account can accept it. |
| Native worker | Dump two equal-byte functions at distinct entries with different names and neighbors. Repeat in reverse order. | Each keeps its own identity, ranges and diagnostics. Review any changes to inferred arguments manually. |
| Boundaries | Inspect a synthetic call to a recognized MSVC throw helper and a control that returns. | Flow ends at the resolved throw. The returning control retains its successor. |
| Symbol maps | Preview, import and undo a batch. Check the CLI's inserted, updated and skipped counts. | A preview leaves no new database behind. A skipped write cannot prove a successful rollback. |
| Cross-build confidence | Carry a confirmed name, then independently verify it on the new build. Attempt an older conflicting undo. | A carried anchor starts below confirmed. A refusal leaves all later confirmations intact. Legal dependent undos work in reverse order. |
| Cache and matching | Run `export --sqlite`, `db stats` and `rosetta` on the two fixtures. | Cache counts agree with the export. Any Rosetta map seeds start as guesses. |
| Dashboard | Generate one progress log and compare `progress summary`, live view and the offline snapshot. | Assembly and C can overlap. A dump alone never establishes a byte match. |
| Sharing | Review a filtered report locally. Plant synthetic addresses and disassembly in a separate negative test. | Filtered content omits forbidden material or the tool refuses to write. Never include the planted material in a public report. |

Retain the earlier discovery, virtual-call, update and relocation controls when testing a new compiler or fixture revision.

| Earlier coverage | Why it matters | What to check |
| --- | --- | --- |
| **Non-`.pdata` leaf discovery (`GFIDS` + gap scanner)** | `pe64` now parses Load Config `GuardCFFunctionTable` (`GFIDS`) RVAs (when `IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT` is set, respecting extra stride bits). `graph` seeds decoded leaves from `GFIDS` and from padded executable-section gaps (skipping known packer sections, privileged bytes, and `0x00 0x00` padding). | On stripped DLLs with missing `.pdata` leaf entries (e.g. Qt6Gui-style builds), verify previously unlisted leaf functions are discovered without false positives from padding or data tables. |
| **Register-loaded virtual calls & `mauselol` dataflow** | Integrated `mauselol`'s `improve/vcall-accuracy-and-speed` work (object-based vcall dataflow, virtual-base matching in Rust & `callmap_sqlite.py`, `vtordisp` thunks, shape-based deleting destructors, single-pass `CaveMap`, `--max-ram auto` system-RAM safety brake). Widened indirect slot lookback to 24 insns, excluded `RSP`/`ESP` stack bases from `has_prior_vtable_load`, and enabled non-CFG `mov r8, [rax+off]; call r8` recovery. | Check virtual-call counts on non-CFG binaries (e.g. OpenMW-style builds) recover register-loaded slot calls without misclassifying stack-loaded or single-deref function pointers. |
| **`code_changed` reporting & `update-check` honesty** | `RelocReport` now flags matched functions whose masked bytes, size, instruction count, imports, strings, constants, or same-layout same-RVA unmasked bytes changed (`code_changed`, `code_changed_count`), surfaced in `reloc`, `SafeRelocSummary`, and `update-check`. Unscoped `update-check` now returns `INCONCLUSIVE` (exit `2`) when `code_changed_count > 0`, while a 1-bit PE timestamp flip stays `code_changed_count == 0` (`SAFE`, exit `0`). | Editing a non-prologue code byte reports `code_changed_count >= 1` and `INCONCLUSIVE` (exit `2`) with `code_changed_functions` populated; timestamp-only flips remain `SAFE` (exit `0`). |
| **Bracketed disambiguation & tighter `InlinedIntoCallers`** | Added `post_wave3_bracketed_exact_tiebreaker` for unique masked-code matches inside small address-ordered brackets between matched neighbors. Skipped `InlinedIntoCallers` when a strong standalone candidate (`>= 0.85`) exists, filtered `absorbed_constants` to IDF weight `>= 2.0`, and tightened no-growth inlining acceptance. | Separated identical twins between matched anchors relocate cleanly while side-by-side twins stay `Ambiguous`; functions still present standalone are not falsely flagged `InlinedIntoCallers`. |

---

## 2. Choose Your Testing Mode

Run whichever mode(s) match your environment. Agents with full shell + compiler access should run **Mode A** and **Mode C** (plus **Mode B** if local Win64 PEs are available). Windows testers without Rust/clang should run **Mode B** (and **Mode C** if testing against a plugin repo).

### Mode A — Full Source, Fixture & Regression Suite (Linux / macOS / WSL / CI)

For a full source run, use Linux or WSL with the pinned Rust toolchain, Python 3.12, Node 20+, CMake 3.20+, Git, a C++17 compiler, clang/clang++ and GNU binutils with the i386pep linker emulation. Windows has a reduced fixture-free path below.

```bash
git clone https://github.com/fo4sf/callscope.git
cd callscope
# Select the exact candidate commit before testing

# 1. Build deterministic synthetic Win64 PE32+ fixtures (zero copyrighted files)
python3 fixtures/build_fixtures.py

# 2. Run full Rust workspace tests (unit + fixture integration + CLI E2E)
cmake -S worker -B target/worker-build -DCMAKE_BUILD_TYPE=Release
cmake --build target/worker-build --parallel
CALLSCOPE_REQUIRE_NATIVE_DECOMP=1 cargo test --locked --workspace

# 3. Verify zero Clippy warnings across all crates and tests
cargo clippy --locked --workspace --all-targets -- -D warnings

# Test the embedded dashboard with simulated browser and network APIs (Node 20+, no npm install)
node --test scripts/test_live_view.cjs

# 4. Run Python companion script tests (SQLite cache + c2scope/ODL bridge + clean-room guards)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -v

# 5. Build release binary and check sysinfo/help/version
cargo build --release --bin callscope
./target/release/callscope --version
./target/release/callscope sysinfo
./target/release/callscope --help
```

**Windows with full fixtures.** CI generates nine synthetic inputs on Ubuntu. Both test jobs use the same `synthetic-win64-fixtures` artifact, retained for one day. For a local replay, extract the artifact from the matching commit into `fixtures/build/`. Build the native worker as shown below, set `CALLSCOPE_REQUIRE_NATIVE_DECOMP=1` and run `cargo test --locked --workspace --no-fail-fast`. The cache parity test accepts an absolute interpreter path in `CALLSCOPE_TEST_PYTHON`. The synthetic DLLs are data inputs.

**Windows without those fixtures.** From an MSVC developer shell with CMake, run the reduced checks. Run the Clippy, Node and Python checks above with the appropriate local executables. Record any fixture or platform tests that you skipped.

```powershell
cmake -S worker -B target/worker-build
cmake --build target/worker-build --config Release --parallel
$env:CALLSCOPE_REQUIRE_NATIVE_DECOMP = '1'
cargo test --locked --workspace --lib --bins
cargo test --locked -p decomp --test pool_mock
cargo test --locked -p callscope --test live_view_e2e --test map_batches
cargo test --locked -p db --test rollback_history --test reused_batch
cargo test --locked -p db --test map_sqlite wal_
```

---

### Mode B — Pre-Built Release Binary & Real Win64 PE Benchmarks (Windows / Linux)

### Archive verification

The archive smoke test uses the extracted CLI to create a temporary queue, claim one task, submit an evidence reference, accept it as another agent and read the history back. Expect `work_review` to be true. It also creates a throwaway Hub board and expects `hub_board` to be true. The workflow is documented in [AGENT-WORK.md](AGENT-WORK.md).

For focused source checks, run `cargo test -p db --test rollback_history --test reused_batch`, `cargo test -p callscope --test map_batches` and `cargo test -p db --lib work_queue`. The synthetic cases cover default batch IDs through the CLI, atomic refusal of a stale row in an import, paired legacy changes, missing evidence, order conflicts, note scope and separate trusted replay. The queue tests cover concurrent claims, expiry, late writers and review. Keep test queues separate from active assignments.

Follow [the download and checksum instructions](README.md#option-1--download-pre-built-binary-recommended-for-testing) for your host. Use a new directory outside any checkout. Ensure both `--version` commands identify 0.3.0. Use only trusted packages and keep the entire extracted folder intact. The historical latest release may predate these commands.

**Automated check from the candidate source tree.** Use Python 3.12 with the same candidate revision as the archive. On Windows, an x64 MSVC Rust toolchain can build the small fixture below. Alternatively, use `fixtures/build/fixture_v1.dll` from Mode A on either host. The checker runs the extracted executables on their native host and reads the fixture as data. Replace the archive name and paths below with the local files. Investigate a missing checksum, failed subprocess or unsupported platform before publishing.

```powershell
New-Item -ItemType Directory -Force target | Out-Null
rustc --edition 2021 -C panic=abort -C opt-level=2 -C target-feature=+crt-static fixtures/src/archive_smoke.rs -o target/archive_smoke.dll
python -I -B scripts/test_release_archive.py --version 0.3.0 --fixture target/archive_smoke.dll --archive ./dist/callscope-v0.3.0-x86_64-pc-windows-msvc.zip --checksum ./dist/SHA256SUMS.txt
```

```bash
python3 -I -B scripts/test_release_archive.py --version 0.3.0 --fixture fixtures/build/fixture_v1.dll --archive ./dist/callscope-v0.3.0-x86_64-unknown-linux-gnu.tar.gz --checksum ./dist/SHA256SUMS.txt
```

**Manual check from the extracted directory.** Copy the synthetic DLL there as `demo.dll`. The following session uses PowerShell. For Linux use `./callscope` in place of `.\callscope.exe` and run `unset CALLSCOPE_DECOMP_BIN CALLSCOPE_SLEIGH_DIR` in a fresh shell instead of the first two lines.

```powershell
$env:CALLSCOPE_DECOMP_BIN = $null
$env:CALLSCOPE_SLEIGH_DIR = $null
.\callscope.exe info demo.dll
.\callscope.exe dump demo.dll entry_alpha --mode both --json --progress-log progress.jsonl
.\callscope.exe progress summary progress.jsonl --json
.\callscope.exe view --progress progress.jsonl --snapshot-html progress.html
.\callscope.exe export demo.dll --sqlite demo.sqlite3 --safe-summary-md summary.md
.\callscope.exe db stats --db demo.sqlite3
.\callscope.exe map set-name demo.dll entry_alpha AlphaEntry --map demo.map.sqlite3 --confidence confirmed --batch seed-1
.\callscope.exe map list --pe demo.dll --map demo.map.sqlite3
.\callscope.exe map rollback --map demo.map.sqlite3 --batch seed-1
.\callscope.exe map list --pe demo.dll --map demo.map.sqlite3
```

Require each process to exit successfully. The dump should contain assembly, `functions[0].decomp.status` equal to `ok`, nonempty `c_code` and `c_ranges`. With a fresh log, expect `with_disassembly = 1`, `with_c_output = 1` and `match_checked = 0`. Open the snapshot offline and compare those counts. The two listings should show one confirmed name and then no active names. Report a setup failure separately from a failed assertion.

### Optional local benchmarks

Run the following in the extracted folder. Choose a local test file and a class name present in it. Replace the example paths before running the optional comparison.

```powershell
$exe = ".\callscope.exe"
New-Item -ItemType Directory -Path .\out -Force | Out-Null
& $exe --version

# 0. Check auto-detected hardware RAM, disk storage, CPU threads, and active limits
& $exe sysinfo

# Select a local Windows x64 PE
$target = "C:\Path\To\Target.exe"

# 1. Core overview — compare default speed vs --low-ram peak RAM
Measure-Command { & $exe info $target }
Measure-Command { & $exe info $target --low-ram }

# 2. RTTI class hierarchy & virtual calls (check GuardCF detection/warnings if CFG-enabled)
Measure-Command { & $exe rtti $target --class Actor }
Measure-Command { & $exe vcall $target --class Actor }

# 3. Streaming bundle export + D-PIP-34 clean-room safe summary (must pass with 0 leaks)
Measure-Command {
    & $exe export $target `
      --bundle .\out\target.callmap.json `
      --safe-summary-md .\out\safe_summary.md
}

# 4. Query the exported data with the bundled CLI
& $exe db ingest .\out\target.callmap.json --db .\out\target.sqlite3
& $exe db stats --db .\out\target.sqlite3

# 5. Optional: Two-build relocation — compare default vs --low-ram staged dual-PE memory & speed!
Measure-Command { & $exe reloc "C:\Path\To\Old.exe" "C:\Path\To\New.exe" --out .\out\reloc.json }
Measure-Command { & $exe reloc "C:\Path\To\Old.exe" "C:\Path\To\New.exe" --low-ram --out .\out\reloc_low.json }
```

**Verify Static CRT on Windows (optional, if `dumpbin` is installed):**
```powershell
dumpbin /dependents .\callscope.exe
dumpbin /dependents .\callscope-decomp.exe
# Expected: only standard Windows OS DLLs (KERNEL32.dll, bcryptprimitives.dll, etc.) — NO VCRUNTIME140.dll
```

---

### Mode C — Plugin Contract Scanner & Update-Check Test

You can test `scan-contracts` on any C++/CommonLib/SFSE/SKSE/F4SE plugin repository (no game binary required for step 1!):

```bash
# 1. Scan a C++ plugin directory (e.g. a local clone of sfse/ plugins or your own repo)
callscope scan-contracts /path/to/plugins \
  --contracts-out ./out/scanned_contracts.json \
  --hooks-out ./out/scanned_hooks.json

# Inspect JSON output for false positives (no 0 IDs, no commented-out IDs, no data form IDs)
callscope scan-contracts /path/to/plugins --json --out ./out/scan_report.json

# 2. Single-build gate check against a binary + Address Library
callscope addrlib-check Target.exe versionlib.bin --scan /path/to/plugins

# 3. Full two-build "Did the update break our plugins?" check
#    (Works with both old+new addrlib, or patch-day mode with --old-addrlib only; add --low-ram on tight machines!)
callscope update-check OldTarget.exe NewTarget.exe \
  --old-addrlib old_versionlib.bin \
  --new-addrlib new_versionlib.bin \
  --scan /path/to/plugins
```

On the synthetic fixtures (`fixtures/build/`), you can also smoke-test `update-check` directly without any external files:
```bash
./target/release/callscope update-check \
  fixtures/build/fixture_v1.dll \
  fixtures/build/fixture_v2.dll \
  --old-addrlib fixtures/build/fixture_v1.versionlib.bin \
  --low-ram
# Expected: ACTION REQUIRED (exit code 2) flagging mid_beta (inlined) and Derived/LeafDerived (shifted vtable slots)
```

---

## 3. Submitting Your Test Report

Post your results as a comment on **[Issue #1](https://github.com/fo4sf/callscope/issues/1)** (or in [Discussions](https://github.com/fo4sf/callscope/discussions)). Users who submit bug reports, benchmarks, or clean-room test results are credited in `README.md` (and via `Reported-by:` trailers on commits fixing their reports). If `gh` CLI is available:

```bash
gh issue comment 1 --repo fo4sf/callscope --body-file report.md
```

### Report Template (Copy & Fill In)

```markdown
### `callscope` Test Report — `v0.3.0`

- **Tester / Agent:** <name or agent model>
- **CLI and worker versions / source commit:** <actual values>
- **Platform:** <OS, CPU, RAM, disk, `callscope sysinfo` summary>
- **Modes Run:** <Mode A / Mode B / Mode C>

#### Automated & Regression Results (if Mode A)
- `cargo test --workspace`: <PASS/FAIL + test count>
- `cargo clippy --workspace --all-targets -- -D warnings`: <PASS/FAIL>
- `scripts/test_scripts.py`: <PASS/FAIL + test count>
- Candidate checks and archive test — <PASS, FAIL or UNTESTED for each host, plus notes>

#### Real-Binary / Plugin Benchmarks (if Mode B / C)
| Command | Profile / Flags | Target (Name / Size) | Elapsed Time | Peak RAM | Exit Code | Notes |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `sysinfo` | default | host | `<Xs>` | `<MiB>` | `0` | `<detected RAM / disk / threads / profile>` |
| `info` | `default` vs `--low-ram` | `<name> (<MB>)` | `<Xs>` | `<MiB>` | `0` | `<funcs / RTTI classes / guard_cf>` |
| `reloc` / `update-check` | `default` vs `--low-ram` | `<old -> new>` | `<Xs>` | `<MiB>` | `<0/2>` | `<matched / code_changed / verdict / peak RAM>` |
| `export --bundle` | default / `--max-disk` | `<name>` | `<Xs>` | `<MiB>` | `<0/3>` | `<bundle size / 0 leaks>` |

#### Bugs, Edge Cases, or Suggestions
- <List any errors, unexpected outputs, false positives, or regressions with minimal clean-room repros>

#### Verdict
- **<PASS / PASS WITH CAVEATS / FAIL>** — <1–2 sentence summary>
```

---

## 4. Contributing Fixes & Opening a PR (Humans & AI Agents)

Found a bug, speedup, or memory improvement? Open a Pull Request from a fork against `fo4sf/callscope` `main`. Paste this prompt directly to an AI agent working on your fork or local checkout:

```text
Please fork https://github.com/fo4sf/callscope and open a Pull Request with your fixes or optimizations against `fo4sf/callscope` `main`.

Steps:
1. Create a clean feature branch off `main` (e.g. `fix/<short-name>` or `perf/<short-name>`).
2. Before committing, verify `git status` and `git diff` are strictly clean-room (policy `D-PIP-34`):
   - Do NOT commit any game binaries, crash dumps, exported bundles/reports, raw hex addresses/RVAs, byte patterns, or local paths (e.g. `C:\Users\...`).
   - Do NOT bump the crate version in `Cargo.toml` (maintainers cut release tags after merging).
3. Run verification and fix any warnings:
   - `cargo test --workspace` (or `cargo test --workspace --lib --bins`, `cargo test -p decomp --test pool_mock`, and `cargo test -p callscope --test live_view_e2e` on Windows without clang/ld)
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `python -m unittest discover -s scripts -v`
4. Fork `fo4sf/callscope` to your GitHub account (e.g. `gh repo fork fo4sf/callscope --remote=true`) and push your branch to your fork.
5. Open the PR targeting `fo4sf/callscope:main` with `gh pr create --repo fo4sf/callscope --base main --head <your-user>:<branch> --fill`.
   - Do NOT stop after pushing your branch to your fork — verify the PR is open and report its URL. (If `gh` cannot open the PR directly, output the exact GitHub compare/create-PR link so the user can click it.)
6. In the PR description, include:
   - A concise summary of each change and fix
   - Clean-room before/after timings, peak RAM, and export parity results (timings/RAM/aggregate counts only — no game data)
   - The exact test and clippy commands you ran and their results
```

---

*Maintainers should update the version under test and Section 1 for each tagged release.*

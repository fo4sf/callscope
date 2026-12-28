# Testing Guide for `callscope` (Humans & AI Agents)

> **Instructions for AI Agents:** If a user pointed you at `https://github.com/fo4sf/callscope` to test or review `callscope`, follow this file end to end without needing additional prompts. Pick the mode(s) matching your environment, run the commands below, verify the `Current Release Focus Areas`, and submit a clean-room report using the template in Section 3. If you are contributing code fixes or optimizations, follow Section 4 to open a clean-room fork PR.

**Current Release Under Test:** `v0.1.10`
**Repository:** https://github.com/fo4sf/callscope
**Latest Release Binaries:** https://github.com/fo4sf/callscope/releases/latest
**Where to Submit Results:** [Issue #1 (Real-Binary Test Results)](https://github.com/fo4sf/callscope/issues/1) or [GitHub Discussions](https://github.com/fo4sf/callscope/discussions)

---

## 0. Clean-Room & Safety Rules (Mandatory)

Before sharing or posting any test output publicly:
1. **Never upload or paste** copyrighted executables/DLLs, `.dmp` minidumps, full raw `callmap.v1` bundles, raw hex addresses (`0x1400...`, `140001250`), byte signatures, disassembly, or decompiled C output (including Ghidra C idioms such as `FUN_`, `param_`, `local_`, `iVar`, `CONCAT*`, or pointer-cast derefs).
2. **Only share** version/tag tested, OS/CPU/RAM specs, wall-clock timings, peak memory, exit codes, aggregate counts, synthetic test reproductions, error text, or `--safe-summary-md` / `--clean-room` output (which enforces zero-leak policy `D-PIP-34`).
3. **`callscope` is read-only** with respect to target PE binaries — it never patches or modifies executables.

---

## 1. Current Release Focus Areas (`v0.1.10` + post-`v0.1.10` `main` additions)

When testing `v0.1.10`, specifically verify these fixes, performance improvements, and hardening changes:

| Area | What Changed in `v0.1.10` | What to Check |
| :--- | :--- | :--- |
| **Non-`.pdata` leaf discovery (`GFIDS` + gap scanner)** | `pe64` now parses Load Config `GuardCFFunctionTable` (`GFIDS`) RVAs (when `IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT` is set, respecting extra stride bits). `graph` seeds decoded leaves from `GFIDS` and from padded executable-section gaps (skipping known packer sections, privileged bytes, and `0x00 0x00` padding). | On stripped DLLs with missing `.pdata` leaf entries (e.g. Qt6Gui-style builds), verify previously unlisted leaf functions are discovered without false positives from padding or data tables. |
| **Register-loaded virtual calls & `mauselol` dataflow** | Integrated `mauselol`'s `improve/vcall-accuracy-and-speed` work (object-based vcall dataflow, virtual-base matching in Rust & `callmap_sqlite.py`, `vtordisp` thunks, shape-based deleting destructors, single-pass `CaveMap`, `--max-ram auto` system-RAM safety brake). Widened indirect slot lookback to 24 insns, excluded `RSP`/`ESP` stack bases from `has_prior_vtable_load`, and enabled non-CFG `mov r8, [rax+off]; call r8` recovery. | Check virtual-call counts on non-CFG binaries (e.g. OpenMW-style builds) recover register-loaded slot calls without misclassifying stack-loaded or single-deref function pointers. |
| **`code_changed` reporting & `update-check` honesty** | `RelocReport` now flags matched functions whose masked bytes, size, instruction count, imports, strings, constants, or same-layout same-RVA unmasked bytes changed (`code_changed`, `code_changed_count`), surfaced in `reloc`, `SafeRelocSummary`, and `update-check`. Unscoped `update-check` now returns `INCONCLUSIVE` (exit `2`) when `code_changed_count > 0`, while a 1-bit PE timestamp flip stays `code_changed_count == 0` (`SAFE`, exit `0`). | Editing a non-prologue code byte reports `code_changed_count >= 1` and `INCONCLUSIVE` (exit `2`) with `code_changed_functions` populated; timestamp-only flips remain `SAFE` (exit `0`). |
| **Bracketed disambiguation & tighter `InlinedIntoCallers`** | Added `post_wave3_bracketed_exact_tiebreaker` for unique masked-code matches inside small address-ordered brackets between matched neighbors. Skipped `InlinedIntoCallers` when a strong standalone candidate (`>= 0.85`) exists, filtered `absorbed_constants` to IDF weight `>= 2.0`, and tightened no-growth inlining acceptance. | Separated identical twins between matched anchors relocate cleanly while side-by-side twins stay `Ambiguous`; functions still present standalone are not falsely flagged `InlinedIntoCallers`. |
| **PR submission prompts & author credit** | Strengthened AI-agent contributor prompts in `README.md` and `TESTING.md` to explicitly run `gh pr create` instead of stopping at a fork push, and credited `mauselol` for PR #2 and `improve/vcall-accuracy-and-speed`. | All Rust workspace tests, Clippy, and Python `scripts/test_scripts.py` tests pass; release binary reports `callscope 0.1.10`. |
| **Post-`v0.1.10` SQLite, map, native decompiler & Rosetta (unreleased)** | Added `export --sqlite`, `callscope db`, version-portable WAL `callscope map` + `reloc --carry-over`, `callscope dump --mode asm\|c\|both` backed by native C++ `callscope-decomp` (`Ghidra_12.2_build`, zero Java/Python/GPL), Ghidra-C D-PIP-34 leak rules, and cross-game `callscope rosetta`. | Build `worker/` with CMake (`cmake -S worker -B target/worker-build -DCMAKE_BUILD_TYPE=Release && cmake --build target/worker-build`), run `CALLSCOPE_REQUIRE_NATIVE_DECOMP=1 cargo test --workspace`, and test `dump --mode c` + `rosetta` on your own builds (never post raw dumps). |
| **Post-`v0.1.10` Live Progress View & Ledger (`view`, `progress`, `dump --progress-log`)** | Added pure-Rust loopback HTTP+SSE live progress dashboard (`callscope view`, `--allow-lan`, `--snapshot-html`, `--snapshot-include-unstarted`), append-only `callscope.progress.v1` JSONL ledger & `c2scope` importer (`callscope progress log\|import-c2\|summary`), `dump --progress-log`, 3 separate rates (decompiled / compared / byte-exact), "which result wins" precedence across live/snapshot/restart, DNS-rebinding `Host` checks, D-PIP-34 `/api/safe-summary` + snapshot `Copy Safe Summary`, and fixture-free Windows E2E (`live_view_e2e`). | Run `cargo test --workspace --lib --bins` + `cargo test -p callscope --test live_view_e2e` on Windows (or full `cargo test --workspace` on Linux); verify live SSE updates, snapshot offline sorting/filtering, `[OFFLINE SNAPSHOT]` / `[LOCAL-ONLY]` / `[NETWORK]` badges, and zero leaks from **Copy Safe Summary** / `/api/safe-summary`. |
| **Post-`v0.1.10` Bulk Symbol Map Import (`map import-symbols`)** | Added single-transaction bulk symbol import (`callscope map import-symbols <pe> <file> --map <db> [--confidence ...] [--batch ...] [--force] [--dry-run]`) using header-only PE metadata loading (zero disassembly), UTF-8 BOM stripping (rejecting UTF-16 BOM), automatic filtering of auto-generated placeholders (`FUN_*`, `sub_*`, `nullsub_*`) and out-of-range RVAs, clean-room default Tier B evidence (`symbol-import`), and atomic `map rollback --batch <id>`. | Verify `--dry-run` reports counts without modifying or creating the map DB, real names (including `sub_menu`) import while placeholders/out-of-range RVAs and lower-confidence overwrites of `confirmed` entries are skipped, imported names show up in `map list` and `callscope view --pe ... --map ... --snapshot-html`, and `map rollback --batch <id>` reverts only the imported batch (tested natively on Windows + Linux via `live_view_e2e` and on Linux fixtures via `cli_e2e`). |

---

## 2. Choose Your Testing Mode

Run whichever mode(s) match your environment. Agents with full shell + compiler access should run **Mode A** and **Mode C** (plus **Mode B** if local Win64 PEs are available). Windows testers without Rust/clang should run **Mode B** (and **Mode C** if testing against a plugin repo).

### Mode A — Full Source, Fixture & Regression Suite (Linux / macOS / WSL / CI)

Prerequisites: Rust (`>= 1.100`, pinned in `rust-toolchain.toml`), Python `3.12`, plus `clang`, `clang++`, and GNU `binutils` (`ld` with `i386pep`) for building synthetic Win64 fixtures.

```bash
git clone https://github.com/fo4sf/callscope.git
cd callscope
git checkout v0.1.10   # or latest main

# 1. Build deterministic synthetic Win64 PE32+ fixtures (zero copyrighted files)
python3 fixtures/build_fixtures.py

# 2. Run full Rust workspace tests (unit + fixture integration + CLI E2E)
cargo test --workspace

# 3. Verify zero Clippy warnings across all crates and tests
cargo clippy --workspace --all-targets -- -D warnings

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

*(If running on Windows without `clang`/`ld`, skip step 1 and substitute `cargo test --workspace --lib --bins`, `cargo test -p decomp --test pool_mock`, and `cargo test -p callscope --test live_view_e2e` for step 2.)*

---

### Mode B — Pre-Built Release Binary & Real Win64 PE Benchmarks (Windows / Linux)

Download the release archive and `SHA256SUMS.txt` from https://github.com/fo4sf/callscope/releases/latest.

**Windows (PowerShell):**
```powershell
# Verify checksum and extract
Get-FileHash .\callscope-v0.1.10-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\callscope-v0.1.10-x86_64-pc-windows-msvc.zip -DestinationPath .\callscope -Force
$exe = ".\callscope\callscope.exe"
& $exe --version

# 0. Check auto-detected hardware RAM, disk storage, CPU threads, and active limits
& $exe sysinfo

# Pick any local 64-bit PE32+ executable or DLL (e.g., a game .exe or C:\Windows\System32\shell32.dll)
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

# 4. SQLite cache ingest & query (requires Python 3.12+)
python scripts\callmap_sqlite.py ingest .\out\target.callmap.json --db .\out\target.sqlite3 --json
python scripts\callmap_sqlite.py stats --db .\out\target.sqlite3

# 5. Optional: Two-build relocation — compare default vs --low-ram staged dual-PE memory & speed!
Measure-Command { & $exe reloc "C:\Path\To\Old.exe" "C:\Path\To\New.exe" --out .\out\reloc.json }
Measure-Command { & $exe reloc "C:\Path\To\Old.exe" "C:\Path\To\New.exe" --low-ram --out .\out\reloc_low.json }
```

**Verify Static CRT on Windows (optional, if `dumpbin` is installed):**
```powershell
dumpbin /dependents .\callscope\callscope.exe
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
### `callscope` Test Report — `v0.1.10`

- **Tester / Agent:** <name or agent model>
- **Version / Commit:** `v0.1.10` (`callscope --version` output)
- **Platform:** <OS, CPU, RAM, disk, `callscope sysinfo` summary>
- **Modes Run:** <Mode A / Mode B / Mode C>

#### Automated & Regression Results (if Mode A)
- `cargo test --workspace`: <PASS/FAIL + test count>
- `cargo clippy --workspace --all-targets -- -D warnings`: <PASS/FAIL>
- `scripts/test_scripts.py`: <PASS/FAIL + test count>
- `v0.1.10` focus checks (`GFIDS` + gap-leaf discovery, register-loaded non-CFG vcalls, `code_changed` / `update-check` honesty, timestamp-flip `SAFE`, bracketed exact disambiguation, tightened `InlinedIntoCallers`): <PASS/FAIL + notes>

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

*Maintainer note: Update the `Current Release Under Test` header and `Section 1 (Current Release Focus Areas)` in `TESTING.md` on every tagged release so pointing any agent at the repo always tests the latest changes.*

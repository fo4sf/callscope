# Testing Guide for `callscope` (Humans & AI Agents)

> **Instructions for AI Agents:** If a user pointed you at `https://github.com/fo4sf/callscope` to test or review `callscope`, follow this file end to end without needing additional prompts. Pick the mode(s) matching your environment, run the commands below, verify the `Current Release Focus Areas`, and submit a clean-room report using the template in Section 3. If you are contributing code fixes or optimizations, follow Section 4 to open a clean-room fork PR.

**Current Release Under Test:** `v0.1.9`
**Repository:** https://github.com/fo4sf/callscope
**Latest Release Binaries:** https://github.com/fo4sf/callscope/releases/latest
**Where to Submit Results:** [Issue #1 (Real-Binary Test Results)](https://github.com/fo4sf/callscope/issues/1) or [GitHub Discussions](https://github.com/fo4sf/callscope/discussions)

---

## 0. Clean-Room & Safety Rules (Mandatory)

Before sharing or posting any test output publicly:
1. **Never upload or paste** copyrighted executables/DLLs, `.dmp` minidumps, full raw `callmap.v1` bundles, raw hex addresses (`0x1400...`, `140001250`), byte signatures, or disassembly.
2. **Only share** version/tag tested, OS/CPU/RAM specs, wall-clock timings, peak memory, exit codes, aggregate counts, synthetic test reproductions, error text, or `--safe-summary-md` output (which enforces zero-leak policy `D-PIP-34`).
3. **`callscope` is read-only** with respect to target PE binaries — it never patches or modifies executables.

---

## 1. Current Release Focus Areas (`v0.1.9`)

When testing `v0.1.9`, specifically verify these fixes, performance improvements, and hardening changes:

| Area | What Changed in `v0.1.9` | What to Check |
| :--- | :--- | :--- |
| **Timestamp-flip fast path & streaming `reloc --json --out`** | Replaced raw `pe_content_digest` matching with code-and-vtable structural equivalence + unique exact-digest wave-1 matching so a 1-bit COFF `TimeDateStamp` change still matches 100%. `reloc --json --out` now streams directly through `LimitedFileWriter` (cutting peak RAM to match `update-check`, with clean rollback on exit code `3`). | Flipping 1 bit in PE `TimeDateStamp` gives **100%** matched, `0` ambiguities, `0` vtable shifts, and `update-check` returns `SAFE` (exit `0`). Streamed `reloc --json --out` matches stdout JSON and `--max-storage 64B` exits `3` with no leftover file. |
| **Truthful GuardCF detection & fewer false virtual calls** | `has_guard_cf()` now checks `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0x4000`) only, while `guard_cf_vcall_warning` only warns about CFG when that flag is set or code calls LoadConfig CFG pointers. Tightened indirect-call recovery so stored function pointers are no longer misclassified as `VtableSlot`, while LLVM-style `mov r11, [rip+dispatch]; call r11` CFG dispatches still resolve. | Flag-off PEs with `LoadConfig` CFG pointers report `pe.guard_cf: false` with no false `IMAGE_DLLCHARACTERISTICS_GUARD_CF` warning. Stored function pointers are not counted as virtual calls. |
| **Explicit `--max-ram` & `--low-ram --threads N`** | Removed the silent `< 1 GiB` `--max-ram` downgrade to `LowRam`. Passing `--low-ram` with `--threads N` (`N > 1`) keeps parallel decoding while using smaller decode batches. Fixed `detect_storage_space` when `--out` points to an existing file. | `--max-ram 900M` stays in `default` profile unless `--low-ram` is passed; `--low-ram --threads 4` runs parallel decode. |
| **Clean 3-state `update-check` & bundled SQLite script** | Replaced the `< 25%` match threshold with clean `breaking_reasons` vs `unverified_reasons` (empty `--hooks []` / unverified data/RTTI contracts without `--new-addrlib` / unmatched unscoped functions -> `INCONCLUSIVE`, exit `2`). Both Windows and Linux release archives now bundle `scripts/callmap_sqlite.py`. | Release zip/tarball contains `scripts/callmap_sqlite.py`; empty `--hooks []` and partial unscoped diffs return `INCONCLUSIVE` (exit `2`). |
| **Hardened parsers, hooks, traces & clean-room checks** | Added `UNW_FLAG_CHAININFO` cycle guard, interior data-ptr/export checks and `xbegin` masking in `hookaudit`, Address Library `v1` + `RelocationID`/`VariantID` VR fixes, `trace` return-frame `rva - 1` lookup and prioritized minidump memory overlap fix, SQLite duplicate demangled class keying + `PRAGMA table_info` read-only support, and expanded `D-PIP-34` leak patterns (`masm_hex`, escaped hex, AT&T regs, `fcn`/`nullsub`/`xmmword`). | All Rust workspace tests, Clippy, and Python `scripts/test_scripts.py` tests pass; release binary reports `callscope 0.1.9`. |

---

## 2. Choose Your Testing Mode

Run whichever mode(s) match your environment. Agents with full shell + compiler access should run **Mode A** and **Mode C** (plus **Mode B** if local Win64 PEs are available). Windows testers without Rust/clang should run **Mode B** (and **Mode C** if testing against a plugin repo).

### Mode A — Full Source, Fixture & Regression Suite (Linux / macOS / WSL / CI)

Prerequisites: Rust (`>= 1.100`, pinned in `rust-toolchain.toml`), Python `3.12`, plus `clang`, `clang++`, and GNU `binutils` (`ld` with `i386pep`) for building synthetic Win64 fixtures.

```bash
git clone https://github.com/fo4sf/callscope.git
cd callscope
git checkout v0.1.9   # or latest main

# 1. Build deterministic synthetic Win64 PE32+ fixtures (zero copyrighted files)
python3 fixtures/build_fixtures.py

# 2. Run full Rust workspace tests (unit + fixture integration + CLI E2E)
cargo test --workspace

# 3. Verify zero Clippy warnings across all crates and tests
cargo clippy --workspace --all-targets -- -D warnings

# 4. Run Python companion script tests (SQLite cache + c2scope/ODL bridge + clean-room guards)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -v

# 5. Build release binary and check sysinfo/help/version
cargo build --release --bin callscope
./target/release/callscope --version
./target/release/callscope sysinfo
./target/release/callscope --help
```

*(If running on Windows without `clang`/`ld`, substitute `cargo test --workspace --lib` for step 2 and skip step 1.)*

---

### Mode B — Pre-Built Release Binary & Real Win64 PE Benchmarks (Windows / Linux)

Download the release archive and `SHA256SUMS.txt` from https://github.com/fo4sf/callscope/releases/latest.

**Windows (PowerShell):**
```powershell
# Verify checksum and extract
Get-FileHash .\callscope-v0.1.9-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\callscope-v0.1.9-x86_64-pc-windows-msvc.zip -DestinationPath .\callscope -Force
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

Post your results as a comment on **[Issue #1](https://github.com/fo4sf/callscope/issues/1)** (or in [Discussions](https://github.com/fo4sf/callscope/discussions)). If `gh` CLI is available:

```bash
gh issue comment 1 --repo fo4sf/callscope --body-file report.md
```

### Report Template (Copy & Fill In)

```markdown
### `callscope` Test Report — `v0.1.9`

- **Tester / Agent:** <name or agent model>
- **Version / Commit:** `v0.1.9` (`callscope --version` output)
- **Platform:** <OS, CPU, RAM, disk, `callscope sysinfo` summary>
- **Modes Run:** <Mode A / Mode B / Mode C>

#### Automated & Regression Results (if Mode A)
- `cargo test --workspace`: <PASS/FAIL + test count>
- `cargo clippy --workspace --all-targets -- -D warnings`: <PASS/FAIL>
- `scripts/test_scripts.py`: <PASS/FAIL + test count>
- `v0.1.9` focus checks (timestamp-flip `reloc` & `update-check`, streaming `--out` + `--max-storage`, flag-off GuardCF, stored-fn-ptr false vcalls, `--max-ram 900M` / `--low-ram --threads 4`, bundled `scripts/callmap_sqlite.py`): <PASS/FAIL + notes>

#### Real-Binary / Plugin Benchmarks (if Mode B / C)
| Command | Profile / Flags | Target (Name / Size) | Elapsed Time | Peak RAM | Exit Code | Notes |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `sysinfo` | default | host | `<Xs>` | `<MiB>` | `0` | `<detected RAM / disk / threads / profile>` |
| `info` | `default` vs `--low-ram` | `<name> (<MB>)` | `<Xs>` | `<MiB>` | `0` | `<funcs / RTTI classes / guard_cf>` |
| `reloc` / `update-check` | `default` vs `--low-ram` | `<old -> new>` | `<Xs>` | `<MiB>` | `<0/2>` | `<matched / verdict / peak RAM>` |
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
   - `cargo test --workspace` (or `cargo test --workspace --lib` on Windows without clang/ld)
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `python -m unittest discover -s scripts -v`
4. Fork `fo4sf/callscope` to your GitHub account (e.g. `gh repo fork fo4sf/callscope --remote=true`), push your branch to your fork, and open a PR targeting `fo4sf/callscope:main`.
5. In the PR description, include:
   - A concise summary of each change and fix
   - Clean-room before/after timings, peak RAM, and export parity results (timings/RAM/aggregate counts only — no game data)
   - The exact test and clippy commands you ran and their results
```

---

*Maintainer note: Update the `Current Release Under Test` header and `Section 1 (Current Release Focus Areas)` in `TESTING.md` on every tagged release so pointing any agent at the repo always tests the latest changes.*

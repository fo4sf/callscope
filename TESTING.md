# Testing Guide for `callscope` (Humans & AI Agents)

> **Instructions for AI Agents:** If a user pointed you at `https://github.com/fo4sf/callscope` to test or review `callscope`, follow this file end to end without needing additional prompts. Pick the mode(s) matching your environment, run the commands below, verify the `Current Release Focus Areas`, and submit a clean-room report using the template at the bottom.

**Current Release Under Test:** `v0.1.7`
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

## 1. Current Release Focus Areas (`v0.1.7`)

When testing `v0.1.7`, specifically verify these additions and memory-scaling improvements:

| Area | What Changed in `v0.1.7` | What to Check |
| :--- | :--- | :--- |
| **Hardware detection & `sysinfo`** | New `callscope sysinfo` subcommand + `Memory & Hardware Budget` section in `callscope info` (Linux `/proc/meminfo` + cgroup v2/v1 + `VmRSS`/`VmHWM`; Windows `GlobalMemoryStatusEx` + `K32GetProcessMemoryInfo` via `kernel32.dll` with zero extra DLLs). | Correctly detects host/container RAM, available RAM, logical CPU threads, active `--max-ram` target, execution profile (`fast`/`balanced`/`low-ram`), and process RSS/peak RSS. |
| **User/agent `--max-ram` & `--threads` controls** | Global flags `--max-ram auto\|16G\|4096M\|75%\|unlimited`, `--threads N\|auto`, `--low-ram`, `--strict-max-ram`, plus env vars `CALLSCOPE_MAX_RAM`, `CALLSCOPE_LOW_RAM`, `CALLSCOPE_THREADS`. | Explicit `--max-ram` caps (or `--strict-max-ram`) abort cleanly with **exit code `3`** and plain-English guidance if exceeded (writing no partial `--out`). Default `--max-ram auto` scales smoothly with hardware (e.g. 32 GB + 32-thread desktop -> `16 GiB` target, `fast` profile, 32 threads). |
| **Graceful low-RAM scaling (never refuses weak machines automatically)** | Under default `--max-ram auto`, weaker / low-RAM machines automatically step down from `fast` -> `balanced` -> `low-ram` instead of refusing large `.exe` files: chunked `CallGraph::build_with_options` decoding, sequential low-RAM passes, compact 256-bit streaming RIP-masked digests in `reloc` (dropping ~200 MB of duplicated `.text` buffers on huge PEs), **staged dual-PE `reloc` & `update-check`** (drops `old_pe` + `old_graph` before opening `new_pe`), and streaming `BufWriter` `--bundle` JSON export. | `--low-ram` runs on `info`, `reloc`, `update-check`, and `export --bundle` produce **bit-for-bit identical** output to default `fast` mode while lowering peak RSS on large executables (stderr logs `released old PE before loading new PE` in staged mode). |
| **Windows static CRT** | Windows release binary continues linking MSVC CRT statically (`+crt-static`) with only standard OS DLLs (`kernel32.dll`, etc.). | `callscope.exe` runs on fresh Windows machines without `VCRUNTIME140.dll`, and `callscope.exe sysinfo` reports real Windows RAM + Working Set. |

---

## 2. Choose Your Testing Mode

Run whichever mode(s) match your environment. Agents with full shell + compiler access should run **Mode A** and **Mode C** (plus **Mode B** if local Win64 PEs are available). Windows testers without Rust/clang should run **Mode B** (and **Mode C** if testing against a plugin repo).

### Mode A — Full Source, Fixture & Regression Suite (Linux / macOS / WSL / CI)

Prerequisites: Rust (`>= 1.100`, pinned in `rust-toolchain.toml`), Python `3.12`, plus `clang`, `clang++`, and GNU `binutils` (`ld` with `i386pep`) for building synthetic Win64 fixtures.

```bash
git clone https://github.com/fo4sf/callscope.git
cd callscope
git checkout v0.1.7   # or latest main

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
Get-FileHash .\callscope-v0.1.7-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\callscope-v0.1.7-x86_64-pc-windows-msvc.zip -DestinationPath .\callscope -Force
$exe = ".\callscope\callscope.exe"
& $exe --version

# 0. Check auto-detected hardware RAM, CPU threads, and active memory profile
& $exe sysinfo

# Pick any local 64-bit PE32+ executable or DLL (e.g., a game .exe or C:\Windows\System32\shell32.dll)
$target = "C:\Path\To\Target.exe"

# 1. Core overview — compare default auto speed vs --low-ram peak RAM
Measure-Command { & $exe info $target }
Measure-Command { & $exe info $target --low-ram }

# 2. RTTI class hierarchy & virtual calls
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

# 5. Optional: Two-build relocation — compare default vs --low-ram staged dual-PE memory!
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
### `callscope` Test Report — `v0.1.7`

- **Tester / Agent:** <name or agent model>
- **Version / Commit:** `v0.1.7` (`callscope --version` output)
- **Platform:** <OS, CPU, RAM, `callscope sysinfo` summary>
- **Modes Run:** <Mode A / Mode B / Mode C>

#### Automated & Regression Results (if Mode A)
- `cargo test --workspace`: <PASS/FAIL + test count>
- `cargo clippy --workspace --all-targets -- -D warnings`: <PASS/FAIL>
- `scripts/test_scripts.py`: <PASS/FAIL + test count>
- `v0.1.7` focus checks (`sysinfo`, `--max-ram` / exit code `3`, `--low-ram` chunked/staged parity, streaming `--bundle`): <PASS/FAIL + notes>

#### Real-Binary / Plugin Benchmarks (if Mode B / C)
| Command | Profile / Flags | Target (Name / Size) | Elapsed Time | Peak RAM | Exit Code | Notes |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `sysinfo` | default | host | `<Xs>` | `<MiB>` | `0` | `<detected RAM / threads / profile>` |
| `info` | `auto` vs `--low-ram` | `<name> (<MB>)` | `<Xs>` | `<MiB>` | `0` | `<funcs / RTTI classes>` |
| `reloc` / `update-check` | `auto` vs `--low-ram` | `<old -> new>` | `<Xs>` | `<MiB>` | `<0/2>` | `<matched / peak RAM drop?>` |
| `export --bundle` | default / `--low-ram` | `<name>` | `<Xs>` | `<MiB>` | `0` | `<bundle size / 0 leaks>` |

#### Bugs, Edge Cases, or Suggestions
- <List any errors, unexpected outputs, false positives, or regressions with minimal clean-room repros>

#### Verdict
- **<PASS / PASS WITH CAVEATS / FAIL>** — <1–2 sentence summary>
```

---

*Maintainer note: Update the `Current Release Under Test` header and `Section 1 (Current Release Focus Areas)` in `TESTING.md` on every tagged release so pointing any agent at the repo always tests the latest changes.*

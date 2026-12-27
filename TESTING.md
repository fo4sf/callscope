# Testing Guide for `callscope` (Humans & AI Agents)

> **Instructions for AI Agents:** If a user pointed you at `https://github.com/fo4sf/callscope` to test or review `callscope`, follow this file end to end without needing additional prompts. Pick the mode(s) matching your environment, run the commands below, verify the `Current Release Focus Areas`, and submit a clean-room report using the template at the bottom.

**Current Release Under Test:** `v0.1.6`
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

## 1. Current Release Focus Areas (`v0.1.6`)

When testing `v0.1.6`, specifically verify these additions and bug fixes:

| Area | What Changed in `v0.1.6` | What to Check |
| :--- | :--- | :--- |
| **Plugin contract scanner (`scan-contracts`)** | New subcommand scanning C++/CommonLib/SFSE/SKSE/F4SE source trees for `REL::ID`, `RelocationID`, `VariantID`, `REL::Offset`, named `kIds` tables, `constexpr` IDs, RTTI/vtable/slot annotations, runtime version pins, and hook sites (`write_call`, `write_branch`, `write_vfunc`, `DetourAttach`, `MH_CreateHook`, `.slots[i] =`). | Extracts real IDs/vtables/slots/version pins; ignores comments, `REL::ID{ 0 }`, and game data form IDs; writes valid `--contracts-out` and `--hooks-out` JSON; shows Plain-English Summary at top. |
| **Unified update verifier (`update-check`)** | New fail-closed subcommand combining `reloc`, RTTI vtable diffs, `addrlib-check`, `--scan`, runtime version-pin verification, and hook portfolio re-audit into one report. | Emits `SAFE TO SHIP` (exit `0`) vs `ACTION REQUIRED` (exit `2`) with per-plugin breakdown; works both **with** `--new-addrlib` and on **patch day without** `--new-addrlib` (using `--old-addrlib` + structural relocation). |
| **Single-build plugin check (`addrlib-check --scan`)** | `addrlib-check` now accepts `--scan <plugin_dir>` directly (no manual manifest JSON required) and checks runtime version pins fail-closed. | Exits `0` when contracts + version pins pass; exits `2` when any ID/vtable contract or version pin mismatches. |
| **MI subobject offsets on truncated `HierarchyNarrowed` vcalls** | `VcallResolution` now persists per-root `narrowed_roots: [{class_name, subobject_offset}]` in Rust (`crates/rtti`), `callmap.v1` bundles, and `scripts/callmap_sqlite.py`. | When a `HierarchyNarrowed` vcall exceeds the 32-candidate inline cap (`candidates_truncated = true`), unrelated secondary multiple-inheritance vtables on derived classes (e.g. `+0x8` or `+0x10` when narrowed to primary `+0x0`) must NOT appear in expanded candidates, `merge-trace`, diagrams, or SQLite `callers`. |
| **SQLite ingest summary-count integrity** | `scripts/callmap_sqlite.py ingest` now rejects `callmap.v1` bundles whose list lengths disagree with declared `graph_summary` / `rtti_summary` counts before touching the destination DB. | Mutating `functions`, `call_edges`, `indirect_calls`, `classes`, `vtables`, or `vcall_resolutions` to be empty or truncated exits non-zero and leaves any existing `.sqlite3` cache byte-for-byte intact. |
| **Windows static CRT** | Windows release binary links the MSVC CRT statically (`+crt-static`). | `callscope.exe` runs on a fresh Windows box without needing `VCRUNTIME140.dll`. |

---

## 2. Choose Your Testing Mode

Run whichever mode(s) match your environment. Agents with full shell + compiler access should run **Mode A** and **Mode C** (plus **Mode B** if local Win64 PEs are available). Windows testers without Rust/clang should run **Mode B** (and **Mode C** if testing against a plugin repo).

### Mode A — Full Source, Fixture & Regression Suite (Linux / macOS / WSL / CI)

Prerequisites: Rust (`>= 1.100`, pinned in `rust-toolchain.toml`), Python `3.12`, plus `clang`, `clang++`, and GNU `binutils` (`ld` with `i386pep`) for building synthetic Win64 fixtures.

```bash
git clone https://github.com/fo4sf/callscope.git
cd callscope
git checkout v0.1.6   # or latest main

# 1. Build deterministic synthetic Win64 PE32+ fixtures (zero copyrighted files)
python3 fixtures/build_fixtures.py

# 2. Run full Rust workspace tests (unit + fixture integration + CLI E2E)
cargo test --workspace

# 3. Verify zero Clippy warnings across all crates and tests
cargo clippy --workspace --all-targets -- -D warnings

# 4. Run Python companion script tests (SQLite cache + c2scope/ODL bridge + clean-room guards)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -v

# 5. Build release binary and check CLI help/version
cargo build --release --bin callscope
./target/release/callscope --version
./target/release/callscope --help
```

*(If running on Windows without `clang`/`ld`, substitute `cargo test --workspace --lib` for step 2 and skip step 1.)*

---

### Mode B — Pre-Built Release Binary & Real Win64 PE Benchmarks (Windows / Linux)

Download the release archive and `SHA256SUMS.txt` from https://github.com/fo4sf/callscope/releases/latest.

**Windows (PowerShell):**
```powershell
# Verify checksum and extract
Get-FileHash .\callscope-v0.1.6-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\callscope-v0.1.6-x86_64-pc-windows-msvc.zip -DestinationPath .\callscope -Force
$exe = ".\callscope\callscope.exe"
& $exe --version

# Pick any local 64-bit PE32+ executable or DLL (e.g., a game .exe or C:\Windows\System32\shell32.dll)
$target = "C:\Path\To\Target.exe"

# 1. Core overview (record elapsed time + peak RAM)
Measure-Command { & $exe info $target }

# 2. RTTI class hierarchy & virtual calls
Measure-Command { & $exe rtti $target --class Actor }
Measure-Command { & $exe vcall $target --class Actor }

# 3. Export bundle + D-PIP-34 clean-room safe summary (must pass with 0 leaks)
Measure-Command {
    & $exe export $target `
      --bundle .\out\target.callmap.json `
      --safe-summary-md .\out\safe_summary.md
}

# 4. SQLite cache ingest & query (requires Python 3.12+)
python scripts\callmap_sqlite.py ingest .\out\target.callmap.json --db .\out\target.sqlite3 --json
python scripts\callmap_sqlite.py stats --db .\out\target.sqlite3

# 5. Optional: Two-build relocation / update check (if you have old and new builds)
Measure-Command { & $exe reloc "C:\Path\To\Old.exe" "C:\Path\To\New.exe" --out .\out\reloc.json }
```

**Verify Static CRT on Windows (optional, if `dumpbin` is installed):**
```powershell
dumpbin /dependents .\callscope\callscope.exe
# Expected: only standard Windows OS DLLs (KERNEL32.dll, bcryptprimitives.dll, etc.) — NO VCRUNTIME140.dll
```

---

### Mode C — Plugin Contract Scanner & Update-Check Test (`v0.1.6` Feature Test)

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
#    (Works with both old+new addrlib, or patch-day mode with --old-addrlib only!)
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
  --old-addrlib fixtures/build/fixture_v1.versionlib.bin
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
### `callscope` Test Report — `v0.1.6`

- **Tester / Agent:** <name or agent model>
- **Version / Commit:** `v0.1.6` (`callscope --version` output)
- **Platform:** <OS, CPU, RAM, Rust/Python versions if built from source>
- **Modes Run:** <Mode A / Mode B / Mode C>

#### Automated & Regression Results (if Mode A)
- `cargo test --workspace`: <PASS/FAIL + test count>
- `cargo clippy --workspace --all-targets -- -D warnings`: <PASS/FAIL>
- `scripts/test_scripts.py`: <PASS/FAIL + test count>
- `v0.1.6` focus checks (MI subobject offset truncation, SQLite count check, `scan-contracts`, `update-check`): <PASS/FAIL + notes>

#### Real-Binary / Plugin Benchmarks (if Mode B / C)
| Command | Target (Name / Size / Version) | Elapsed Time | Peak RAM | Exit Code | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `info` | `<name> (<MB>)` | `<Xs>` | `<MiB>` | `0` | `<funcs / RTTI classes>` |
| `rtti` | `<name>` | `<Xs>` | `<MiB>` | `0` | `<notes>` |
| `reloc` / `update-check` | `<old -> new>` | `<Xs>` | `<MiB>` | `<0/2>` | `<matched / verdict>` |
| `scan-contracts` | `<plugin repo>` | `<Xs>` | `<MiB>` | `0` | `<unique IDs / false positives?>` |

#### Bugs, Edge Cases, or Suggestions
- <List any errors, unexpected outputs, false positives, or regressions with minimal clean-room repros>

#### Verdict
- **<PASS / PASS WITH CAVEATS / FAIL>** — <1–2 sentence summary>
```

---

*Maintainer note: Update the `Current Release Under Test` header and `Section 1 (Current Release Focus Areas)` in `TESTING.md` on every tagged release so pointing any agent at the repo always tests the latest changes.*

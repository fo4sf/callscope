---
summary: Repo-local architecture, clean-room, Windows static-CRT, and PR invariants for fo4sf/callscope.
---

# `callscope` Project Rules

- **Prefer pure Rust built into `callscope`:** Implement new features and script replacements directly in the Rust workspace rather than adding Python scripts. If Python or an external toolchain is genuinely unavoidable (e.g., external upstream Python tools or Linux `clang`/`ld` for Win64 fixture DLLs), state exactly where, why, and the best Rust alternative.
- **Keep Windows releases standalone (static CRT):** Every shipped Windows `.exe` (`callscope.exe` and any future worker `.exe`) must link the static CRT (`+crt-static` / MSVC `/MT`) and pass the zero-`vcruntime`/`msvcp`/`concrt`/`vcomp` PE import gate. Avoid self-extracting `.exe` binaries from `include_bytes!` to temp directories.
- **Enforce the 3-tier D-PIP-34 clean-room boundary:**
  1. *Tier A (local-only):* Ephemeral disassembly/decompilation dumps, local cache DBs, raw PE bytes/strings. Never share or commit.
  2. *Tier B (version-portable map DB):* Curated symbolic names, signatures, notes, tags, and confidence tiers (`confirmed`, `carried_over`, `ai_guess`) with **zero** game code, machine bytes, disassembly, decompiled C, or raw copyrighted strings; audit free-text writes with `export::check_clean_room_leaks`.
  3. *Tier C (shareable outputs):* `--safe-summary-md`/`--safe-summary-json`, `--clean-room` exports, and `--cpp-out` headers must strip per-build RVAs/VAs, byte patterns, assembly, and Ghidra C idioms (`FUN_`/`param_`/`local_`/`iVar`/`CONCAT*`/pointer-cast derefs) and fail closed on any leak.
- **Cooperative resource limits (no speculative refusals):** Let users and AI agents control `--max-ram`, `--max-disk`, `--low-ram`, and `--threads` without silent profile downgrades or speculative upfront refusals. Fail closed (exit `3` with partial-file cleanup) on actual resource exhaustion, and refuse packed/high-entropy binaries unless explicitly overridden.
- **Clean contributor PRs:** Fork-PR workflows must verify `gh pr create --repo fo4sf/callscope --base main` opened a real PR (never stop after pushing to a fork) and must not bump `Cargo.toml` versions outside a release cut.

# CallScope v0.2.0

Use one local tool to inspect a Windows x64 program, compare assembly with native C output, and carry your annotations into a later build. Check [published releases](https://github.com/fo4sf/callscope/releases) for available downloads.

## What changes after v0.1.10

- **Read a function two ways.** `dump --mode both` pairs labeled assembly with C from the bundled native Ghidra 12.2 worker. JSON includes warnings and retained C block ranges. Symbol overlays can name globals. Separate entries with identical bytes keep their own analysis. Recognized MSVC throw calls terminate control flow.
- **Keep research across builds.** `export --sqlite` and `db` provide a local query cache. `map` stores reviewed names, signatures and notes separately. Preview a symbol import with `--dry-run`, record a unique batch name and inspect the summary before relying on a change.
- **Coordinate a local team.** Discover functions, assign work by goal, and watch claims and reviews on a live local board. On Windows, double-click the executable with `team.work.sqlite3` beside it, or drag one queue file onto the executable. See [the team guide](AGENT-WORK.md) for setup.
- **Verify compiled functions.** Use a trusted local compiler and external checker, then have a second reviewer replay the exact source with matching tools and options. The compiler allowlist now includes `/arch:AVX` and `/GA`. The board counts verified bytes separately from general research.
- **Preserve independent confirmations.** Explicit repeats in a new batch now record evidence. Undo recognizes paired upgrades from older maps. For a narrow missing-history case, [map rollback](README.md) can check an independently reconstructed map supplied with `--legacy-replay`. Unknown batches produce errors.
- **Share a map between local sessions.** Opening an initialized map skips a redundant write. Writable map connections now wait up to 30 seconds for a busy SQLite lock. Serialize long imports when several researchers share a file.
- **Compare versions or related programs.** `reloc --carry-over` transfers eligible annotations as provisional anchors. `rosetta` ranks structural candidates across binaries. A seeded Rosetta suggestion starts as `ai_guess`.
- **Follow analysis as it runs.** Write a progress log, inspect it with `progress summary` and open the loopback dashboard with `view`, or save a local snapshot. Disassembly, C output and externally checked matches have separate counts.

## Upgrade and verify

- **Keep a queue backup.** Goal-based assignment, recorded replay and exact acceptance require a v3 queue. Stop writers, make a consistent SQLite backup and run `work upgrade --queue COPY --agent lead` on a separate copy. Verify the upgraded queue and move everyone to the same copy and client version. See [the upgrade instructions](AGENT-WORK.md).

- **Save generated batch IDs.** Map edits, carry-over and Rosetta seeding generate separate IDs by default. Automations that previously assumed a fixed ID should record the returned ID or specify an explicit group. A stale repeat confirmation stops the whole import. The error identifies the name, RVA and one-based position after sorting by RVA.
- **Use relative evidence references.** The work queue rejects absolute paths and parent traversal on submission. Existing event history stays intact.
- **Protect reactivated names.** On older maps, undo now checks for later confirmations that reactivated a retired name. If the original name was already removed out of order, restoring a trusted backup may be necessary.
- **Use one writer version per map.** Older programs may omit confirmation evidence. Undo now protects legacy confirmations and recognizes a narrowly verified single-target downgrade and promotion. For trusted legacy replay the batch being undone must touch one entity and retract no active notes.
- **Check legacy recovery order independently.** When the two disputed operations have the same timestamp in the original map, `--legacy-replay` now refuses by default. Only use `--confirm-legacy-order` on a copy after checking original inputs and order against an independent record. Contradictory clocks always block replay. If in doubt, restore a trusted backup.

1. Choose the Windows x64 ZIP or Linux x86-64 tarball. Follow the [checksum and extraction steps](README.md#option-1--download-pre-built-binary-recommended-for-testing). Extract into a new directory. Keep the CLI, `callscope-decomp` and `sleigh/` together. Both executables should report `0.2.0`.
2. Back up existing SQLite maps consistently before editing. Check that no old worker or Sleigh override points outside the new package. The native workflow needs no Java or Python. Python is optional for the legacy cache helper.
3. Follow [Try one function](README.md#try-one-function) or the [synthetic archive check](TESTING.md#archive-verification). If the worker fails, try assembly alone and review the per-function diagnostics.

## What still needs human review

- A C result is a hypothesis. Inspect register use for omitted arguments, hidden return buffers and width changes. Check the assembly when a jump reaches code outside the expected function. Exception boundaries can be incomplete. A successful dump says nothing about recompilation equality.
- Mapped builds can share one name and signature. A provisional carry can reflect edits to that shared claim. Rollback protects later confirmations. Undo dependent batches in reverse order. If an older database cannot establish which build confirmed a change, rollback can refuse both orders. Preserve that database and restore a trusted backup or replay verified inputs into a fresh map.
- Keep binaries, dumps, databases, progress logs and dashboard files private. Inspect filtered reports for names, paths and free text before sharing. Use [the testing guide](TESTING.md) for reproducible reports.

The main project uses the [MIT license](LICENSE). The worker package includes Ghidra licensing and notices in `sleigh/`.
